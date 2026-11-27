import crypto from 'node:crypto';
import { getDb, writeAuditLog } from '../db/database.ts';
import type { AiConversationRecord, AiMessageRecord, CopilotCitation } from '../types.ts';
import { buildInvestigationContext, type ControlledInvestigationContext } from './investigationContext.ts';
import { getAiPreferences } from './modelRegistry.ts';
import { buildCopilotSystemPrompt, buildCopilotUserPrompt } from './promptManager.ts';
import { executeTaskWithFallback } from './providerService.ts';
import { validateAndGroundCopilotResponse } from './responseValidator.ts';
import { resolveProviderApiKey } from './secretManager.ts';

function mapConversationRow(r: Record<string, unknown>): AiConversationRecord {
  return {
    id: String(r.id),
    investigation_id: String(r.investigation_id),
    title: String(r.title),
    explanation_mode: r.explanation_mode === 'beginner' ? 'beginner' : 'analyst',
    created_at: String(r.created_at),
    updated_at: String(r.updated_at),
  };
}

function mapMessageRow(r: Record<string, unknown>): AiMessageRecord {
  return {
    id: String(r.id),
    conversation_id: String(r.conversation_id),
    investigation_id: String(r.investigation_id),
    role: r.role === 'user' ? 'user' : 'assistant',
    content: String(r.content),
    provider: r.provider ? String(r.provider) : null,
    model: r.model ? String(r.model) : null,
    mode: r.mode === 'ai' ? 'ai' : 'deterministic',
    explanation_mode: r.explanation_mode === 'beginner' ? 'beginner' : 'analyst',
    citations: JSON.parse(String(r.citations_json || '[]')),
    limitations: JSON.parse(String(r.limitations_json || '[]')),
    latency_ms: typeof r.latency_ms === 'number' ? r.latency_ms : null,
    input_tokens: typeof r.input_tokens === 'number' ? r.input_tokens : null,
    output_tokens: typeof r.output_tokens === 'number' ? r.output_tokens : null,
    created_at: String(r.created_at),
  };
}

export function listConversations(investigationId: string): AiConversationRecord[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM ai_conversations WHERE investigation_id = ? ORDER BY updated_at DESC')
    .all(investigationId) as Array<Record<string, unknown>>;
  return rows.map(mapConversationRow);
}

export function createConversation(
  investigationId: string,
  title = 'New Copilot Session',
  explanationMode: 'beginner' | 'analyst' = 'analyst'
): AiConversationRecord {
  const db = getDb();
  const inv = db.prepare('SELECT id FROM investigations WHERE id = ?').get(investigationId);
  if (!inv) {
    throw new Error(`Investigation "${investigationId}" not found.`);
  }
  const now = new Date().toISOString();
  const rec: AiConversationRecord = {
    id: crypto.randomUUID(),
    investigation_id: investigationId,
    title: title.slice(0, 120),
    explanation_mode: explanationMode,
    created_at: now,
    updated_at: now,
  };
  db.prepare(
    'INSERT INTO ai_conversations (id, investigation_id, title, explanation_mode, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(rec.id, rec.investigation_id, rec.title, rec.explanation_mode, rec.created_at, rec.updated_at);
  return rec;
}

export function getConversationWithMessages(conversationId: string): {
  conversation: AiConversationRecord;
  messages: AiMessageRecord[];
} | null {
  const db = getDb();
  const convRow = db.prepare('SELECT * FROM ai_conversations WHERE id = ?').get(conversationId) as
    | Record<string, unknown>
    | undefined;
  if (!convRow) return null;
  const msgRows = db
    .prepare('SELECT * FROM ai_messages WHERE conversation_id = ? ORDER BY created_at ASC')
    .all(conversationId) as Array<Record<string, unknown>>;
  return {
    conversation: mapConversationRow(convRow),
    messages: msgRows.map(mapMessageRow),
  };
}

export function deleteConversation(conversationId: string): boolean {
  const db = getDb();
  const existing = db.prepare('SELECT id FROM ai_conversations WHERE id = ?').get(conversationId);
  if (!existing) return false;
  db.prepare('DELETE FROM ai_conversations WHERE id = ?').run(conversationId);
  return true;
}

export function clearInvestigationConversations(investigationId: string): void {
  const db = getDb();
  db.prepare('DELETE FROM ai_conversations WHERE investigation_id = ?').run(investigationId);
  writeAuditLog('CLEAR_INVESTIGATION_COPILOT', investigationId, {});
}

export function clearAllConversations(): void {
  const db = getDb();
  db.prepare('DELETE FROM ai_conversations').run();
  writeAuditLog('CLEAR_ALL_COPILOT_CONVERSATIONS', null, {});
}

function buildDeterministicCopilotAnswer(params: {
  question: string;
  ctx: ControlledInvestigationContext;
  explanationMode: 'beginner' | 'analyst';
  reasonPrefix: string;
}): {
  content: string;
  citations: CopilotCitation[];
  limitations: string[];
} {
  const { question, ctx, explanationMode, reasonPrefix } = params;
  const qLower = question.toLowerCase();
  const risk = ctx.risk_assessment;
  const citations: CopilotCitation[] = ctx.findings.slice(0, 6).map((f) => ({
    finding_id: f.id,
    evidence_ref: f.evidence_ref,
    label: `[${f.short_id}] ${f.title}`,
    category: f.category,
  }));

  const limitations: string[] = [reasonPrefix];
  if (risk?.limitations) {
    limitations.push(...risk.limitations.slice(0, 3));
  }

  const formatScoreHeader = `**Observed Evidence (${ctx.investigation_id}):** Risk Level **${risk?.risk_level || 'UNKNOWN'}** (${risk?.risk_score ?? 'N/A'}/100, Confidence: **${risk?.confidence || 'UNKNOWN'}**).`;

  if (qLower.includes('spf') || qLower.includes('dkim') || qLower.includes('dmarc') || qLower.includes('auth')) {
    const spf = ctx.authentication.find((a) => a.protocol === 'SPF');
    const dkim = ctx.authentication.find((a) => a.protocol === 'DKIM');
    const dmarc = ctx.authentication.find((a) => a.protocol === 'DMARC');
    const intro =
      explanationMode === 'beginner'
        ? 'Think of SPF, DKIM, and DMARC as three anti-spoofing checks: SPF verifies the sending mail server IP, DKIM verifies a cryptographic signature, and DMARC verifies whether the visible From address aligns with them.'
        : 'Deterministic authentication posture from Authentication-Results, Received-SPF, DKIM-Signature, and optional DNS lookups:';

    return {
      content: [
        formatScoreHeader,
        '',
        intro,
        `- **SPF**: ${spf?.header_status || 'NOT_AVAILABLE'} (alignment: ${spf?.alignment_status || 'NOT_AVAILABLE'}) — ${spf?.explanation || 'No SPF header recorded.'}`,
        `- **DKIM**: ${dkim?.header_status || 'NOT_AVAILABLE'} (alignment: ${dkim?.alignment_status || 'NOT_AVAILABLE'}) — ${dkim?.explanation || 'No DKIM header recorded.'}`,
        `- **DMARC**: ${dmarc?.header_status || 'NOT_AVAILABLE'} (policy: ${dmarc?.policy_mode || 'unknown'}) — ${dmarc?.explanation || 'No DMARC evidence recorded.'}`,
      ].join('\n'),
      citations,
      limitations,
    };
  }

  if (qLower.includes('url') || qLower.includes('link') || qLower.includes('domain')) {
    if (ctx.urls.length === 0) {
      return {
        content: `${formatScoreHeader}\n\nNo URLs were extracted from the submitted evidence for ${ctx.investigation_id}.`,
        citations,
        limitations,
      };
    }
    const urlLines = ctx.urls.slice(0, 6).map((u) => {
      const flags = [
        u.text_mismatch ? 'anchor-text mismatch' : '',
        u.is_ip_url ? 'raw IP host' : '',
        u.is_punycode ? 'punycode IDN' : '',
        u.is_shortener ? 'URL shortener' : '',
        u.lookalike_target ? `lookalike of ${u.lookalike_target}` : '',
        !u.uses_https ? 'unencrypted HTTP' : '',
      ].filter(Boolean);
      return `- \`${u.defanged_url}\` [**${u.risk_level}**] — ${flags.length > 0 ? flags.join(', ') : u.evidence.join(' ') || 'No local heuristic triggers'}`;
    });
    return {
      content: `${formatScoreHeader}\n\n**Extracted URLs (${ctx.urls.length} total, defanged for safety):**\n${urlLines.join('\n')}`,
      citations: [
        ...citations,
        ...ctx.urls.slice(0, 4).map((u) => ({
          evidence_ref: u.defanged_url,
          label: `URL: ${u.defanged_url} (${u.risk_level})`,
          category: 'URL Intelligence',
        })),
      ].slice(0, 10),
      limitations,
    };
  }

  if (qLower.includes('attach') || qLower.includes('file') || qLower.includes('macro')) {
    if (ctx.attachments.length === 0) {
      return {
        content: `${formatScoreHeader}\n\nNo file attachments were extracted in this investigation.`,
        citations,
        limitations,
      };
    }
    const attLines = ctx.attachments.map(
      (a) =>
        `- **${a.safe_filename}** (${a.detected_type}, SHA-256 \`${a.sha256.slice(0, 16)}...\`, Risk: **${a.risk_level}**) — ${
          [...a.macro_indicators, ...a.static_indicators].join('; ') || 'No static malware signatures matched locally.'
        }`
    );
    return {
      content: `${formatScoreHeader}\n\n**Static Attachment Inspection (${ctx.attachments.length} file(s)):**\n${attLines.join('\n')}`,
      citations,
      limitations,
    };
  }

  if (qLower.includes('reply-to') || qLower.includes('mismatch') || qLower.includes('sender')) {
    const mismatch =
      ctx.sender.reply_to && ctx.sender.from && ctx.sender.reply_to !== ctx.sender.from
        ? `Replies go to **${ctx.sender.reply_to}**, which differs from the visible From address (**${ctx.sender.from}**). Attackers often use this to divert replies away from spoofed domains, though legitimate automated ticketing platforms can also set a separate Reply-To.`
        : 'No From vs Reply-To discrepancy was detected in the parsed headers.';
    return {
      content: `${formatScoreHeader}\n\n- **Visible From:** ${ctx.sender.from || 'Not present'}\n- **Reply-To:** ${ctx.sender.reply_to || 'Not set'}\n- **Return-Path:** ${ctx.sender.return_path || 'Not set'}\n\n${mismatch}`,
      citations,
      limitations,
    };
  }

  if (qLower.includes('next') || qLower.includes('do') || qLower.includes('soc') || qLower.includes('action')) {
    const highRisk = risk?.risk_level === 'CRITICAL' || risk?.risk_level === 'HIGH' || risk?.risk_level === 'MEDIUM';
    const steps = highRisk
      ? [
          '1. Do not click any embedded links or open attached files.',
          '2. Quarantine the email and check mail gateway logs for other recipients of this sender/message-ID.',
          '3. Verify any payment, credential, or security-alert claim through a known trusted phone number or bookmarked portal.',
          ctx.urls[0] ? `4. Hunt web proxy/DNS logs for visits to \`${ctx.urls[0].domain}\`.` : '4. Preserve the original evidence SHA-256 for incident tracking.',
        ]
      : [
          '1. No high-severity indicators fired, though verify unexpected requests out-of-band.',
          '2. Review any missing evidence limitations before marking the case safe.',
        ];
    return {
      content: `${formatScoreHeader}\n\n**Recommended Next Steps:**\n${steps.join('\n')}`,
      citations,
      limitations,
    };
  }

  if (qLower.includes('missing') || qLower.includes('gap')) {
    const missing = [
      ...(risk?.limitations || []),
      ...(ctx.ai_analysis?.limitations || []),
      ...(ctx.threat_intel.filter((t) => t.status !== 'CHECKED').map((t) => `${t.provider}: ${t.status}`)),
    ];
    return {
      content: `${formatScoreHeader}\n\n**Recorded Gaps & Missing Evidence:**\n${
        Array.from(new Set(missing)).slice(0, 8).map((m) => `- ${m}`).join('\n') || '- No major telemetry gaps recorded.'
      }`,
      citations,
      limitations,
    };
  }

  if (qLower.includes('evidence') && qLower.includes('interpretation')) {
    const det = ctx.findings.filter((f) => !f.is_ai_generated);
    const aiF = ctx.findings.filter((f) => f.is_ai_generated);
    return {
      content: [
        formatScoreHeader,
        '',
        `**Observed Deterministic Evidence (${det.length} indicator(s)):**`,
        ...det.slice(0, 6).map((f) => `- [${f.short_id}] ${f.title} (${f.severity}) — ${f.evidence_ref}`),
        '',
        `**AI Interpretation (${aiF.length} separate hypothesis finding(s)):**`,
        ctx.ai_analysis ? `- Classification: ${ctx.ai_analysis.classification} — ${ctx.ai_analysis.summary}` : '- No external AI analysis was run.',
      ].join('\n'),
      citations,
      limitations,
    };
  }

  // General overview ("Why was this email flagged?", "Is this likely phishing?", tactics, etc.)
  const findingList =
    ctx.findings.length > 0
      ? ctx.findings
          .slice(0, 6)
          .map((f) => `- [${f.short_id}] **${f.title}** (${f.severity}, +${f.score_impact} pts) — ${f.description}`)
          .join('\n')
      : '- No suspicious indicators triggered across the available evidence.';

  const summary = ctx.ai_analysis?.summary || risk?.rationale || 'Analysis completed using deterministic forensics.';
  return {
    content: [
      formatScoreHeader,
      '',
      `**Summary:** ${summary}`,
      '',
      `**Key Indicators (${ctx.findings.length}):**`,
      findingList,
    ].join('\n'),
    citations,
    limitations,
  };
}

export async function askCopilot(params: {
  investigationId: string;
  conversationId?: string;
  question: string;
  explanationMode?: 'beginner' | 'analyst';
  aiConsent: boolean;
  onStreamChunk?: (delta: string) => void;
}): Promise<{
  conversation: AiConversationRecord;
  userMessage: AiMessageRecord;
  assistantMessage: AiMessageRecord;
}> {
  const db = getDb();
  const prefs = getAiPreferences();
  const ctx = buildInvestigationContext(params.investigationId, prefs.context_max_findings);
  const mode: 'beginner' | 'analyst' = params.explanationMode === 'beginner' ? 'beginner' : 'analyst';

  let conversation: AiConversationRecord;
  if (params.conversationId) {
    const existing = db.prepare('SELECT * FROM ai_conversations WHERE id = ?').get(params.conversationId) as
      | Record<string, unknown>
      | undefined;
    if (!existing) {
      throw new Error('Conversation not found.');
    }
    if (String(existing.investigation_id) !== params.investigationId) {
      throw new Error('Conversation does not belong to the requested investigation.');
    }
    conversation = mapConversationRow(existing);
  } else {
    const autoTitle = params.question.trim().slice(0, 60) || 'Copilot Session';
    conversation = createConversation(params.investigationId, autoTitle, mode);
  }

  const userNow = new Date().toISOString();
  const userMessage: AiMessageRecord = {
    id: crypto.randomUUID(),
    conversation_id: conversation.id,
    investigation_id: params.investigationId,
    role: 'user',
    content: params.question.trim(),
    provider: null,
    model: null,
    mode: 'deterministic',
    explanation_mode: mode,
    citations: [],
    limitations: [],
    latency_ms: null,
    input_tokens: null,
    output_tokens: null,
    created_at: userNow,
  };

  db.prepare(
    `INSERT INTO ai_messages (
      id, conversation_id, investigation_id, role, content, provider, model, mode,
      explanation_mode, citations_json, limitations_json, latency_ms, input_tokens, output_tokens, created_at
    ) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'deterministic', ?, '[]', '[]', NULL, NULL, NULL, ?)`
  ).run(userMessage.id, conversation.id, params.investigationId, 'user', userMessage.content, mode, userNow);

  // Recent conversation history strictly within THIS conversation/investigation
  const priorRows = db
    .prepare('SELECT role, content FROM ai_messages WHERE conversation_id = ? ORDER BY created_at DESC LIMIT 10')
    .all(conversation.id) as Array<{ role: string; content: string }>;
  const priorMessages = priorRows
    .reverse()
    .slice(0, -1) // exclude current question; we pass full evidence bundle + question cleanly
    .map((r) => ({ role: (r.role === 'assistant' ? 'assistant' : 'user') as 'user' | 'assistant', content: r.content }));

  let assistantContent = '';
  let usedProvider: string | null = 'deterministic';
  let usedModel: string | null = 'rule-engine';
  let responseMode: 'ai' | 'deterministic' = 'deterministic';
  let citations: CopilotCitation[] = [];
  let limitations: string[] = [];
  let latencyMs: number | null = null;
  let inputTokens: number | null = null;
  let outputTokens: number | null = null;

  try {
    const execResult = await executeTaskWithFallback({
      task: 'chatbot',
      investigationId: params.investigationId,
      aiConsent: params.aiConsent,
      onStreamChunk: params.onStreamChunk,
      buildRequest: (customPrompt) => ({
        model: prefs.default_model,
        systemPrompt: buildCopilotSystemPrompt({
          explanationMode: mode,
          investigationId: params.investigationId,
          customInstructions: customPrompt,
        }),
        userPrompt: buildCopilotUserPrompt(ctx, userMessage.content),
        messages:
          priorMessages.length > 0
            ? [...priorMessages, { role: 'user', content: buildCopilotUserPrompt(ctx, userMessage.content) }]
            : undefined,
      }),
    });

    const resolvedSecret = resolveProviderApiKey(execResult.provider.id, execResult.provider.provider_type);
    const grounded = validateAndGroundCopilotResponse(execResult.response.text, ctx, resolvedSecret.apiKey);

    assistantContent = grounded.content;
    citations = grounded.citations;
    usedProvider = execResult.provider.name;
    usedModel = execResult.response.model;
    responseMode = 'ai';
    latencyMs = execResult.latencyMs;
    inputTokens = execResult.response.inputTokens;
    outputTokens = execResult.response.outputTokens;
    if (execResult.usedFallback) {
      limitations.push(`Primary provider failed; answered using fallback (${execResult.provider.name} / ${execResult.response.model}).`);
    }
    if (grounded.strippedInvalidRefs.length > 0) {
      limitations.push(`Response validator removed ${grounded.strippedInvalidRefs.length} unverified reference(s).`);
    }
  } catch (err) {
    const fallback = buildDeterministicCopilotAnswer({
      question: userMessage.content,
      ctx,
      explanationMode: mode,
      reasonPrefix: `Deterministic Copilot fallback used: ${(err as Error).message}`,
    });
    assistantContent = fallback.content;
    citations = fallback.citations;
    limitations = fallback.limitations;
    responseMode = 'deterministic';
    usedProvider = 'deterministic';
    usedModel = 'evidence-engine';
    if (params.onStreamChunk) {
      params.onStreamChunk(assistantContent);
    }
  }

  const assistantNow = new Date().toISOString();
  const assistantMessage: AiMessageRecord = {
    id: crypto.randomUUID(),
    conversation_id: conversation.id,
    investigation_id: params.investigationId,
    role: 'assistant',
    content: assistantContent,
    provider: usedProvider,
    model: usedModel,
    mode: responseMode,
    explanation_mode: mode,
    citations,
    limitations,
    latency_ms: latencyMs,
    input_tokens: inputTokens,
    output_tokens: outputTokens,
    created_at: assistantNow,
  };

  db.prepare(
    `INSERT INTO ai_messages (
      id, conversation_id, investigation_id, role, content, provider, model, mode,
      explanation_mode, citations_json, limitations_json, latency_ms, input_tokens, output_tokens, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    assistantMessage.id,
    conversation.id,
    params.investigationId,
    'assistant',
    assistantMessage.content,
    assistantMessage.provider,
    assistantMessage.model,
    assistantMessage.mode,
    assistantMessage.explanation_mode,
    JSON.stringify(assistantMessage.citations),
    JSON.stringify(assistantMessage.limitations),
    assistantMessage.latency_ms,
    assistantMessage.input_tokens,
    assistantMessage.output_tokens,
    assistantNow
  );

  db.prepare('UPDATE ai_conversations SET explanation_mode = ?, updated_at = ? WHERE id = ?').run(mode, assistantNow, conversation.id);
  conversation.explanation_mode = mode;
  conversation.updated_at = assistantNow;

  return {
    conversation,
    userMessage,
    assistantMessage,
  };
}
