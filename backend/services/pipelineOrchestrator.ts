import crypto from 'node:crypto';
import EventEmitter from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import {
  addInvestigationEvent,
  generateInvestigationId,
  getDataDirs,
  getDb,
  getInvestigation,
  getSetting,
  writeAuditLog,
} from '../db/database.ts';
import type {
  AttachmentRecord,
  AuthResultRecord,
  FindingRecord,
  InvestigationStatus,
  ParsedEmailData,
  SourceType,
  ThreatIntelResultRecord,
  UrlRecord,
} from '../types.ts';
import { runAiAndVerification } from './aiAnalysisService.ts';
import { analyzeAttachments } from './attachmentLabService.ts';
import { analyzeAuthentication } from './authAnalysisService.ts';
import { buildCorrelationAndCampaigns } from './correlationService.ts';
import { analyzeHeaders, extractDomainFromAddress, extractEmailAddress } from './headerForensicsService.ts';
import { analyzeAttachmentWithPython, parseEmailWithPython } from './pythonRunner.ts';
import { calculateRiskAssessment } from './riskScoringService.ts';
import { analyzeUrls } from './urlIntelligenceService.ts';

export const investigationEmitter = new EventEmitter();
investigationEmitter.setMaxListeners(100);

const activeCancellations = new Set<string>();

export function requestCancelInvestigation(investigationId: string) {
  activeCancellations.add(investigationId);
  const db = getDb();
  const inv = getInvestigation(investigationId);
  if (inv && !['COMPLETED', 'FAILED', 'PARTIALLY_COMPLETED', 'CANCELLED'].includes(inv.status)) {
    db.prepare('UPDATE investigations SET status = ?, current_stage = ?, updated_at = ? WHERE id = ?').run(
      'CANCELLED',
      'CANCELLED',
      new Date().toISOString(),
      investigationId
    );
    const evt = addInvestigationEvent(investigationId, 'CANCELLED', 'CANCELLED', 'Investigation cancelled by operator.');
    investigationEmitter.emit(`inv:${investigationId}`, { type: 'status', status: 'CANCELLED', event: evt });
  }
}

export interface CreateInvestigationInput {
  sourceType: SourceType;
  filename?: string | null;
  declaredMime?: string | null;
  rawBuffer: Buffer;
  rawText?: string;
  aiConsent: boolean;
  externalLookupConsent: boolean;
}

export function createInvestigationRecord(input: CreateInvestigationInput): { id: string; duplicateOfId: string | null } {
  const db = getDb();
  const id = generateInvestigationId();
  const now = new Date().toISOString();
  const sha256 = crypto.createHash('sha256').update(input.rawBuffer).digest('hex');

  const dupRow = db
    .prepare('SELECT id FROM investigations WHERE evidence_sha256 = ? ORDER BY created_at ASC LIMIT 1')
    .get(sha256) as { id: string } | undefined;
  const duplicateOfId = dupRow ? dupRow.id : null;

  const { EVIDENCE_DIR } = getDataDirs();
  const invDir = path.resolve(EVIDENCE_DIR, id);
  if (!invDir.startsWith(EVIDENCE_DIR + path.sep)) {
    throw new Error('Unsafe evidence directory path.');
  }
  fs.mkdirSync(invDir, { recursive: true });

  const safeName = (input.filename || `${input.sourceType}.evidence`).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 100);
  const evPath = path.resolve(invDir, `${sha256.slice(0, 12)}_${safeName}`);
  if (!evPath.startsWith(invDir + path.sep)) {
    throw new Error('Path traversal blocked while storing original evidence.');
  }
  fs.writeFileSync(evPath, input.rawBuffer);

  const retentionDays = getSetting<number>('retention_days', Number(process.env.INBOXSEC_RETENTION_DAYS || 30));
  const expiresAt = new Date(Date.now() + retentionDays * 86400_000).toISOString();

  db.prepare(
    `INSERT INTO investigations (
      id, status, current_stage, source_type, source_filename,
      ai_consent, external_lookup_consent, evidence_sha256, duplicate_of_id,
      raw_input_text, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    'QUEUED',
    'QUEUED',
    input.sourceType,
    input.filename || null,
    input.aiConsent ? 1 : 0,
    input.externalLookupConsent ? 1 : 0,
    sha256,
    duplicateOfId,
    input.rawBuffer.toString('base64'),
    now,
    now
  );

  db.prepare(
    `INSERT INTO evidence_items (id, investigation_id, evidence_type, sha256, filename, size_bytes, storage_path, retention_expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(crypto.randomUUID(), id, input.sourceType, sha256, safeName, input.rawBuffer.length, evPath, expiresAt, now);

  addInvestigationEvent(
    id,
    'QUEUED',
    'QUEUED',
    duplicateOfId ? `Queued investigation (duplicate evidence of ${duplicateOfId}).` : 'Investigation queued for forensic pipeline.'
  );
  writeAuditLog('CREATE_INVESTIGATION', id, { sourceType: input.sourceType, sha256, duplicateOfId });

  return { id, duplicateOfId };
}

function updateStage(investigationId: string, status: InvestigationStatus, message: string, completedStages: string[], failedStages: string[]) {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(
    'UPDATE investigations SET status = ?, current_stage = ?, completed_stages_json = ?, failed_stages_json = ?, updated_at = ? WHERE id = ?'
  ).run(status, status, JSON.stringify(completedStages), JSON.stringify(failedStages), now, investigationId);
  const evt = addInvestigationEvent(investigationId, status, status, message);
  investigationEmitter.emit(`inv:${investigationId}`, {
    type: 'stage',
    status,
    completedStages,
    failedStages,
    event: evt,
  });
}

export async function runInvestigationPipeline(investigationId: string): Promise<void> {
  const db = getDb();
  const invRow = db.prepare('SELECT * FROM investigations WHERE id = ?').get(investigationId) as Record<string, unknown> | undefined;
  if (!invRow) return;

  const sourceType = invRow.source_type as SourceType;
  const aiConsent = Boolean(invRow.ai_consent);
  const externalConsent = Boolean(invRow.external_lookup_consent);
  const rawBuffer = Buffer.from(String(invRow.raw_input_text || ''), 'base64');
  const sourceFilename = invRow.source_filename ? String(invRow.source_filename) : 'sample.bin';

  const completedStages: string[] = [];
  const failedStages: string[] = [];
  const isCancelled = () => activeCancellations.has(investigationId);

  try {
    db.prepare('DELETE FROM findings WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM urls WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM attachments WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM auth_results WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM threat_intel_results WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM ai_analyses WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM ai_verifications WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM graph_edges WHERE investigation_id = ?').run(investigationId);
    db.prepare('DELETE FROM related_indicators WHERE investigation_id = ?').run(investigationId);

    // STAGE 1: PARSING
    if (isCancelled()) return;
    updateStage(investigationId, 'PARSING', 'Parsing email structure, headers, MIME parts, and raw content...', completedStages, failedStages);

    let parsed: ParsedEmailData;
    let extraUrls: string[] = [];

    if (sourceType === 'url_only') {
      const rawUrlText = rawBuffer.toString('utf8').trim();
      extraUrls = rawUrlText
        .split(/\s+/)
        .map((s) => s.trim())
        .filter((s) => /^https?:\/\//i.test(s));
      parsed = {
        headers: [],
        from_addr: null,
        to_addrs: [],
        cc_addrs: [],
        bcc_addrs: [],
        subject: `URL Investigation (${extraUrls[0] || 'submitted link'})`,
        date_header: null,
        message_id: null,
        reply_to: null,
        return_path: null,
        received_headers: [],
        authentication_results: [],
        received_spf: [],
        dkim_signatures: [],
        mime_version: null,
        content_type: null,
        x_originating_ip: null,
        x_headers: [],
        body_text: rawUrlText,
        body_html_raw: '',
        body_html_sanitized: '',
        html_links: [],
        extracted_text_urls: extraUrls,
        inline_images: [],
        attachments: [],
        nested_emails: [],
        mime_structure: null,
        parse_warnings: [],
      };
    } else if (sourceType === 'attachment_only') {
      const attMeta = await analyzeAttachmentWithPython(rawBuffer, sourceFilename, 'application/octet-stream');
      parsed = {
        headers: [],
        from_addr: null,
        to_addrs: [],
        cc_addrs: [],
        bcc_addrs: [],
        subject: `Attachment Investigation: ${attMeta.safe_filename}`,
        date_header: null,
        message_id: null,
        reply_to: null,
        return_path: null,
        received_headers: [],
        authentication_results: [],
        received_spf: [],
        dkim_signatures: [],
        mime_version: null,
        content_type: null,
        x_originating_ip: null,
        x_headers: [],
        body_text: '',
        body_html_raw: '',
        body_html_sanitized: '',
        html_links: [],
        extracted_text_urls: attMeta.embedded_urls || [],
        inline_images: [],
        attachments: [attMeta],
        nested_emails: [],
        mime_structure: null,
        parse_warnings: [],
      };
    } else if (sourceType === 'body_text') {
      const bodyStr = rawBuffer.toString('utf8');
      const syntheticEmail = Buffer.from(`Subject: (Submitted Body Text)\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${bodyStr}`, 'utf8');
      parsed = await parseEmailWithPython(syntheticEmail);
      parsed.subject = '(Submitted Body Text)';
    } else {
      parsed = await parseEmailWithPython(rawBuffer);
    }

    const rawTextStr = rawBuffer.toString('utf8');
    const rawHeaderSplit = rawTextStr.split(/\r?\n\r?\n/)[0] || '';
    const senderEmail = extractEmailAddress(parsed.from_addr);
    const senderDomain = extractDomainFromAddress(parsed.from_addr);

    db.prepare('UPDATE investigations SET subject = ?, sender_email = ?, sender_domain = ? WHERE id = ?').run(
      parsed.subject || '(No Subject)',
      senderEmail,
      senderDomain,
      investigationId
    );

    const leanParsed: ParsedEmailData = {
      ...parsed,
      attachments: parsed.attachments.map(({ content_base64: _drop, ...rest }) => rest),
    };
    db.prepare(
      `INSERT INTO email_records (investigation_id, raw_headers, parsed_json) VALUES (?, ?, ?)
       ON CONFLICT(investigation_id) DO UPDATE SET raw_headers = excluded.raw_headers, parsed_json = excluded.parsed_json`
    ).run(investigationId, rawHeaderSplit.slice(0, 64_000), JSON.stringify(leanParsed));

    completedStages.push('PARSING');

    // STAGE 2: HEADER ANALYSIS
    if (isCancelled()) return;
    updateStage(investigationId, 'HEADER_ANALYSIS', 'Inspecting sender alignment, Message-ID, and Received routing hops...', completedStages, failedStages);
    let headerFindings: FindingRecord[] = [];
    let originatingIps: string[] = [];
    try {
      const hRes = analyzeHeaders(investigationId, parsed, sourceType);
      headerFindings = hRes.findings;
      originatingIps = hRes.originatingIps;
      completedStages.push('HEADER_ANALYSIS');
    } catch (err) {
      failedStages.push('HEADER_ANALYSIS');
      addInvestigationEvent(investigationId, 'HEADER_ANALYSIS', 'FAILED', `Header analysis error: ${(err as Error).message}`);
    }

    // STAGE 3: AUTHENTICATION ANALYSIS
    if (isCancelled()) return;
    updateStage(investigationId, 'AUTHENTICATION_ANALYSIS', 'Evaluating SPF, DKIM, and DMARC headers and DNS policies...', completedStages, failedStages);
    let authResults: AuthResultRecord[] = [];
    let authFindings: FindingRecord[] = [];
    try {
      const aRes = await analyzeAuthentication(investigationId, parsed, externalConsent);
      authResults = aRes.authResults;
      authFindings = aRes.findings;
      for (const ar of authResults) {
        db.prepare(
          `INSERT INTO auth_results (id, investigation_id, protocol, header_status, dns_record, dns_lookup_status, alignment_status, signing_domain, selector, policy_mode, explanation, limitations_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          ar.id,
          ar.investigation_id,
          ar.protocol,
          ar.header_status,
          ar.dns_record,
          ar.dns_lookup_status,
          ar.alignment_status,
          ar.signing_domain,
          ar.selector,
          ar.policy_mode,
          ar.explanation,
          JSON.stringify(ar.limitations)
        );
      }
      completedStages.push('AUTHENTICATION_ANALYSIS');
    } catch (err) {
      failedStages.push('AUTHENTICATION_ANALYSIS');
      addInvestigationEvent(investigationId, 'AUTHENTICATION_ANALYSIS', 'FAILED', `Auth analysis error: ${(err as Error).message}`);
    }

    // STAGE 4: URL INTELLIGENCE
    if (isCancelled()) return;
    updateStage(investigationId, 'URL_ANALYSIS', 'Extracting URLs, checking lookalike domains, and running threat intelligence...', completedStages, failedStages);
    let urls: UrlRecord[] = [];
    let urlFindings: FindingRecord[] = [];
    const allIntel: ThreatIntelResultRecord[] = [];
    try {
      const uRes = await analyzeUrls(investigationId, parsed, extraUrls, externalConsent);
      urls = uRes.urls;
      urlFindings = uRes.findings;
      allIntel.push(...uRes.threatIntel);
      for (const u of urls) {
        db.prepare(
          `INSERT INTO urls (id, investigation_id, original_url, defanged_url, normalized_url, domain, display_text, text_mismatch, is_shortener, is_ip_url, is_punycode, uses_https, lookalike_target, suspicious_params_json, risk_level, evidence_json, reputation_json, limitations_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          u.id,
          u.investigation_id,
          u.original_url,
          u.defanged_url,
          u.normalized_url,
          u.domain,
          u.display_text,
          u.text_mismatch ? 1 : 0,
          u.is_shortener ? 1 : 0,
          u.is_ip_url ? 1 : 0,
          u.is_punycode ? 1 : 0,
          u.uses_https ? 1 : 0,
          u.lookalike_target,
          JSON.stringify(u.suspicious_params),
          u.risk_level,
          JSON.stringify(u.evidence),
          JSON.stringify(u.reputation),
          JSON.stringify(u.limitations)
        );
      }
      completedStages.push('URL_ANALYSIS');
    } catch (err) {
      failedStages.push('URL_ANALYSIS');
      addInvestigationEvent(investigationId, 'URL_ANALYSIS', 'FAILED', `URL analysis error: ${(err as Error).message}`);
    }

    // STAGE 5: ATTACHMENT LAB
    if (isCancelled()) return;
    updateStage(investigationId, 'ATTACHMENT_ANALYSIS', 'Running safe static inspection on attachments and archives...', completedStages, failedStages);
    let attachments: AttachmentRecord[] = [];
    let attFindings: FindingRecord[] = [];
    try {
      const attRes = await analyzeAttachments(investigationId, parsed.attachments, externalConsent);
      attachments = attRes.attachments;
      attFindings = attRes.findings;
      allIntel.push(...attRes.threatIntel);
      for (const att of attachments) {
        db.prepare(
          `INSERT INTO attachments (id, investigation_id, filename, safe_filename, declared_mime, detected_type, magic_bytes_hex, sha256, size_bytes, metadata_json, archive_entries_json, embedded_urls_json, macro_indicators_json, static_indicators_json, scanner_status, risk_level, limitations_json, stored_path)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          att.id,
          att.investigation_id,
          att.filename,
          att.safe_filename,
          att.declared_mime,
          att.detected_type,
          att.magic_bytes_hex,
          att.sha256,
          att.size_bytes,
          JSON.stringify(att.metadata),
          JSON.stringify(att.archive_entries),
          JSON.stringify(att.embedded_urls),
          JSON.stringify(att.macro_indicators),
          JSON.stringify(att.static_indicators),
          att.scanner_status,
          att.risk_level,
          JSON.stringify(att.limitations),
          att.stored_path
        );
      }
      for (const ev of attRes.evidenceSaved) {
        db.prepare(
          `INSERT INTO evidence_items (id, investigation_id, evidence_type, sha256, filename, size_bytes, storage_path, retention_expires_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          crypto.randomUUID(),
          investigationId,
          'attachment_sample',
          ev.sha256,
          ev.filename,
          ev.size_bytes,
          ev.storage_path,
          new Date(Date.now() + 30 * 86400_000).toISOString(),
          new Date().toISOString()
        );
      }
      completedStages.push('ATTACHMENT_ANALYSIS');
    } catch (err) {
      failedStages.push('ATTACHMENT_ANALYSIS');
      addInvestigationEvent(investigationId, 'ATTACHMENT_ANALYSIS', 'FAILED', `Attachment inspection error: ${(err as Error).message}`);
    }

    for (const ti of allIntel) {
      db.prepare(
        `INSERT INTO threat_intel_results (id, investigation_id, provider, indicator, indicator_type, status, verdict, summary, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(ti.id, ti.investigation_id, ti.provider, ti.indicator, ti.indicator_type, ti.status, ti.verdict, ti.summary, ti.checked_at);
    }

    const deterministicFindings: FindingRecord[] = [...headerFindings, ...authFindings, ...urlFindings, ...attFindings];

    // STAGE 6 & 7: AI ANALYSIS + VERIFICATION AGENT
    if (isCancelled()) return;
    updateStage(investigationId, 'AI_ANALYSIS', 'Generating Explainable Threat Story and verifying AI findings...', completedStages, failedStages);
    let aiFindings: FindingRecord[] = [];
    try {
      const aiRes = await runAiAndVerification({
        investigationId,
        parsed,
        deterministicFindings,
        authResults,
        urls,
        attachments,
        aiConsent,
      });
      aiFindings = aiRes.aiFindings;
      const { id: aiId, provider, model, status, created_at, ...restAi } = aiRes.aiAnalysis;
      db.prepare(
        `INSERT INTO ai_analyses (id, investigation_id, provider, model, status, result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).run(aiId, investigationId, provider, model, status, JSON.stringify(restAi), created_at);

      for (const v of aiRes.aiAnalysis.verifications) {
        db.prepare(
          `INSERT INTO ai_verifications (id, investigation_id, claim, verdict, reason, supporting_refs_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).run(v.id, investigationId, v.claim, v.verdict, v.reason, JSON.stringify(v.supporting_refs), created_at);
      }

      completedStages.push('AI_ANALYSIS');
      completedStages.push('VERIFICATION');
    } catch (err) {
      failedStages.push('AI_ANALYSIS');
      addInvestigationEvent(investigationId, 'AI_ANALYSIS', 'FAILED', `AI analysis error: ${(err as Error).message}`);
    }

    // STAGE 8: CORRELATION & INVESTIGATION MEMORY
    if (isCancelled()) return;
    updateStage(investigationId, 'CORRELATION', 'Correlating indicators across Investigation Memory and campaigns...', completedStages, failedStages);
    let campaignFindings: FindingRecord[] = [];
    try {
      const obsNow = new Date().toISOString();
      const insertIndicator = db.prepare(
        `INSERT INTO related_indicators (id, investigation_id, indicator, indicator_type, observed_at)
         VALUES (?, ?, ?, ?, ?)`
      );
      if (senderEmail) insertIndicator.run(crypto.randomUUID(), investigationId, senderEmail, 'sender_email', obsNow);
      if (senderDomain) insertIndicator.run(crypto.randomUUID(), investigationId, senderDomain, 'sender_domain', obsNow);
      const replyAddr = extractEmailAddress(parsed.reply_to);
      if (replyAddr) insertIndicator.run(crypto.randomUUID(), investigationId, replyAddr, 'reply_to', obsNow);
      for (const ip of originatingIps) insertIndicator.run(crypto.randomUUID(), investigationId, ip, 'ip', obsNow);
      for (const u of urls) insertIndicator.run(crypto.randomUUID(), investigationId, u.domain, 'url_domain', obsNow);
      for (const a of attachments) insertIndicator.run(crypto.randomUUID(), investigationId, a.sha256, 'attachment_sha256', obsNow);

      const cRes = buildCorrelationAndCampaigns({
        investigationId,
        subject: parsed.subject,
        parsed,
        originatingIps,
        urls,
        attachments,
      });
      campaignFindings = cRes.campaignFindings;
      for (const edge of cRes.edges) {
        db.prepare(
          `INSERT INTO graph_edges (id, investigation_id, source_node_id, source_type, source_label, source_risk, target_node_id, target_type, target_label, target_risk, relationship)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          edge.id,
          edge.investigation_id,
          edge.source_node_id,
          edge.source_type,
          edge.source_label,
          edge.source_risk,
          edge.target_node_id,
          edge.target_type,
          edge.target_label,
          edge.target_risk,
          edge.relationship
        );
      }
      completedStages.push('CORRELATION');
    } catch (err) {
      failedStages.push('CORRELATION');
      addInvestigationEvent(investigationId, 'CORRELATION', 'FAILED', `Correlation error: ${(err as Error).message}`);
    }

    const allFindings = [...deterministicFindings, ...aiFindings, ...campaignFindings];
    for (const f of allFindings) {
      db.prepare(
        `INSERT INTO findings (id, investigation_id, module, category, title, description, observed_value, expected_value, severity, confidence, evidence_ref, is_ai_generated, verification_status, verification_note, score_impact, dedup_key, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        f.id,
        f.investigation_id,
        f.module,
        f.category,
        f.title,
        f.description,
        f.observed_value,
        f.expected_value,
        f.severity,
        f.confidence,
        f.evidence_ref,
        f.is_ai_generated ? 1 : 0,
        f.verification_status,
        f.verification_note,
        f.score_impact,
        f.dedup_key,
        f.created_at
      );
    }

    // STAGE 9: RISK SCORING & REPORT PREPARATION
    if (isCancelled()) return;
    updateStage(investigationId, 'REPORT_GENERATION', 'Calculating explainable risk score and preparing report artifacts...', completedStages, failedStages);
    const riskSummary = calculateRiskAssessment({
      sourceType,
      findings: allFindings,
      authResults,
      hasUrls: urls.length > 0,
      hasAttachments: attachments.length > 0,
      hasBody: Boolean(parsed.body_text || parsed.body_html_raw),
    });

    db.prepare(
      `INSERT INTO risk_assessments (investigation_id, result_json) VALUES (?, ?)
       ON CONFLICT(investigation_id) DO UPDATE SET result_json = excluded.result_json`
    ).run(investigationId, JSON.stringify(riskSummary));

    completedStages.push('REPORT_GENERATION');

    const finalStatus: InvestigationStatus = failedStages.length > 0 ? 'PARTIALLY_COMPLETED' : 'COMPLETED';
    const doneAt = new Date().toISOString();
    db.prepare(
      `UPDATE investigations SET status = ?, current_stage = ?, risk_level = ?, risk_score = ?, confidence = ?, completed_stages_json = ?, failed_stages_json = ?, updated_at = ?, completed_at = ? WHERE id = ?`
    ).run(
      finalStatus,
      finalStatus,
      riskSummary.risk_level,
      riskSummary.risk_score,
      riskSummary.confidence,
      JSON.stringify(completedStages),
      JSON.stringify(failedStages),
      doneAt,
      doneAt,
      investigationId
    );

    const finalEvt = addInvestigationEvent(
      investigationId,
      finalStatus,
      finalStatus,
      `Investigation finished (${finalStatus}). Risk: ${riskSummary.risk_level} (${riskSummary.risk_score ?? 'N/A'}/100), Confidence: ${riskSummary.confidence}.`
    );

    investigationEmitter.emit(`inv:${investigationId}`, {
      type: 'completed',
      status: finalStatus,
      riskSummary,
      completedStages,
      failedStages,
      event: finalEvt,
    });
  } catch (fatalErr) {
    const errMsg = (fatalErr as Error).message || 'Unexpected pipeline failure';
    db.prepare(
      'UPDATE investigations SET status = ?, current_stage = ?, error_message = ?, failed_stages_json = ?, updated_at = ? WHERE id = ?'
    ).run('FAILED', 'FAILED', errMsg, JSON.stringify([...failedStages, 'PIPELINE']), new Date().toISOString(), investigationId);
    const evt = addInvestigationEvent(investigationId, 'FAILED', 'FAILED', `Fatal pipeline error: ${errMsg}`);
    investigationEmitter.emit(`inv:${investigationId}`, { type: 'failed', status: 'FAILED', error: errMsg, event: evt });
  } finally {
    activeCancellations.delete(investigationId);
  }
}
