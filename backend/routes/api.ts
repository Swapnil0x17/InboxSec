import crypto from 'node:crypto';
import express from 'express';
import multer from 'multer';
import { z } from 'zod';
import { testAiProviderById } from '../ai/connectionTester.ts';
import {
  askCopilot,
  clearAllConversations,
  clearInvestigationConversations,
  createConversation,
  deleteConversation,
  getConversationWithMessages,
  listConversations,
} from '../ai/copilotService.ts';
import { getAiPreferences, listAllModels, listModelsForProvider, updateAiPreferences } from '../ai/modelRegistry.ts';
import { COPILOT_SUGGESTED_QUESTIONS } from '../ai/promptManager.ts';
import { listSupportedProviderTemplates } from '../ai/providerRegistry.ts';
import {
  createAiProvider,
  deleteAiProviderOrSecret,
  getAiProvider,
  listAiProviders,
  updateAiProvider,
} from '../ai/providerService.ts';
import { isSecretEncryptionConfigured, scrubSecretsFromError } from '../ai/secretManager.ts';
import { clearAiUsageLogs, getAiUsageSummary } from '../ai/usageTracker.ts';
import {
  addAnalystFeedback,
  addAnalystNote,
  deleteInvestigation,
  getAllEvidenceItems,
  getDashboardStats,
  getDataDirs,
  getDb,
  getGlobalGraphData,
  getGlobalIndicatorMemory,
  getInvestigation,
  getInvestigationDetail,
  getSetting,
  listInvestigations,
  saveWhatIfDecisions,
  setSetting,
  writeAuditLog,
} from '../db/database.ts';
import { getAiConfig, testAiProviderConnection } from '../services/aiAnalysisService.ts';
import { runLabeledEvaluation } from '../services/evaluationService.ts';
import { analyzeHeaders } from '../services/headerForensicsService.ts';
import {
  createInvestigationRecord,
  investigationEmitter,
  requestCancelInvestigation,
  runInvestigationPipeline,
} from '../services/pipelineOrchestrator.ts';
import { analyzeAttachmentWithPython, checkPythonAvailability, parseEmailWithPython } from '../services/pythonRunner.ts';
import { buildHtmlReport, buildPdfReport } from '../services/reportService.ts';
import { calculateRiskAssessment } from '../services/riskScoringService.ts';
import { getThreatIntelProviders } from '../services/threatIntelService.ts';
import { listToolsWithHealth, setToolEnabled } from '../services/toolRegistry.ts';
import { analyzeUrls, inspectUrlRedirectsSafely } from '../services/urlIntelligenceService.ts';
import type { AiProviderKind, FindingRecord, SourceType } from '../types.ts';

const MAX_UPLOAD_BYTES = (Number(process.env.INBOXSEC_MAX_UPLOAD_MB) || 15) * 1024 * 1024;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: 1 },
});

// Simple per-IP sliding window rate limiter for API protection
const rateHits = new Map<string, number[]>();
function rateLimit(req: express.Request, res: express.Response, next: express.NextFunction) {
  const ip = req.ip || 'local';
  const now = Date.now();
  const windowMs = 60_000;
  const maxReq = 240;
  const hits = (rateHits.get(ip) || []).filter((t) => now - t < windowMs);
  hits.push(now);
  rateHits.set(ip, hits);
  if (hits.length > maxReq) {
    res.status(429).json({ error: 'Rate limit exceeded. Please wait before issuing more requests.' });
    return;
  }
  next();
}

const createJsonSchema = z.object({
  source_type: z.enum(['eml_file', 'raw_email', 'raw_headers', 'body_text', 'url_only', 'attachment_only']),
  content: z.string().min(1, 'Input content cannot be empty'),
  filename: z.string().optional(),
  ai_consent: z.boolean().optional().default(false),
  external_lookup_consent: z.boolean().optional().default(false),
});

export function createApiRouter(): express.Router {
  const router = express.Router();
  router.use(rateLimit);

  // Health
  router.get('/health', async (_req, res) => {
    const py = await checkPythonAvailability();
    const { DB_PATH } = getDataDirs();
    let dbOk = false;
    try {
      getDb().prepare('SELECT 1').get();
      dbOk = true;
    } catch {
      dbOk = false;
    }
    res.json({
      status: dbOk && py.available ? 'healthy' : 'degraded',
      timestamp_utc: new Date().toISOString(),
      database: { connected: dbOk, path: DB_PATH },
      python_forensics: py,
      memory_mb: Math.round(process.memoryUsage().rss / (1024 * 1024)),
      node_version: process.version,
    });
  });

  // Dashboard
  router.get('/dashboard', (_req, res) => {
    res.json(getDashboardStats());
  });

  // Notifications / recent pipeline events
  router.get('/notifications', (_req, res) => {
    const db = getDb();
    const events = db
      .prepare('SELECT * FROM investigation_events ORDER BY created_at DESC LIMIT 20')
      .all();
    res.json({ events });
  });

  // Create Investigation (JSON or Multipart Upload)
  router.post('/investigations', (req, res) => {
    upload.single('file')(req, res, async (uploadErr) => {
      if (uploadErr) {
        if (uploadErr instanceof multer.MulterError && uploadErr.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({ error: `Uploaded file exceeds maximum allowed size (${Math.round(MAX_UPLOAD_BYTES / 1024 / 1024)} MB).` });
          return;
        }
        res.status(400).json({ error: uploadErr.message || 'File upload failed.' });
        return;
      }

      try {
        let sourceType: SourceType;
        let rawBuffer: Buffer;
        let filename: string | null = null;
        let aiConsent = false;
        let externalLookupConsent = false;

        if (req.file) {
          const modeParam = String(req.body?.source_type || '');
          const origName = req.file.originalname || 'sample.bin';
          const ext = origName.toLowerCase().split('.').pop() || '';
          const allowedEmailExt = ext === 'eml' || ext === 'msg' || ext === 'txt';
          sourceType = modeParam === 'attachment_only' ? 'attachment_only' : allowedEmailExt ? 'eml_file' : 'attachment_only';
          filename = origName;
          rawBuffer = req.file.buffer;
          if (rawBuffer.length === 0) {
            res.status(400).json({ error: 'Uploaded file is empty (0 bytes).' });
            return;
          }
          aiConsent = req.body?.ai_consent === 'true' || req.body?.ai_consent === true;
          externalLookupConsent = req.body?.external_lookup_consent === 'true' || req.body?.external_lookup_consent === true;
        } else {
          const parsedBody = createJsonSchema.safeParse(req.body);
          if (!parsedBody.success) {
            res.status(400).json({ error: parsedBody.error.issues[0]?.message || 'Invalid investigation payload.' });
            return;
          }
          const data = parsedBody.data;
          if (Buffer.byteLength(data.content, 'utf8') > MAX_UPLOAD_BYTES) {
            res.status(413).json({ error: 'Submitted text payload exceeds maximum allowed size limit.' });
            return;
          }
          sourceType = data.source_type;
          rawBuffer = Buffer.from(data.content, 'utf8');
          filename = data.filename || null;
          aiConsent = data.ai_consent;
          externalLookupConsent = data.external_lookup_consent;
        }

        const { id, duplicateOfId } = createInvestigationRecord({
          sourceType,
          filename,
          rawBuffer,
          aiConsent,
          externalLookupConsent,
        });

        // Execute pipeline asynchronously so client can stream real progress via SSE
        void runInvestigationPipeline(id);

        res.status(201).json({
          id,
          status: 'QUEUED',
          duplicate_of_id: duplicateOfId,
        });
      } catch (err) {
        res.status(500).json({ error: (err as Error).message });
      }
    });
  });

  router.get('/investigations', (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 100));
    res.json({ investigations: listInvestigations(limit) });
  });

  router.get('/investigations/:id', (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json(detail);
  });

  router.delete('/investigations/:id', (req, res) => {
    const ok = deleteInvestigation(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json({ deleted: true, id: req.params.id });
  });

  router.post('/investigations/:id/retry', (req, res) => {
    const inv = getInvestigation(req.params.id);
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    void runInvestigationPipeline(inv.id);
    res.json({ id: inv.id, status: 'QUEUED', message: 'Investigation retry scheduled.' });
  });

  router.post('/investigations/:id/analyze', (req, res) => {
    const inv = getInvestigation(req.params.id);
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    void runInvestigationPipeline(inv.id);
    res.json({ id: inv.id, status: 'QUEUED', message: 'Investigation analysis scheduled.' });
  });

  router.post('/investigations/:id/feedback', (req, res) => {
    const inv = getInvestigation(req.params.id);
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    const schema = z.object({
      verdict: z.string().min(1).max(80),
      false_positive: z.boolean().optional().default(false),
      false_negative: z.boolean().optional().default(false),
      override_risk_level: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL', 'UNKNOWN']).nullable().optional().default(null),
      rationale: z.string().max(2000).optional().default(''),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid feedback payload.' });
      return;
    }
    const feedback = addAnalystFeedback({
      investigationId: inv.id,
      verdict: parsed.data.verdict,
      falsePositive: parsed.data.false_positive,
      falseNegative: parsed.data.false_negative,
      overrideRiskLevel: parsed.data.override_risk_level,
      rationale: parsed.data.rationale,
    });
    res.status(201).json({ feedback });
  });

  router.post('/investigations/:id/notes', (req, res) => {
    const inv = getInvestigation(req.params.id);
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    const schema = z.object({
      note: z.string().min(1).max(4000),
      author: z.string().max(80).optional().default('local_analyst'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Note text is required.' });
      return;
    }
    const note = addAnalystNote(inv.id, parsed.data.note, parsed.data.author);
    res.status(201).json({ note });
  });

  router.post('/investigations/:id/what-if', (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    const schema = z.object({
      decisions: z.array(
        z.object({
          finding_id: z.string().min(1),
          state: z.enum(['ACCEPTED', 'REJECTED', 'UNCERTAIN']),
        })
      ),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid What-If payload.' });
      return;
    }
    saveWhatIfDecisions(detail.investigation.id, parsed.data.decisions);

    const decisionMap = new Map(parsed.data.decisions.map((d) => [d.finding_id, d.state]));
    const simulatedFindings: FindingRecord[] = [];
    for (const f of detail.findings) {
      const state = decisionMap.get(f.id) || 'ACCEPTED';
      if (state === 'REJECTED') {
        simulatedFindings.push({ ...f, verification_status: 'REJECTED' });
      } else if (state === 'UNCERTAIN') {
        simulatedFindings.push({
          ...f,
          confidence: 'LOW',
          score_impact: Math.round(f.score_impact * 0.5),
        });
      } else {
        simulatedFindings.push(f);
      }
    }

    const simulated = calculateRiskAssessment({
      sourceType: detail.investigation.source_type,
      findings: simulatedFindings,
      authResults: detail.authResults,
      hasUrls: detail.urls.length > 0,
      hasAttachments: detail.attachments.length > 0,
      hasBody: Boolean(detail.email?.body_text || detail.email?.body_html_raw),
    });

    res.json({
      original: detail.riskAssessment,
      simulated,
      decisions: parsed.data.decisions,
    });
  });

  router.post('/investigations/:id/cancel', (req, res) => {
    const inv = getInvestigation(req.params.id);
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    requestCancelInvestigation(inv.id);
    res.json({ id: inv.id, status: 'CANCELLED' });
  });

  router.get('/investigations/:id/status', (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json({
      id: detail.investigation.id,
      status: detail.investigation.status,
      current_stage: detail.investigation.current_stage,
      completed_stages: detail.investigation.completed_stages,
      failed_stages: detail.investigation.failed_stages,
      events: detail.events,
    });
  });

  // Real-time Server-Sent Events stream for live pipeline stage updates
  router.get('/investigations/:id/stream', (req, res) => {
    const inv = getInvestigation(req.params.id);
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    res.write(`data: ${JSON.stringify({ type: 'snapshot', status: inv.status, current_stage: inv.current_stage })}\n\n`);

    const listener = (payload: unknown) => {
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    };
    const channel = `inv:${inv.id}`;
    investigationEmitter.on(channel, listener);

    req.on('close', () => {
      investigationEmitter.off(channel, listener);
    });
  });

  router.get('/investigations/:id/findings', (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json({ findings: detail.findings });
  });

  router.get('/investigations/:id/evidence', (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json({ evidence: detail.evidence });
  });

  router.get('/investigations/:id/graph', (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json(detail.graph);
  });

  // Standalone Utility Analysis Endpoints (from API Spec)
  router.post('/email/parse', async (req, res) => {
    const raw = typeof req.body?.raw_email === 'string' ? req.body.raw_email : '';
    if (!raw.trim()) {
      res.status(400).json({ error: 'raw_email string is required.' });
      return;
    }
    try {
      const parsed = await parseEmailWithPython(Buffer.from(raw, 'utf8'));
      res.json(parsed);
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  router.post('/headers/analyze', async (req, res) => {
    const raw = typeof req.body?.raw_headers === 'string' ? req.body.raw_headers : '';
    if (!raw.trim()) {
      res.status(400).json({ error: 'raw_headers string is required.' });
      return;
    }
    try {
      const parsed = await parseEmailWithPython(Buffer.from(`${raw.trim()}\r\n\r\n`, 'utf8'));
      const result = analyzeHeaders('ADHOC-HEADERS', parsed, 'raw_headers');
      res.json({ parsed_headers: parsed.headers, ...result });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  router.post('/urls/analyze', async (req, res) => {
    const urlInput = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    const consent = Boolean(req.body?.external_lookup_consent);
    if (!/^https?:\/\//i.test(urlInput)) {
      res.status(400).json({ error: 'Valid http:// or https:// URL is required.' });
      return;
    }
    const emptyParsed = {
      headers: [],
      from_addr: null,
      to_addrs: [],
      cc_addrs: [],
      bcc_addrs: [],
      subject: null,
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
      extracted_text_urls: [urlInput],
      inline_images: [],
      attachments: [],
      nested_emails: [],
      mime_structure: null,
      parse_warnings: [],
    };
    const result = await analyzeUrls('ADHOC-URL', emptyParsed, [urlInput], consent);
    res.json(result);
  });

  router.post('/urls/inspect-redirects', async (req, res) => {
    const urlInput = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    const consent = Boolean(req.body?.consent);
    if (!consent) {
      res.status(400).json({ error: 'Explicit analyst consent is required before probing outbound redirects.' });
      return;
    }
    if (!/^https?:\/\//i.test(urlInput)) {
      res.status(400).json({ error: 'Valid http:// or https:// URL is required.' });
      return;
    }
    const result = await inspectUrlRedirectsSafely(urlInput);
    res.json(result);
  });

  // =========================
  // AI PROVIDER MANAGEMENT API
  // =========================
  router.get('/ai/providers', (_req, res) => {
    res.json({
      providers: listAiProviders(),
      templates: listSupportedProviderTemplates(),
      encryption_configured: isSecretEncryptionConfigured(),
    });
  });

  router.post('/ai/providers', async (req, res) => {
    const schema = z.object({
      provider_type: z.enum(['gemini', 'openai', 'ollama', 'openai_compatible', 'anthropic', 'groq', 'deepseek', 'mistral', 'xai']),
      name: z.string().min(1).max(80),
      enabled: z.boolean().optional().default(true),
      is_default: z.boolean().optional().default(false),
      base_url: z.string().max(400).nullable().optional(),
      organization: z.string().max(120).nullable().optional(),
      project: z.string().max(120).nullable().optional(),
      default_model: z.string().min(1).max(120),
      temperature: z.number().min(0).max(2).optional(),
      max_output_tokens: z.number().min(64).max(32768).optional(),
      timeout_ms: z.number().min(3000).max(120000).optional(),
      retry_count: z.number().min(0).max(3).optional(),
      allow_local_endpoint: z.boolean().optional().default(false),
      api_key: z.string().max(500).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid provider configuration.' });
      return;
    }
    try {
      const provider = await createAiProvider(parsed.data);
      res.status(201).json({ provider });
    } catch (err) {
      res.status(400).json({ error: scrubSecretsFromError((err as Error).message, parsed.data.api_key) });
    }
  });

  router.put('/ai/providers/:providerId', async (req, res) => {
    const schema = z.object({
      name: z.string().min(1).max(80).optional(),
      enabled: z.boolean().optional(),
      is_default: z.boolean().optional(),
      base_url: z.string().max(400).nullable().optional(),
      organization: z.string().max(120).nullable().optional(),
      project: z.string().max(120).nullable().optional(),
      default_model: z.string().min(1).max(120).optional(),
      temperature: z.number().min(0).max(2).optional(),
      max_output_tokens: z.number().min(64).max(32768).optional(),
      timeout_ms: z.number().min(3000).max(120000).optional(),
      retry_count: z.number().min(0).max(3).optional(),
      allow_local_endpoint: z.boolean().optional(),
      api_key: z.string().max(500).nullable().optional(),
      delete_secret: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid provider update payload.' });
      return;
    }
    try {
      const provider = await updateAiProvider(req.params.providerId, parsed.data);
      res.json({ provider });
    } catch (err) {
      const msg = scrubSecretsFromError((err as Error).message, parsed.data.api_key);
      res.status(msg.includes('not found') ? 404 : 400).json({ error: msg });
    }
  });

  router.delete('/ai/providers/:providerId', (req, res) => {
    try {
      const result = deleteAiProviderOrSecret(req.params.providerId);
      res.json(result);
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  router.post('/ai/providers/:providerId/test', async (req, res) => {
    try {
      const result = await testAiProviderById(req.params.providerId);
      res.json(result);
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  router.get('/ai/providers/:providerId/models', async (req, res) => {
    const provider = getAiProvider(req.params.providerId);
    if (!provider) {
      res.status(404).json({ error: 'AI provider not found.' });
      return;
    }
    const refresh = req.query.refresh !== 'false';
    const models = await listModelsForProvider(provider, refresh);
    res.json({ provider_id: provider.id, models });
  });

  router.get('/ai/models', async (req, res) => {
    const refresh = req.query.refresh === 'true';
    const models = await listAllModels(refresh);
    res.json({ models });
  });

  router.get('/ai/preferences', (_req, res) => {
    res.json({ preferences: getAiPreferences() });
  });

  router.put('/ai/preferences', (req, res) => {
    const schema = z.object({
      mode: z.enum(['simple', 'advanced']).optional(),
      default_provider_id: z.string().min(1).optional(),
      default_model: z.string().min(1).optional(),
      fallback_provider_id: z.string().nullable().optional(),
      fallback_model: z.string().nullable().optional(),
      investigation_provider_id: z.string().nullable().optional(),
      investigation_model: z.string().nullable().optional(),
      chatbot_provider_id: z.string().nullable().optional(),
      chatbot_model: z.string().nullable().optional(),
      verification_provider_id: z.string().nullable().optional(),
      verification_model: z.string().nullable().optional(),
      report_provider_id: z.string().nullable().optional(),
      report_model: z.string().nullable().optional(),
      temperature: z.number().min(0).max(2).optional(),
      max_output_tokens: z.number().min(64).max(32768).optional(),
      timeout_ms: z.number().min(3000).max(120000).optional(),
      retry_count: z.number().min(0).max(3).optional(),
      context_max_findings: z.number().min(5).max(100).optional(),
      system_prompt_custom: z.string().max(2000).optional(),
      local_only_mode: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid AI preferences.' });
      return;
    }
    const updated = updateAiPreferences(parsed.data);
    res.json({ preferences: updated });
  });

  // =========================
  // INBOXSEC AI COPILOT API
  // =========================
  router.get('/ai/copilot/suggestions', (_req, res) => {
    res.json({ suggestions: COPILOT_SUGGESTED_QUESTIONS });
  });

  router.get('/ai/conversations', (req, res) => {
    const investigationId = String(req.query.investigation_id || '').trim();
    if (!investigationId) {
      res.status(400).json({ error: 'investigation_id query parameter is required.' });
      return;
    }
    res.json({ conversations: listConversations(investigationId) });
  });

  router.post('/ai/conversations', (req, res) => {
    const schema = z.object({
      investigation_id: z.string().min(1),
      title: z.string().max(120).optional(),
      explanation_mode: z.enum(['beginner', 'analyst']).optional().default('analyst'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid conversation payload.' });
      return;
    }
    try {
      const conversation = createConversation(
        parsed.data.investigation_id,
        parsed.data.title || 'New Copilot Session',
        parsed.data.explanation_mode
      );
      res.status(201).json({ conversation });
    } catch (err) {
      res.status(404).json({ error: (err as Error).message });
    }
  });

  router.get('/ai/conversations/:id', (req, res) => {
    const conv = getConversationWithMessages(req.params.id);
    if (!conv) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    res.json(conv);
  });

  router.delete('/ai/conversations/:id', (req, res) => {
    const ok = deleteConversation(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    res.json({ deleted: true, id: req.params.id });
  });

  router.post('/ai/chat', async (req, res) => {
    const schema = z.object({
      investigation_id: z.string().min(1),
      conversation_id: z.string().optional(),
      question: z.string().min(1).max(2000),
      explanation_mode: z.enum(['beginner', 'analyst']).optional().default('analyst'),
      ai_consent: z.boolean().optional().default(false),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Question and investigation_id are required.' });
      return;
    }
    const detail = getInvestigationDetail(parsed.data.investigation_id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    try {
      const result = await askCopilot({
        investigationId: detail.investigation.id,
        conversationId: parsed.data.conversation_id,
        question: parsed.data.question,
        explanationMode: parsed.data.explanation_mode,
        aiConsent: Boolean(parsed.data.ai_consent || detail.investigation.ai_consent),
      });
      res.json({
        conversation: result.conversation,
        user_message: result.userMessage,
        assistant_message: result.assistantMessage,
        // Legacy convenience fields preserved for backward compatibility
        answer: result.assistantMessage.content,
        cited_refs: result.assistantMessage.citations.map((c) => c.label),
        citations: result.assistantMessage.citations,
        mode: result.assistantMessage.mode,
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  router.post('/ai/chat/stream', async (req, res) => {
    const schema = z.object({
      investigation_id: z.string().min(1),
      conversation_id: z.string().optional(),
      question: z.string().min(1).max(2000),
      explanation_mode: z.enum(['beginner', 'analyst']).optional().default('analyst'),
      ai_consent: z.boolean().optional().default(false),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid chat stream payload.' });
      return;
    }
    const detail = getInvestigationDetail(parsed.data.investigation_id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    try {
      const result = await askCopilot({
        investigationId: detail.investigation.id,
        conversationId: parsed.data.conversation_id,
        question: parsed.data.question,
        explanationMode: parsed.data.explanation_mode,
        aiConsent: Boolean(parsed.data.ai_consent || detail.investigation.ai_consent),
        onStreamChunk: (delta) => {
          res.write(`data: ${JSON.stringify({ type: 'chunk', delta })}\n\n`);
        },
      });
      res.write(
        `data: ${JSON.stringify({
          type: 'done',
          conversation: result.conversation,
          user_message: result.userMessage,
          assistant_message: result.assistantMessage,
        })}\n\n`
      );
      res.end();
    } catch (err) {
      res.write(`data: ${JSON.stringify({ type: 'error', error: (err as Error).message })}\n\n`);
      res.end();
    }
  });

  // =========================
  // AI USAGE & PRIVACY CONTROLS
  // =========================
  router.get('/ai/usage', (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 100));
    res.json(getAiUsageSummary(limit));
  });

  router.delete('/ai/usage', (_req, res) => {
    clearAiUsageLogs();
    writeAuditLog('CLEAR_AI_USAGE', null, {});
    res.json({ cleared: true });
  });

  router.delete('/privacy/conversations', (req, res) => {
    const investigationId = req.query.investigation_id ? String(req.query.investigation_id) : null;
    if (investigationId) {
      clearInvestigationConversations(investigationId);
    } else {
      clearAllConversations();
    }
    res.json({ cleared: true, investigation_id: investigationId });
  });

  router.delete('/privacy/investigations', (_req, res) => {
    const all = listInvestigations(500);
    for (const inv of all) {
      deleteInvestigation(inv.id);
    }
    writeAuditLog('CLEAR_ALL_INVESTIGATIONS', null, { count: all.length });
    res.json({ cleared: true, deleted_count: all.length });
  });

  router.post('/attachments/analyze', (req, res) => {
    upload.single('file')(req, res, async (uploadErr) => {
      if (uploadErr || !req.file) {
        res.status(400).json({ error: uploadErr?.message || 'File upload is required.' });
        return;
      }
      try {
        const meta = await analyzeAttachmentWithPython(
          req.file.buffer,
          req.file.originalname || 'sample.bin',
          req.file.mimetype || 'application/octet-stream'
        );
        const { content_base64: _drop, ...safeMeta } = meta;
        res.json({ sha256: crypto.createHash('sha256').update(req.file.buffer).digest('hex'), analysis: safeMeta });
      } catch (err) {
        res.status(500).json({ error: (err as Error).message });
      }
    });
  });

  // Reports
  router.get('/reports/:id', (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json({
      investigation_id: detail.investigation.id,
      html_preview: buildHtmlReport(detail),
    });
  });

  router.get('/reports/:id/download', async (req, res) => {
    const detail = getInvestigationDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    const format = String(req.query.format || 'html').toLowerCase();
    writeAuditLog('DOWNLOAD_REPORT', detail.investigation.id, { format });
    if (format === 'pdf') {
      const pdfBuf = await buildPdfReport(detail);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${detail.investigation.id}_report.pdf"`);
      res.send(pdfBuf);
      return;
    }
    const html = buildHtmlReport(detail);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${detail.investigation.id}_report.html"`);
    res.send(html);
  });

  // Global Graph & Evidence Center
  router.get('/graph', (_req, res) => {
    res.json(getGlobalGraphData());
  });

  router.get('/evidence', (_req, res) => {
    res.json({ evidence: getAllEvidenceItems() });
  });

  // Tools & Threat Intel
  router.get('/tools', async (_req, res) => {
    res.json({ tools: await listToolsWithHealth(false) });
  });

  router.get('/tools/health', async (_req, res) => {
    res.json({ tools: await listToolsWithHealth(true) });
  });

  router.post('/tools/:toolId/toggle', (req, res) => {
    const enabled = Boolean(req.body?.enabled);
    setToolEnabled(req.params.toolId, enabled);
    writeAuditLog('TOGGLE_TOOL', req.params.toolId, { enabled });
    res.json({ tool_id: req.params.toolId, enabled });
  });

  router.get('/threat-intel/providers', (_req, res) => {
    res.json({ providers: getThreatIntelProviders() });
  });

  router.get('/memory/indicators', (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
    res.json({ indicators: getGlobalIndicatorMemory(limit) });
  });

  router.get('/evaluation', async (_req, res) => {
    try {
      res.json(await runLabeledEvaluation());
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  router.post('/evaluation/run', async (_req, res) => {
    try {
      const report = await runLabeledEvaluation();
      writeAuditLog('RUN_EVALUATION', null, { f1: report.metrics.f1, total_cases: report.total_cases });
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  // Settings (never exposes actual API keys to frontend)
  router.get('/settings', (_req, res) => {
    const aiConfig = getAiConfig();
    const retentionDays = getSetting<number>('retention_days', Number(process.env.INBOXSEC_RETENTION_DAYS || 30));
    const defaultExternalConsent = getSetting<boolean>('default_external_consent', false);
    const defaultAiConsent = getSetting<boolean>('default_ai_consent', false);
    const analysisConfig = getSetting<{
      url_lookups_enabled: boolean;
      attachment_static_enabled: boolean;
      redirect_probe_default: boolean;
      max_findings_display: number;
    }>('analysis_config', {
      url_lookups_enabled: true,
      attachment_static_enabled: true,
      redirect_probe_default: false,
      max_findings_display: 50,
    });

    res.json({
      ai_config: aiConfig,
      ai_preferences: getAiPreferences(),
      analysis_config: analysisConfig,
      retention_days: retentionDays,
      default_external_consent: defaultExternalConsent,
      default_ai_consent: defaultAiConsent,
      encryption_configured: isSecretEncryptionConfigured(),
      secrets_status: {
        gemini_configured: Boolean(process.env.GEMINI_API_KEY),
        openai_configured: Boolean(process.env.OPENAI_API_KEY),
        anthropic_configured: Boolean(process.env.ANTHROPIC_API_KEY),
        groq_configured: Boolean(process.env.GROQ_API_KEY),
        virustotal_configured: Boolean(process.env.VIRUSTOTAL_API_KEY),
        gsb_configured: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY),
        abuseipdb_configured: Boolean(process.env.ABUSEIPDB_API_KEY),
        secrets_encryption_key: isSecretEncryptionConfigured(),
      },
      limits: {
        max_upload_mb: Number(process.env.INBOXSEC_MAX_UPLOAD_MB || 15),
        evidence_max_mb: Number(process.env.INBOXSEC_EVIDENCE_MAX_MB || 250),
      },
    });
  });

  router.put('/settings', async (req, res) => {
    const { ai_config, analysis_config, retention_days, default_external_consent, default_ai_consent } = req.body || {};
    if (ai_config && typeof ai_config === 'object') {
      setSetting('ai_config', {
        provider: ai_config.provider || 'gemini',
        model: String(ai_config.model || 'gemini-4-hydrogen'),
        ollamaBaseUrl: String(ai_config.ollamaBaseUrl || 'http://localhost:11434'),
        openaiBaseUrl: String(ai_config.openaiBaseUrl || ''),
      });
      if (ai_config.provider && ai_config.provider !== 'none') {
        const providers = listAiProviders();
        const target = providers.find((p) => p.provider_type === (ai_config.provider as AiProviderKind));
        if (target) {
          await updateAiProvider(target.id, {
            enabled: true,
            is_default: true,
            default_model: String(ai_config.model || target.default_model),
            ...(ai_config.provider === 'ollama' && ai_config.ollamaBaseUrl
              ? { base_url: String(ai_config.ollamaBaseUrl), allow_local_endpoint: true }
              : {}),
            ...(ai_config.provider === 'openai_compatible' && ai_config.openaiBaseUrl !== undefined
              ? { base_url: String(ai_config.openaiBaseUrl) }
              : {}),
          }).catch(() => {});
        }
      }
    }
    if (analysis_config && typeof analysis_config === 'object') {
      setSetting('analysis_config', {
        url_lookups_enabled: Boolean(analysis_config.url_lookups_enabled ?? true),
        attachment_static_enabled: Boolean(analysis_config.attachment_static_enabled ?? true),
        redirect_probe_default: Boolean(analysis_config.redirect_probe_default ?? false),
        max_findings_display: Math.min(200, Math.max(10, Number(analysis_config.max_findings_display || 50))),
      });
    }
    if (typeof retention_days === 'number' && retention_days >= 1 && retention_days <= 3650) {
      setSetting('retention_days', retention_days);
    }
    if (typeof default_external_consent === 'boolean') {
      setSetting('default_external_consent', default_external_consent);
    }
    if (typeof default_ai_consent === 'boolean') {
      setSetting('default_ai_consent', default_ai_consent);
    }
    writeAuditLog('UPDATE_SETTINGS', null, { updated: true });
    res.json({ saved: true });
  });

  router.post('/settings/test-ai', async (req, res) => {
    const current = getAiConfig();
    const candidate = req.body?.ai_config ? { ...current, ...req.body.ai_config } : current;
    const result = await testAiProviderConnection(candidate);
    res.json(result);
  });

  return router;
}
