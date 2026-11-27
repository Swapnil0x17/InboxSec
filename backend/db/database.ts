import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AiAnalysisRecord,
  AnalystFeedbackRecord,
  AnalystNoteRecord,
  AttachmentRecord,
  AuthResultRecord,
  EvidenceItemRecord,
  FindingRecord,
  GraphEdge,
  IndicatorMemoryItem,
  InvestigationEventRecord,
  InvestigationRecord,
  ParsedEmailData,
  RiskAssessmentSummary,
  ThreatIntelResultRecord,
  UrlRecord,
  WhatIfDecision,
} from '../types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const EVIDENCE_DIR = path.resolve(DATA_DIR, 'evidence');
const DB_PATH = path.resolve(DATA_DIR, 'inboxsec.db');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

let dbInstance: DatabaseSync | null = null;

export function getDataDirs() {
  return { DATA_DIR, EVIDENCE_DIR, DB_PATH };
}

export function getDb(): DatabaseSync {
  if (dbInstance) return dbInstance;
  const db = new DatabaseSync(DB_PATH);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  runMigrations(db);
  dbInstance = db;
  return db;
}

function runMigrations(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const applied = new Set<number>();
  const rows = db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>;
  for (const r of rows) applied.add(r.version);

  if (!applied.has(1)) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS investigations (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        current_stage TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_filename TEXT,
        subject TEXT,
        sender_email TEXT,
        sender_domain TEXT,
        risk_level TEXT NOT NULL DEFAULT 'UNKNOWN',
        risk_score INTEGER,
        confidence TEXT NOT NULL DEFAULT 'UNKNOWN',
        ai_consent INTEGER NOT NULL DEFAULT 0,
        external_lookup_consent INTEGER NOT NULL DEFAULT 0,
        evidence_sha256 TEXT NOT NULL,
        duplicate_of_id TEXT,
        failed_stages_json TEXT NOT NULL DEFAULT '[]',
        completed_stages_json TEXT NOT NULL DEFAULT '[]',
        error_message TEXT,
        raw_input_text TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS email_records (
        investigation_id TEXT PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
        raw_headers TEXT NOT NULL DEFAULT '',
        parsed_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        module TEXT NOT NULL,
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        observed_value TEXT,
        expected_value TEXT,
        severity TEXT NOT NULL,
        confidence TEXT NOT NULL,
        evidence_ref TEXT NOT NULL,
        is_ai_generated INTEGER NOT NULL DEFAULT 0,
        verification_status TEXT NOT NULL,
        verification_note TEXT,
        score_impact INTEGER NOT NULL DEFAULT 0,
        dedup_key TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS urls (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        original_url TEXT NOT NULL,
        defanged_url TEXT NOT NULL,
        normalized_url TEXT NOT NULL,
        domain TEXT NOT NULL,
        display_text TEXT,
        text_mismatch INTEGER NOT NULL DEFAULT 0,
        is_shortener INTEGER NOT NULL DEFAULT 0,
        is_ip_url INTEGER NOT NULL DEFAULT 0,
        is_punycode INTEGER NOT NULL DEFAULT 0,
        uses_https INTEGER NOT NULL DEFAULT 0,
        lookalike_target TEXT,
        suspicious_params_json TEXT NOT NULL DEFAULT '[]',
        risk_level TEXT NOT NULL,
        evidence_json TEXT NOT NULL DEFAULT '[]',
        reputation_json TEXT NOT NULL DEFAULT '[]',
        limitations_json TEXT NOT NULL DEFAULT '[]'
      );

      CREATE TABLE IF NOT EXISTS attachments (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        filename TEXT NOT NULL,
        safe_filename TEXT NOT NULL,
        declared_mime TEXT NOT NULL,
        detected_type TEXT NOT NULL,
        magic_bytes_hex TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        archive_entries_json TEXT NOT NULL DEFAULT '[]',
        embedded_urls_json TEXT NOT NULL DEFAULT '[]',
        macro_indicators_json TEXT NOT NULL DEFAULT '[]',
        static_indicators_json TEXT NOT NULL DEFAULT '[]',
        scanner_status TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        limitations_json TEXT NOT NULL DEFAULT '[]',
        stored_path TEXT
      );

      CREATE TABLE IF NOT EXISTS auth_results (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        protocol TEXT NOT NULL,
        header_status TEXT NOT NULL,
        dns_record TEXT,
        dns_lookup_status TEXT NOT NULL,
        alignment_status TEXT NOT NULL,
        signing_domain TEXT,
        selector TEXT,
        policy_mode TEXT,
        explanation TEXT NOT NULL,
        limitations_json TEXT NOT NULL DEFAULT '[]'
      );

      CREATE TABLE IF NOT EXISTS threat_intel_results (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        provider TEXT NOT NULL,
        indicator TEXT NOT NULL,
        indicator_type TEXT NOT NULL,
        status TEXT NOT NULL,
        verdict TEXT NOT NULL,
        summary TEXT NOT NULL,
        checked_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_analyses (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        status TEXT NOT NULL,
        result_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS risk_assessments (
        investigation_id TEXT PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
        result_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS graph_edges (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        source_node_id TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_label TEXT NOT NULL,
        source_risk TEXT,
        target_node_id TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_label TEXT NOT NULL,
        target_risk TEXT,
        relationship TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS investigation_events (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        stage TEXT NOT NULL,
        status TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS evidence_items (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        evidence_type TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        filename TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        storage_path TEXT NOT NULL,
        retention_expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tool_configs (
        tool_id TEXT PRIMARY KEY,
        enabled INTEGER NOT NULL DEFAULT 1,
        config_json TEXT NOT NULL DEFAULT '{}',
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        action TEXT NOT NULL,
        target_id TEXT,
        actor TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_investigations_sha256 ON investigations(evidence_sha256);
      CREATE INDEX IF NOT EXISTS idx_findings_inv ON findings(investigation_id);
      CREATE INDEX IF NOT EXISTS idx_urls_inv ON urls(investigation_id);
      CREATE INDEX IF NOT EXISTS idx_urls_domain ON urls(domain);
      CREATE INDEX IF NOT EXISTS idx_attachments_sha ON attachments(sha256);
    `);

    db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
      1,
      'initial_inboxsec_schema',
      new Date().toISOString()
    );
  }

  if (!applied.has(2)) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS ai_verifications (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        claim TEXT NOT NULL,
        verdict TEXT NOT NULL,
        reason TEXT NOT NULL,
        supporting_refs_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS analyst_feedback (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        verdict TEXT NOT NULL,
        false_positive INTEGER NOT NULL DEFAULT 0,
        false_negative INTEGER NOT NULL DEFAULT 0,
        override_risk_level TEXT,
        rationale TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS analyst_notes (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        author TEXT NOT NULL,
        note TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS what_if_overrides (
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        finding_id TEXT NOT NULL,
        state TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (investigation_id, finding_id)
      );

      CREATE TABLE IF NOT EXISTS related_indicators (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        indicator TEXT NOT NULL,
        indicator_type TEXT NOT NULL,
        observed_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_related_ind_val ON related_indicators(indicator, indicator_type);
    `);

    db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
      2,
      'memory_feedback_verifications_whatif',
      new Date().toISOString()
    );
  }

  if (!applied.has(3)) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS ai_providers (
        id TEXT PRIMARY KEY,
        provider_type TEXT NOT NULL,
        name TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        is_default INTEGER NOT NULL DEFAULT 0,
        base_url TEXT,
        organization TEXT,
        project TEXT,
        default_model TEXT NOT NULL,
        temperature REAL NOT NULL DEFAULT 0.2,
        max_output_tokens INTEGER NOT NULL DEFAULT 2048,
        timeout_ms INTEGER NOT NULL DEFAULT 30000,
        retry_count INTEGER NOT NULL DEFAULT 1,
        allow_local_endpoint INTEGER NOT NULL DEFAULT 0,
        last_status TEXT NOT NULL DEFAULT 'NOT_CONFIGURED',
        last_tested_at TEXT,
        last_latency_ms INTEGER,
        last_error TEXT,
        is_builtin INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS encrypted_provider_secrets (
        provider_id TEXT PRIMARY KEY REFERENCES ai_providers(id) ON DELETE CASCADE,
        ciphertext_b64 TEXT NOT NULL,
        iv_b64 TEXT NOT NULL,
        auth_tag_b64 TEXT NOT NULL,
        key_hint TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_models (
        id TEXT PRIMARY KEY,
        provider_id TEXT NOT NULL REFERENCES ai_providers(id) ON DELETE CASCADE,
        model_id TEXT NOT NULL,
        display_name TEXT NOT NULL,
        context_window INTEGER,
        capabilities_json TEXT NOT NULL DEFAULT '[]',
        available INTEGER NOT NULL DEFAULT 1,
        source TEXT NOT NULL DEFAULT 'maintained_catalog',
        discovered_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_preferences (
        id TEXT PRIMARY KEY,
        mode TEXT NOT NULL DEFAULT 'simple',
        default_provider_id TEXT NOT NULL,
        default_model TEXT NOT NULL,
        fallback_provider_id TEXT,
        fallback_model TEXT,
        investigation_provider_id TEXT,
        investigation_model TEXT,
        chatbot_provider_id TEXT,
        chatbot_model TEXT,
        verification_provider_id TEXT,
        verification_model TEXT,
        report_provider_id TEXT,
        report_model TEXT,
        temperature REAL NOT NULL DEFAULT 0.2,
        max_output_tokens INTEGER NOT NULL DEFAULT 2048,
        timeout_ms INTEGER NOT NULL DEFAULT 30000,
        retry_count INTEGER NOT NULL DEFAULT 1,
        context_max_findings INTEGER NOT NULL DEFAULT 30,
        system_prompt_custom TEXT NOT NULL DEFAULT '',
        local_only_mode INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_conversations (
        id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        explanation_mode TEXT NOT NULL DEFAULT 'analyst',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_messages (
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL REFERENCES ai_conversations(id) ON DELETE CASCADE,
        investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        content TEXT NOT NULL,
        provider TEXT,
        model TEXT,
        mode TEXT NOT NULL DEFAULT 'deterministic',
        explanation_mode TEXT NOT NULL DEFAULT 'analyst',
        citations_json TEXT NOT NULL DEFAULT '[]',
        limitations_json TEXT NOT NULL DEFAULT '[]',
        latency_ms INTEGER,
        input_tokens INTEGER,
        output_tokens INTEGER,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_usage (
        id TEXT PRIMARY KEY,
        investigation_id TEXT,
        operation TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        provider_type TEXT NOT NULL,
        model TEXT NOT NULL,
        status TEXT NOT NULL,
        input_tokens INTEGER,
        output_tokens INTEGER,
        estimated_cost_usd REAL,
        latency_ms INTEGER,
        error_message TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_ai_conv_inv ON ai_conversations(investigation_id, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ai_msg_conv ON ai_messages(conversation_id, created_at ASC);
      CREATE INDEX IF NOT EXISTS idx_ai_usage_created ON ai_usage(created_at DESC);
    `);

    const now = new Date().toISOString();
    const insertProv = db.prepare(
      `INSERT OR IGNORE INTO ai_providers (
        id, provider_type, name, enabled, is_default, base_url, default_model,
        temperature, max_output_tokens, timeout_ms, retry_count, allow_local_endpoint,
        last_status, is_builtin, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
    );

    insertProv.run('gemini', 'gemini', 'Google Gemini', 1, 1, null, 'gemini-4-hydrogen', 0.2, 2048, 30000, 1, 0, 'NOT_CONFIGURED', now, now);
    insertProv.run('openai', 'openai', 'OpenAI', 0, 0, null, 'gpt-4o-mini', 0.2, 2048, 30000, 1, 0, 'NOT_CONFIGURED', now, now);
    insertProv.run('ollama', 'ollama', 'Ollama (Local AI)', 0, 0, process.env.OLLAMA_BASE_URL || 'http://localhost:11434', process.env.OLLAMA_MODEL || 'llama3.1', 0.2, 2048, 45000, 1, 1, 'NOT_CONFIGURED', now, now);
    insertProv.run('openai_compatible', 'openai_compatible', 'OpenAI-Compatible API', 0, 0, process.env.OPENAI_BASE_URL || '', process.env.OPENAI_MODEL || 'gpt-4o-mini', 0.2, 2048, 30000, 1, 0, 'NOT_CONFIGURED', now, now);
    insertProv.run('anthropic', 'anthropic', 'Anthropic Claude', 0, 0, null, process.env.ANTHROPIC_MODEL || 'claude-sonnet-4-20250514', 0.2, 2048, 30000, 1, 0, 'NOT_CONFIGURED', now, now);

    db.prepare(
      `INSERT OR IGNORE INTO ai_preferences (
        id, mode, default_provider_id, default_model, temperature, max_output_tokens,
        timeout_ms, retry_count, context_max_findings, system_prompt_custom, local_only_mode, updated_at
      ) VALUES ('default', 'simple', 'gemini', 'gemini-4-hydrogen', 0.2, 2048, 30000, 1, 30, '', 0, ?)`
    ).run(now);

    db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
      3,
      'ai_provider_management_and_copilot',
      now
    );
  }

  if (!applied.has(4)) {
    const now = new Date().toISOString();
    db.prepare(
      `INSERT OR IGNORE INTO ai_providers (
        id, provider_type, name, enabled, is_default, base_url, default_model,
        temperature, max_output_tokens, timeout_ms, retry_count, allow_local_endpoint,
        last_status, is_builtin, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(
      'groq',
      'groq',
      'Groq',
      0,
      0,
      'https://api.groq.com/openai/v1',
      process.env.GROQ_MODEL || 'llama-3.3-70b-versatile',
      0.2,
      2048,
      30000,
      1,
      0,
      'NOT_CONFIGURED',
      now,
      now
    );

    db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
      4,
      'seed_groq_provider',
      now
    );
  }
}

export function generateInvestigationId(): string {
  const db = getDb();
  const year = new Date().getUTCFullYear();
  const prefix = `INBOX-${year}-`;
  const row = db
    .prepare('SELECT id FROM investigations WHERE id LIKE ? ORDER BY id DESC LIMIT 1')
    .get(`${prefix}%`) as { id: string } | undefined;

  let nextNum = 1;
  if (row?.id) {
    const suffix = row.id.slice(prefix.length);
    const parsed = parseInt(suffix, 10);
    if (!Number.isNaN(parsed)) nextNum = parsed + 1;
  }
  return `${prefix}${String(nextNum).padStart(6, '0')}`;
}

export function writeAuditLog(action: string, targetId: string | null, details: Record<string, unknown>, actor = 'local_analyst') {
  const db = getDb();
  db.prepare(
    'INSERT INTO audit_logs (id, action, target_id, actor, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(crypto.randomUUID(), action, targetId, actor, JSON.stringify(details), new Date().toISOString());
}

export function addInvestigationEvent(investigationId: string, stage: string, status: string, message: string): InvestigationEventRecord {
  const db = getDb();
  const evt: InvestigationEventRecord = {
    id: crypto.randomUUID(),
    investigation_id: investigationId,
    stage,
    status,
    message,
    created_at: new Date().toISOString(),
  };
  db.prepare(
    'INSERT INTO investigation_events (id, investigation_id, stage, status, message, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(evt.id, evt.investigation_id, evt.stage, evt.status, evt.message, evt.created_at);
  return evt;
}

export function mapInvestigationRow(row: Record<string, unknown>): InvestigationRecord {
  return {
    id: String(row.id),
    status: row.status as InvestigationRecord['status'],
    current_stage: String(row.current_stage),
    source_type: row.source_type as InvestigationRecord['source_type'],
    source_filename: row.source_filename ? String(row.source_filename) : null,
    subject: row.subject ? String(row.subject) : null,
    sender_email: row.sender_email ? String(row.sender_email) : null,
    sender_domain: row.sender_domain ? String(row.sender_domain) : null,
    risk_level: row.risk_level as InvestigationRecord['risk_level'],
    risk_score: typeof row.risk_score === 'number' ? row.risk_score : null,
    confidence: row.confidence as InvestigationRecord['confidence'],
    ai_consent: Boolean(row.ai_consent),
    external_lookup_consent: Boolean(row.external_lookup_consent),
    evidence_sha256: String(row.evidence_sha256),
    duplicate_of_id: row.duplicate_of_id ? String(row.duplicate_of_id) : null,
    failed_stages: JSON.parse(String(row.failed_stages_json || '[]')),
    completed_stages: JSON.parse(String(row.completed_stages_json || '[]')),
    error_message: row.error_message ? String(row.error_message) : null,
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
    completed_at: row.completed_at ? String(row.completed_at) : null,
  };
}

export function listInvestigations(limit = 100): InvestigationRecord[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM investigations ORDER BY created_at DESC LIMIT ?').all(limit) as Array<Record<string, unknown>>;
  return rows.map(mapInvestigationRow);
}

export function getInvestigation(id: string): InvestigationRecord | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM investigations WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  return row ? mapInvestigationRow(row) : null;
}

export function getIndicatorMemoryForInvestigation(investigationId: string): IndicatorMemoryItem[] {
  const db = getDb();
  const own = db
    .prepare('SELECT DISTINCT indicator, indicator_type FROM related_indicators WHERE investigation_id = ?')
    .all(investigationId) as Array<{ indicator: string; indicator_type: string }>;

  const result: IndicatorMemoryItem[] = [];
  for (const item of own) {
    const matches = db
      .prepare(
        `SELECT investigation_id, observed_at FROM related_indicators
         WHERE indicator = ? AND indicator_type = ?
         ORDER BY observed_at ASC`
      )
      .all(item.indicator, item.indicator_type) as Array<{ investigation_id: string; observed_at: string }>;

    const uniqueInvs = Array.from(new Set(matches.map((m) => m.investigation_id)));
    if (uniqueInvs.length > 0) {
      result.push({
        indicator: item.indicator,
        indicator_type: item.indicator_type,
        observation_count: uniqueInvs.length,
        first_observed: matches[0].observed_at,
        last_observed: matches[matches.length - 1].observed_at,
        related_investigation_ids: uniqueInvs.filter((id) => id !== investigationId),
      });
    }
  }
  return result.sort((a, b) => b.observation_count - a.observation_count);
}

export function getGlobalIndicatorMemory(limit = 50): IndicatorMemoryItem[] {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT indicator, indicator_type,
              COUNT(DISTINCT investigation_id) as cnt,
              MIN(observed_at) as first_obs,
              MAX(observed_at) as last_obs,
              GROUP_CONCAT(DISTINCT investigation_id) as inv_ids
       FROM related_indicators
       GROUP BY indicator, indicator_type
       ORDER BY cnt DESC, last_obs DESC
       LIMIT ?`
    )
    .all(limit) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    indicator: String(r.indicator),
    indicator_type: String(r.indicator_type),
    observation_count: Number(r.cnt),
    first_observed: String(r.first_obs),
    last_observed: String(r.last_obs),
    related_investigation_ids: String(r.inv_ids || '').split(',').filter(Boolean),
  }));
}

export function addAnalystFeedback(payload: {
  investigationId: string;
  verdict: string;
  falsePositive: boolean;
  falseNegative: boolean;
  overrideRiskLevel: string | null;
  rationale: string;
}): AnalystFeedbackRecord {
  const db = getDb();
  const rec: AnalystFeedbackRecord = {
    id: crypto.randomUUID(),
    investigation_id: payload.investigationId,
    verdict: payload.verdict,
    false_positive: payload.falsePositive,
    false_negative: payload.falseNegative,
    override_risk_level: payload.overrideRiskLevel as AnalystFeedbackRecord['override_risk_level'],
    rationale: payload.rationale,
    created_at: new Date().toISOString(),
  };
  db.prepare(
    `INSERT INTO analyst_feedback (id, investigation_id, verdict, false_positive, false_negative, override_risk_level, rationale, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    rec.id,
    rec.investigation_id,
    rec.verdict,
    rec.false_positive ? 1 : 0,
    rec.false_negative ? 1 : 0,
    rec.override_risk_level,
    rec.rationale,
    rec.created_at
  );
  writeAuditLog('ANALYST_FEEDBACK', payload.investigationId, {
    verdict: rec.verdict,
    override: rec.override_risk_level,
  });
  return rec;
}

export function addAnalystNote(investigationId: string, note: string, author = 'local_analyst'): AnalystNoteRecord {
  const db = getDb();
  const rec: AnalystNoteRecord = {
    id: crypto.randomUUID(),
    investigation_id: investigationId,
    author,
    note,
    created_at: new Date().toISOString(),
  };
  db.prepare('INSERT INTO analyst_notes (id, investigation_id, author, note, created_at) VALUES (?, ?, ?, ?, ?)').run(
    rec.id,
    rec.investigation_id,
    rec.author,
    rec.note,
    rec.created_at
  );
  writeAuditLog('ANALYST_NOTE', investigationId, { length: note.length });
  return rec;
}

export function saveWhatIfDecisions(investigationId: string, decisions: WhatIfDecision[]) {
  const db = getDb();
  const now = new Date().toISOString();
  const stmt = db.prepare(
    `INSERT INTO what_if_overrides (investigation_id, finding_id, state, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(investigation_id, finding_id) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`
  );
  for (const d of decisions) {
    stmt.run(investigationId, d.finding_id, d.state, now);
  }
  writeAuditLog('WHAT_IF_SIMULATION', investigationId, { count: decisions.length });
}

export function getInvestigationDetail(id: string) {
  const db = getDb();
  const investigation = getInvestigation(id);
  if (!investigation) return null;

  const emailRow = db.prepare('SELECT raw_headers, parsed_json FROM email_records WHERE investigation_id = ?').get(id) as
    | { raw_headers: string; parsed_json: string }
    | undefined;
  const email: (ParsedEmailData & { raw_headers: string }) | null = emailRow
    ? { ...JSON.parse(emailRow.parsed_json), raw_headers: emailRow.raw_headers }
    : null;

  const findings = (
    db.prepare('SELECT * FROM findings WHERE investigation_id = ? ORDER BY score_impact DESC, created_at ASC').all(id) as Array<
      Record<string, unknown>
    >
  ).map(
    (r): FindingRecord => ({
      id: String(r.id),
      investigation_id: String(r.investigation_id),
      module: String(r.module),
      category: String(r.category),
      title: String(r.title),
      description: String(r.description),
      observed_value: r.observed_value ? String(r.observed_value) : null,
      expected_value: r.expected_value ? String(r.expected_value) : null,
      severity: r.severity as FindingRecord['severity'],
      confidence: r.confidence as FindingRecord['confidence'],
      evidence_ref: String(r.evidence_ref),
      is_ai_generated: Boolean(r.is_ai_generated),
      verification_status: r.verification_status as FindingRecord['verification_status'],
      verification_note: r.verification_note ? String(r.verification_note) : null,
      score_impact: Number(r.score_impact),
      dedup_key: r.dedup_key ? String(r.dedup_key) : null,
      created_at: String(r.created_at),
    })
  );

  const urls = (
    db.prepare('SELECT * FROM urls WHERE investigation_id = ?').all(id) as Array<Record<string, unknown>>
  ).map(
    (r): UrlRecord => ({
      id: String(r.id),
      investigation_id: String(r.investigation_id),
      original_url: String(r.original_url),
      defanged_url: String(r.defanged_url),
      normalized_url: String(r.normalized_url),
      domain: String(r.domain),
      display_text: r.display_text ? String(r.display_text) : null,
      text_mismatch: Boolean(r.text_mismatch),
      is_shortener: Boolean(r.is_shortener),
      is_ip_url: Boolean(r.is_ip_url),
      is_punycode: Boolean(r.is_punycode),
      uses_https: Boolean(r.uses_https),
      lookalike_target: r.lookalike_target ? String(r.lookalike_target) : null,
      suspicious_params: JSON.parse(String(r.suspicious_params_json || '[]')),
      risk_level: r.risk_level as UrlRecord['risk_level'],
      evidence: JSON.parse(String(r.evidence_json || '[]')),
      reputation: JSON.parse(String(r.reputation_json || '[]')),
      limitations: JSON.parse(String(r.limitations_json || '[]')),
    })
  );

  const attachments = (
    db.prepare('SELECT * FROM attachments WHERE investigation_id = ?').all(id) as Array<Record<string, unknown>>
  ).map(
    (r): AttachmentRecord => ({
      id: String(r.id),
      investigation_id: String(r.investigation_id),
      filename: String(r.filename),
      safe_filename: String(r.safe_filename),
      declared_mime: String(r.declared_mime),
      detected_type: String(r.detected_type),
      magic_bytes_hex: String(r.magic_bytes_hex),
      sha256: String(r.sha256),
      size_bytes: Number(r.size_bytes),
      metadata: JSON.parse(String(r.metadata_json || '{}')),
      archive_entries: JSON.parse(String(r.archive_entries_json || '[]')),
      embedded_urls: JSON.parse(String(r.embedded_urls_json || '[]')),
      macro_indicators: JSON.parse(String(r.macro_indicators_json || '[]')),
      static_indicators: JSON.parse(String(r.static_indicators_json || '[]')),
      scanner_status: String(r.scanner_status),
      risk_level: r.risk_level as AttachmentRecord['risk_level'],
      limitations: JSON.parse(String(r.limitations_json || '[]')),
      stored_path: r.stored_path ? String(r.stored_path) : null,
    })
  );

  const authResults = (
    db.prepare('SELECT * FROM auth_results WHERE investigation_id = ?').all(id) as Array<Record<string, unknown>>
  ).map(
    (r): AuthResultRecord => ({
      id: String(r.id),
      investigation_id: String(r.investigation_id),
      protocol: r.protocol as AuthResultRecord['protocol'],
      header_status: r.header_status as AuthResultRecord['header_status'],
      dns_record: r.dns_record ? String(r.dns_record) : null,
      dns_lookup_status: r.dns_lookup_status as AuthResultRecord['dns_lookup_status'],
      alignment_status: r.alignment_status as AuthResultRecord['alignment_status'],
      signing_domain: r.signing_domain ? String(r.signing_domain) : null,
      selector: r.selector ? String(r.selector) : null,
      policy_mode: r.policy_mode ? String(r.policy_mode) : null,
      explanation: String(r.explanation),
      limitations: JSON.parse(String(r.limitations_json || '[]')),
    })
  );

  const threatIntel = (
    db.prepare('SELECT * FROM threat_intel_results WHERE investigation_id = ?').all(id) as Array<Record<string, unknown>>
  ).map(
    (r): ThreatIntelResultRecord => ({
      id: String(r.id),
      investigation_id: String(r.investigation_id),
      provider: String(r.provider),
      indicator: String(r.indicator),
      indicator_type: r.indicator_type as ThreatIntelResultRecord['indicator_type'],
      status: r.status as ThreatIntelResultRecord['status'],
      verdict: String(r.verdict),
      summary: String(r.summary),
      checked_at: String(r.checked_at),
    })
  );

  const aiRow = db
    .prepare('SELECT * FROM ai_analyses WHERE investigation_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(id) as Record<string, unknown> | undefined;
  const aiAnalysis: AiAnalysisRecord | null = aiRow
    ? {
        id: String(aiRow.id),
        investigation_id: String(aiRow.investigation_id),
        provider: String(aiRow.provider),
        model: String(aiRow.model),
        status: aiRow.status as AiAnalysisRecord['status'],
        created_at: String(aiRow.created_at),
        ...JSON.parse(String(aiRow.result_json)),
      }
    : null;

  const riskRow = db.prepare('SELECT result_json FROM risk_assessments WHERE investigation_id = ?').get(id) as
    | { result_json: string }
    | undefined;
  const riskAssessment: RiskAssessmentSummary | null = riskRow ? JSON.parse(riskRow.result_json) : null;

  const events = db
    .prepare('SELECT * FROM investigation_events WHERE investigation_id = ? ORDER BY created_at ASC')
    .all(id) as unknown as InvestigationEventRecord[];

  const evidence = db
    .prepare('SELECT * FROM evidence_items WHERE investigation_id = ? ORDER BY created_at ASC')
    .all(id) as unknown as EvidenceItemRecord[];

  const edgeRows = db.prepare('SELECT * FROM graph_edges WHERE investigation_id = ?').all(id) as Array<Record<string, unknown>>;
  const nodeMap = new Map<string, { id: string; type: string; label: string; risk_level?: string }>();
  const edges: GraphEdge[] = [];
  for (const e of edgeRows) {
    nodeMap.set(String(e.source_node_id), {
      id: String(e.source_node_id),
      type: String(e.source_type),
      label: String(e.source_label),
      risk_level: e.source_risk ? String(e.source_risk) : undefined,
    });
    nodeMap.set(String(e.target_node_id), {
      id: String(e.target_node_id),
      type: String(e.target_type),
      label: String(e.target_label),
      risk_level: e.target_risk ? String(e.target_risk) : undefined,
    });
    edges.push({
      source: String(e.source_node_id),
      target: String(e.target_node_id),
      relationship: String(e.relationship),
    });
  }

  const indicatorMemory = getIndicatorMemoryForInvestigation(id);

  const feedback = (
    db.prepare('SELECT * FROM analyst_feedback WHERE investigation_id = ? ORDER BY created_at DESC').all(id) as Array<
      Record<string, unknown>
    >
  ).map(
    (r): AnalystFeedbackRecord => ({
      id: String(r.id),
      investigation_id: String(r.investigation_id),
      verdict: String(r.verdict),
      false_positive: Boolean(r.false_positive),
      false_negative: Boolean(r.false_negative),
      override_risk_level: r.override_risk_level ? (String(r.override_risk_level) as AnalystFeedbackRecord['override_risk_level']) : null,
      rationale: String(r.rationale),
      created_at: String(r.created_at),
    })
  );

  const notes = db
    .prepare('SELECT * FROM analyst_notes WHERE investigation_id = ? ORDER BY created_at DESC')
    .all(id) as unknown as AnalystNoteRecord[];

  const whatIfDecisions = db
    .prepare('SELECT finding_id, state FROM what_if_overrides WHERE investigation_id = ?')
    .all(id) as unknown as WhatIfDecision[];

  return {
    investigation,
    email,
    findings,
    urls,
    attachments,
    authResults,
    threatIntel,
    aiAnalysis,
    riskAssessment,
    events,
    evidence,
    graph: {
      nodes: Array.from(nodeMap.values()),
      edges,
    },
    indicatorMemory,
    feedback,
    notes,
    whatIfDecisions,
  };
}

export function deleteInvestigation(id: string): boolean {
  const db = getDb();
  const inv = getInvestigation(id);
  if (!inv) return false;

  const evidenceRows = db
    .prepare('SELECT storage_path FROM evidence_items WHERE investigation_id = ?')
    .all(id) as Array<{ storage_path: string }>;

  for (const ev of evidenceRows) {
    if (!ev.storage_path) continue;
    const resolved = path.resolve(ev.storage_path);
    if (resolved.startsWith(EVIDENCE_DIR + path.sep) && fs.existsSync(resolved)) {
      fs.unlinkSync(resolved);
    }
  }

  const invEvidenceDir = path.resolve(EVIDENCE_DIR, id);
  if (invEvidenceDir.startsWith(EVIDENCE_DIR + path.sep) && fs.existsSync(invEvidenceDir)) {
    fs.rmSync(invEvidenceDir, { recursive: true, force: true });
  }

  db.prepare('DELETE FROM investigations WHERE id = ?').run(id);
  writeAuditLog('DELETE_INVESTIGATION', id, { subject: inv.subject, sha256: inv.evidence_sha256 });
  return true;
}

export function getDashboardStats() {
  const db = getDb();
  const totalEmails = (db.prepare('SELECT COUNT(*) as c FROM investigations').get() as { c: number }).c;
  const highRisk = (
    db.prepare("SELECT COUNT(*) as c FROM investigations WHERE risk_level IN ('CRITICAL', 'HIGH')").get() as { c: number }
  ).c;
  const mediumRisk = (db.prepare("SELECT COUNT(*) as c FROM investigations WHERE risk_level = 'MEDIUM'").get() as { c: number }).c;
  const lowRisk = (
    db.prepare("SELECT COUNT(*) as c FROM investigations WHERE risk_level IN ('LOW', 'INFORMATIONAL')").get() as { c: number }
  ).c;
  const suspiciousUrls = (
    db.prepare("SELECT COUNT(*) as c FROM urls WHERE risk_level IN ('CRITICAL', 'HIGH', 'MEDIUM')").get() as { c: number }
  ).c;
  const suspiciousAttachments = (
    db.prepare("SELECT COUNT(*) as c FROM attachments WHERE risk_level IN ('CRITICAL', 'HIGH', 'MEDIUM')").get() as { c: number }
  ).c;
  const activeInvestigations = (
    db
      .prepare("SELECT COUNT(*) as c FROM investigations WHERE status NOT IN ('COMPLETED', 'FAILED', 'PARTIALLY_COMPLETED', 'CANCELLED')")
      .get() as { c: number }
  ).c;
  const completedInvestigations = (
    db.prepare("SELECT COUNT(*) as c FROM investigations WHERE status IN ('COMPLETED', 'PARTIALLY_COMPLETED')").get() as { c: number }
  ).c;

  const recentInvestigations = listInvestigations(8);
  const highRiskCases = (
    db.prepare("SELECT * FROM investigations WHERE risk_level IN ('CRITICAL', 'HIGH') ORDER BY created_at DESC LIMIT 5").all() as Array<
      Record<string, unknown>
    >
  ).map(mapInvestigationRow);

  const recentFindings = db
    .prepare(
      `SELECT f.*, i.subject as investigation_subject
       FROM findings f
       JOIN investigations i ON f.investigation_id = i.id
       ORDER BY f.created_at DESC LIMIT 10`
    )
    .all() as Array<Record<string, unknown>>;

  const categoryDistribution = db
    .prepare(
      `SELECT category, COUNT(*) as count
       FROM findings
       WHERE verification_status != 'REJECTED'
       GROUP BY category
       ORDER BY count DESC
       LIMIT 8`
    )
    .all() as Array<{ category: string; count: number }>;

  const topSuspiciousDomains = db
    .prepare(
      `SELECT domain, COUNT(*) as count, MAX(risk_level) as max_risk
       FROM urls
       WHERE risk_level IN ('CRITICAL', 'HIGH', 'MEDIUM')
       GROUP BY domain
       ORDER BY count DESC
       LIMIT 6`
    )
    .all() as Array<{ domain: string; count: number; max_risk: string }>;

  const activityTimeline = db
    .prepare(
      `SELECT substr(created_at, 1, 10) as day,
              COUNT(*) as total,
              SUM(CASE WHEN risk_level IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END) as high_risk
       FROM investigations
       GROUP BY substr(created_at, 1, 10)
       ORDER BY day ASC
       LIMIT 14`
    )
    .all() as Array<{ day: string; total: number; high_risk: number }>;

  return {
    metrics: {
      totalEmails,
      highRisk,
      mediumRisk,
      lowRisk,
      suspiciousUrls,
      suspiciousAttachments,
      activeInvestigations,
      completedInvestigations,
    },
    recentInvestigations,
    highRiskCases,
    recentFindings: recentFindings.map((r) => ({
      id: String(r.id),
      investigation_id: String(r.investigation_id),
      investigation_subject: r.investigation_subject ? String(r.investigation_subject) : '(No Subject)',
      module: String(r.module),
      category: String(r.category),
      title: String(r.title),
      severity: String(r.severity),
      verification_status: String(r.verification_status),
      created_at: String(r.created_at),
    })),
    categoryDistribution,
    topSuspiciousDomains,
    activityTimeline,
  };
}

export function getSetting<T>(key: string, fallback: T): T {
  const db = getDb();
  const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key) as { value_json: string } | undefined;
  if (!row) return fallback;
  try {
    return JSON.parse(row.value_json) as T;
  } catch {
    return fallback;
  }
}

export function setSetting(key: string, value: unknown) {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
  ).run(key, JSON.stringify(value), now);
}

export function getAllEvidenceItems(): Array<EvidenceItemRecord & { subject: string | null }> {
  const db = getDb();
  return db
    .prepare(
      `SELECT e.*, i.subject
       FROM evidence_items e
       LEFT JOIN investigations i ON e.investigation_id = i.id
       ORDER BY e.created_at DESC`
    )
    .all() as unknown as Array<EvidenceItemRecord & { subject: string | null }>;
}

export function getGlobalGraphData() {
  const db = getDb();
  const edgeRows = db.prepare('SELECT * FROM graph_edges LIMIT 500').all() as Array<Record<string, unknown>>;
  const nodeMap = new Map<string, { id: string; type: string; label: string; risk_level?: string }>();
  const edges: Array<GraphEdge & { investigation_id: string }> = [];
  for (const e of edgeRows) {
    nodeMap.set(String(e.source_node_id), {
      id: String(e.source_node_id),
      type: String(e.source_type),
      label: String(e.source_label),
      risk_level: e.source_risk ? String(e.source_risk) : undefined,
    });
    nodeMap.set(String(e.target_node_id), {
      id: String(e.target_node_id),
      type: String(e.target_type),
      label: String(e.target_label),
      risk_level: e.target_risk ? String(e.target_risk) : undefined,
    });
    edges.push({
      investigation_id: String(e.investigation_id),
      source: String(e.source_node_id),
      target: String(e.target_node_id),
      relationship: String(e.relationship),
    });
  }
  return {
    nodes: Array.from(nodeMap.values()),
    edges,
  };
}
