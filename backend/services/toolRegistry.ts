import dns from 'node:dns/promises';
import { getDb } from '../db/database.ts';
import type { ToolDefinition } from '../types.ts';
import { getAiConfig, testAiProviderConnection } from './aiAnalysisService.ts';
import { checkBinaryScanner } from './attachmentLabService.ts';
import { checkPythonAvailability } from './pythonRunner.ts';

function getEnabledMap(): Map<string, boolean> {
  const db = getDb();
  const rows = db.prepare('SELECT tool_id, enabled FROM tool_configs').all() as Array<{ tool_id: string; enabled: number }>;
  const m = new Map<string, boolean>();
  for (const r of rows) m.set(r.tool_id, Boolean(r.enabled));
  return m;
}

export function setToolEnabled(toolId: string, enabled: boolean) {
  const db = getDb();
  db.prepare(
    `INSERT INTO tool_configs (tool_id, enabled, config_json, updated_at) VALUES (?, ?, '{}', ?)
     ON CONFLICT(tool_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at`
  ).run(toolId, enabled ? 1 : 0, new Date().toISOString());
}

export async function listToolsWithHealth(runLiveCheck = false): Promise<ToolDefinition[]> {
  const enabledMap = getEnabledMap();
  const isEnabled = (id: string) => (enabledMap.has(id) ? enabledMap.get(id)! : true);

  const pythonInfo = await checkPythonAvailability();
  const clamAvailable = runLiveCheck ? await checkBinaryScanner('clamscan') : false;
  const yaraAvailable = runLiveCheck ? await checkBinaryScanner('yara') : false;
  const aiConfig = getAiConfig();

  let dnsHealthy = true;
  if (runLiveCheck) {
    try {
      await dns.resolveTxt('example.com');
    } catch {
      dnsHealthy = false;
    }
  }

  let aiHealth: { ok: boolean; detail: string } = {
    ok: aiConfig.provider !== 'none' && (aiConfig.provider !== 'gemini' || Boolean(process.env.GEMINI_API_KEY)),
    detail: aiConfig.provider === 'none'
      ? 'No active AI provider enabled; deterministic engine active'
      : `Active: ${aiConfig.provider} (${aiConfig.model})`,
  };
  if (runLiveCheck && aiConfig.provider !== 'none') {
    aiHealth = await testAiProviderConnection(aiConfig);
  }

  return [
    {
      tool_id: 'python_email_parser',
      name: 'Python MIME & EML Parser',
      description: 'Parses RFC 5322 emails, MIME trees, nested message/rfc822 attachments, and extracts safe HTML links.',
      version: '1.2.0',
      category: 'Email parsing',
      dependencies: ['python3 (email, html.parser, zipfile)'],
      permissions: ['read:uploaded_evidence'],
      timeout_ms: 15000,
      enabled: isEnabled('python_email_parser'),
      availability: pythonInfo.available ? 'AVAILABLE' : 'MISSING_DEPENDENCY',
      health_status: pythonInfo.available ? 'HEALTHY' : 'UNAVAILABLE',
      health_detail: pythonInfo.available ? `${pythonInfo.version} (${pythonInfo.command})` : 'Python 3 runtime not detected on PATH',
      config_schema: { max_upload_mb: 'number' },
    },
    {
      tool_id: 'header_forensics',
      name: 'Header Forensics Engine',
      description: 'Analyzes From/Reply-To/Return-Path mismatches, Message-ID domains, Received hop chains, and timestamp anomalies.',
      version: '1.1.0',
      category: 'Email parsing',
      dependencies: ['node-core'],
      permissions: ['read:parsed_headers'],
      timeout_ms: 5000,
      enabled: isEnabled('header_forensics'),
      availability: 'AVAILABLE',
      health_status: 'HEALTHY',
      health_detail: 'Deterministic engine ready',
      config_schema: {},
    },
    {
      tool_id: 'auth_spf_dkim_dmarc',
      name: 'SPF / DKIM / DMARC Analyzer',
      description: 'Interprets Authentication-Results, Received-SPF, DKIM-Signature fields, alignment, and optional DNS policies.',
      version: '1.1.0',
      category: 'Authentication analysis',
      dependencies: ['node:dns/promises'],
      permissions: ['network:dns_optional_consented'],
      timeout_ms: 6000,
      enabled: isEnabled('auth_spf_dkim_dmarc'),
      availability: 'AVAILABLE',
      health_status: dnsHealthy ? 'HEALTHY' : 'DEGRADED',
      health_detail: dnsHealthy ? 'Header parser & DNS TXT resolver operational' : 'Header parser ready; live DNS TXT unreachable',
      config_schema: { external_lookup_consent: 'boolean' },
    },
    {
      tool_id: 'url_intelligence',
      name: 'URL Intelligence & Lookalike Engine',
      description: 'Extracts, defangs, and inspects URLs for display mismatches, typosquatting, punycode, shorteners, and IP hosts.',
      version: '1.2.0',
      category: 'URL reputation',
      dependencies: ['node:url'],
      permissions: ['read:extracted_urls'],
      timeout_ms: 8000,
      enabled: isEnabled('url_intelligence'),
      availability: 'AVAILABLE',
      health_status: 'HEALTHY',
      health_detail: 'Deterministic URL inspection ready',
      config_schema: {},
    },
    {
      tool_id: 'attachment_lab',
      name: 'Attachment Static Analysis Lab',
      description: 'Performs magic-byte detection, SHA-256 hashing, OOXML macro checks, PDF token inspection, and traversal-safe ZIP listing.',
      version: '1.2.0',
      category: 'File analysis',
      dependencies: ['python3 (zipfile, hashlib)'],
      permissions: ['read:quarantined_attachments'],
      timeout_ms: 15000,
      enabled: isEnabled('attachment_lab'),
      availability: pythonInfo.available ? 'AVAILABLE' : 'MISSING_DEPENDENCY',
      health_status: pythonInfo.available ? 'HEALTHY' : 'UNAVAILABLE',
      health_detail: pythonInfo.available ? 'Static analyzer ready (execution disabled)' : 'Python runtime missing',
      config_schema: {},
    },
    {
      tool_id: 'clamav_scanner',
      name: 'ClamAV Local Antivirus Adapter',
      description: 'Optional local signature scanner via clamscan CLI when installed on the host workstation.',
      version: '1.0.0',
      category: 'Malware static analysis',
      dependencies: ['clamscan CLI binary'],
      permissions: ['exec:clamscan_readonly'],
      timeout_ms: 15000,
      enabled: isEnabled('clamav_scanner'),
      availability: clamAvailable ? 'AVAILABLE' : 'MISSING_DEPENDENCY',
      health_status: clamAvailable ? 'HEALTHY' : 'UNAVAILABLE',
      health_detail: clamAvailable ? 'clamscan binary detected' : 'Optional clamscan binary not installed on host',
      config_schema: {},
    },
    {
      tool_id: 'yara_scanner',
      name: 'YARA Rule Engine Adapter',
      description: 'Optional static YARA pattern matching when YARA CLI and curated rules are configured.',
      version: '1.0.0',
      category: 'Malware static analysis',
      dependencies: ['yara CLI binary'],
      permissions: ['exec:yara_readonly'],
      timeout_ms: 15000,
      enabled: isEnabled('yara_scanner'),
      availability: yaraAvailable ? 'AVAILABLE' : 'MISSING_DEPENDENCY',
      health_status: yaraAvailable ? 'HEALTHY' : 'UNAVAILABLE',
      health_detail: yaraAvailable ? 'yara binary detected' : 'Optional yara binary not installed on host',
      config_schema: {},
    },
    {
      tool_id: 'intel_urlhaus',
      name: 'URLhaus Threat Intelligence',
      description: 'Queries abuse.ch URLhaus for known malicious URLs, hosts, and payload SHA-256 hashes (consented lookups only).',
      version: '1.0.0',
      category: 'Threat intelligence',
      dependencies: ['outbound HTTPS'],
      permissions: ['network:external_consented'],
      timeout_ms: 6000,
      enabled: isEnabled('intel_urlhaus'),
      availability: 'AVAILABLE',
      health_status: 'HEALTHY',
      health_detail: 'Public endpoint ready (consented lookups only)',
      config_schema: { URLHAUS_AUTH_KEY: 'optional_env_secret' },
    },
    {
      tool_id: 'intel_virustotal',
      name: 'VirusTotal v3 Adapter',
      description: 'Optional reputation check for URLs, domains, IPs, and file hashes using VIRUSTOTAL_API_KEY.',
      version: '1.0.0',
      category: 'Threat intelligence',
      dependencies: ['VIRUSTOTAL_API_KEY'],
      permissions: ['network:external_consented'],
      timeout_ms: 6000,
      enabled: isEnabled('intel_virustotal'),
      availability: process.env.VIRUSTOTAL_API_KEY ? 'AVAILABLE' : 'UNCONFIGURED',
      health_status: process.env.VIRUSTOTAL_API_KEY ? 'HEALTHY' : 'UNAVAILABLE',
      health_detail: process.env.VIRUSTOTAL_API_KEY ? 'API key configured in server env' : 'VIRUSTOTAL_API_KEY not configured',
      config_schema: { VIRUSTOTAL_API_KEY: 'env_secret' },
    },
    {
      tool_id: 'intel_gsb',
      name: 'Google Safe Browsing Adapter',
      description: 'Optional phishing & malware URL lookup via Safe Browsing Lookup API v4.',
      version: '1.0.0',
      category: 'Threat intelligence',
      dependencies: ['GOOGLE_SAFE_BROWSING_API_KEY'],
      permissions: ['network:external_consented'],
      timeout_ms: 6000,
      enabled: isEnabled('intel_gsb'),
      availability: process.env.GOOGLE_SAFE_BROWSING_API_KEY ? 'AVAILABLE' : 'UNCONFIGURED',
      health_status: process.env.GOOGLE_SAFE_BROWSING_API_KEY ? 'HEALTHY' : 'UNAVAILABLE',
      health_detail: process.env.GOOGLE_SAFE_BROWSING_API_KEY ? 'API key configured in server env' : 'GOOGLE_SAFE_BROWSING_API_KEY not configured',
      config_schema: { GOOGLE_SAFE_BROWSING_API_KEY: 'env_secret' },
    },
    {
      tool_id: 'ai_threat_analyst',
      name: 'AI Threat & Verification Engine',
      description: 'Provider-independent LLM reasoning (Gemini / Ollama / OpenAI-compatible) with prompt-injection shield and verification agent.',
      version: '1.3.0',
      category: 'AI analysis',
      dependencies: ['GEMINI_API_KEY or Ollama'],
      permissions: ['ai:consented_analysis'],
      timeout_ms: 30000,
      enabled: isEnabled('ai_threat_analyst'),
      availability: aiHealth.ok ? 'AVAILABLE' : 'UNCONFIGURED',
      health_status: aiHealth.ok ? 'HEALTHY' : 'DEGRADED',
      health_detail: aiHealth.detail,
      config_schema: { provider: 'gemini|ollama|openai_compatible|none', model: 'string' },
    },
    {
      tool_id: 'correlation_engine',
      name: 'Evidence Correlation & Graph Engine',
      description: 'Builds entity-relationship graphs across senders, domains, IPs, URLs, attachments, and historical campaigns.',
      version: '1.0.0',
      category: 'Campaign correlation',
      dependencies: ['node:sqlite'],
      permissions: ['read:investigations_db'],
      timeout_ms: 5000,
      enabled: isEnabled('correlation_engine'),
      availability: 'AVAILABLE',
      health_status: 'HEALTHY',
      health_detail: 'SQLite graph builder ready',
      config_schema: {},
    },
    {
      tool_id: 'report_generator',
      name: 'HTML & PDF Forensic Reporter',
      description: 'Generates structured downloadable HTML and PDF investigation reports separating verified evidence from AI hypotheses.',
      version: '1.1.0',
      category: 'Reporting',
      dependencies: ['pdfkit'],
      permissions: ['read:investigation_detail'],
      timeout_ms: 10000,
      enabled: isEnabled('report_generator'),
      availability: 'AVAILABLE',
      health_status: 'HEALTHY',
      health_detail: 'HTML & PDFKit exporter ready',
      config_schema: {},
    },
  ];
}
