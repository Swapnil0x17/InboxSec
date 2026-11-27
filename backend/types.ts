export type InvestigationStatus =
  | 'QUEUED'
  | 'PARSING'
  | 'HEADER_ANALYSIS'
  | 'AUTHENTICATION_ANALYSIS'
  | 'URL_ANALYSIS'
  | 'ATTACHMENT_ANALYSIS'
  | 'AI_ANALYSIS'
  | 'CORRELATION'
  | 'VERIFICATION'
  | 'REPORT_GENERATION'
  | 'COMPLETED'
  | 'FAILED'
  | 'PARTIALLY_COMPLETED'
  | 'CANCELLED';

export type SourceType =
  | 'eml_file'
  | 'raw_email'
  | 'raw_headers'
  | 'body_text'
  | 'url_only'
  | 'attachment_only';

export type RiskLevel =
  | 'CRITICAL'
  | 'HIGH'
  | 'MEDIUM'
  | 'LOW'
  | 'INFORMATIONAL'
  | 'UNKNOWN';

export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type AuthStatus =
  | 'PASS'
  | 'FAIL'
  | 'SOFTFAIL'
  | 'NEUTRAL'
  | 'NONE'
  | 'TEMPERROR'
  | 'PERMERROR'
  | 'UNKNOWN'
  | 'NOT_AVAILABLE';

export type VerificationStatus =
  | 'CONFIRMED'
  | 'SUSPICIOUS_INDICATOR'
  | 'AI_HYPOTHESIS'
  | 'DOWNGRADED'
  | 'REJECTED'
  | 'UNAVAILABLE';

export type AiVerificationVerdict =
  | 'VERIFIED'
  | 'PARTIALLY_SUPPORTED'
  | 'UNSUPPORTED'
  | 'REQUIRES_HUMAN_REVIEW';

export interface InvestigationRecord {
  id: string;
  status: InvestigationStatus;
  current_stage: string;
  source_type: SourceType;
  source_filename: string | null;
  subject: string | null;
  sender_email: string | null;
  sender_domain: string | null;
  risk_level: RiskLevel;
  risk_score: number | null;
  confidence: ConfidenceLevel;
  ai_consent: boolean;
  external_lookup_consent: boolean;
  evidence_sha256: string;
  duplicate_of_id: string | null;
  failed_stages: string[];
  completed_stages: string[];
  error_message: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface EmailHeaderEntry {
  name: string;
  value: string;
}

export interface ParsedAttachmentMeta {
  filename: string;
  safe_filename: string;
  declared_mime: string;
  detected_type: string;
  magic_bytes_hex: string;
  sha256: string;
  size_bytes: number;
  content_disposition: string | null;
  is_inline: boolean;
  content_base64?: string;
  archive_entries?: Array<{
    name: string;
    size: number;
    compressed_size: number;
    is_dir: boolean;
    nested_archive: boolean;
    suspicious_extension: boolean;
  }>;
  embedded_urls?: string[];
  macro_indicators?: string[];
  static_indicators?: string[];
  metadata?: Record<string, string>;
  limitations?: string[];
}

export interface ParsedHtmlLink {
  href: string;
  display_text: string;
}

export interface ParsedEmailData {
  headers: EmailHeaderEntry[];
  from_addr: string | null;
  to_addrs: string[];
  cc_addrs: string[];
  bcc_addrs: string[];
  subject: string | null;
  date_header: string | null;
  message_id: string | null;
  reply_to: string | null;
  return_path: string | null;
  received_headers: string[];
  authentication_results: string[];
  received_spf: string[];
  dkim_signatures: string[];
  mime_version: string | null;
  content_type: string | null;
  x_originating_ip: string | null;
  x_headers: EmailHeaderEntry[];
  body_text: string;
  body_html_raw: string;
  body_html_sanitized: string;
  html_links: ParsedHtmlLink[];
  extracted_text_urls: string[];
  inline_images: Array<{ filename: string; content_id: string | null; mime_type: string; size_bytes: number; sha256: string }>;
  attachments: ParsedAttachmentMeta[];
  nested_emails: Array<{ subject: string | null; from_addr: string | null; message_id: string | null; urls: string[] }>;
  mime_structure: unknown;
  parse_warnings: string[];
}

export interface FindingRecord {
  id: string;
  investigation_id: string;
  module: string;
  category: string;
  title: string;
  description: string;
  observed_value: string | null;
  expected_value: string | null;
  severity: RiskLevel;
  confidence: ConfidenceLevel;
  evidence_ref: string;
  is_ai_generated: boolean;
  verification_status: VerificationStatus;
  verification_note: string | null;
  score_impact: number;
  dedup_key: string | null;
  created_at: string;
}

export interface UrlRecord {
  id: string;
  investigation_id: string;
  original_url: string;
  defanged_url: string;
  normalized_url: string;
  domain: string;
  display_text: string | null;
  text_mismatch: boolean;
  is_shortener: boolean;
  is_ip_url: boolean;
  is_punycode: boolean;
  uses_https: boolean;
  lookalike_target: string | null;
  suspicious_params: string[];
  risk_level: RiskLevel;
  evidence: string[];
  reputation: Array<{
    provider: string;
    status: 'MATCH' | 'CLEAN' | 'SUSPICIOUS' | 'NOT_CHECKED' | 'ERROR';
    verdict: string;
    checked_at: string;
  }>;
  limitations: string[];
}

export interface AttachmentRecord {
  id: string;
  investigation_id: string;
  filename: string;
  safe_filename: string;
  declared_mime: string;
  detected_type: string;
  magic_bytes_hex: string;
  sha256: string;
  size_bytes: number;
  metadata: Record<string, string>;
  archive_entries: Array<{
    name: string;
    size: number;
    compressed_size: number;
    is_dir: boolean;
    nested_archive: boolean;
    suspicious_extension: boolean;
  }>;
  embedded_urls: string[];
  macro_indicators: string[];
  static_indicators: string[];
  scanner_status: string;
  risk_level: RiskLevel;
  limitations: string[];
  stored_path: string | null;
}

export interface AuthResultRecord {
  id: string;
  investigation_id: string;
  protocol: 'SPF' | 'DKIM' | 'DMARC';
  header_status: AuthStatus;
  dns_record: string | null;
  dns_lookup_status: 'CHECKED' | 'NOT_CHECKED' | 'UNAVAILABLE' | 'NXDOMAIN' | 'ERROR';
  alignment_status: 'ALIGNED' | 'MISALIGNED' | 'NOT_AVAILABLE';
  signing_domain: string | null;
  selector: string | null;
  policy_mode: string | null;
  explanation: string;
  limitations: string[];
}

export interface ThreatIntelResultRecord {
  id: string;
  investigation_id: string;
  provider: string;
  indicator: string;
  indicator_type: 'url' | 'domain' | 'ip' | 'hash';
  status: 'CHECKED' | 'NOT_CHECKED' | 'UNAVAILABLE' | 'RATE_LIMITED' | 'ERROR';
  verdict: string;
  summary: string;
  checked_at: string;
}

export interface AiVerificationItem {
  id: string;
  claim: string;
  verdict: AiVerificationVerdict;
  reason: string;
  supporting_refs: string[];
}

export interface AiAnalysisRecord {
  id: string;
  investigation_id: string;
  provider: string;
  model: string;
  status: 'COMPLETED' | 'SKIPPED_NO_CONSENT' | 'UNAVAILABLE' | 'ERROR';
  classification: string;
  summary: string;
  intent: string[];
  social_engineering_tactics: string[];
  claimed_brands: string[];
  impersonation_assessment: string[];
  suspicious_phrases: string[];
  evidence_references: string[];
  reasoning: string[];
  ai_confidence: number;
  recommended_actions: string[];
  social_engineering: {
    tactics_detected: string[];
    urgency_level: string;
    explanations: string[];
  };
  brand_impersonation: {
    suspected_brand: string | null;
    supporting_evidence: string[];
    confirmed: boolean;
  };
  contextual_explanation: string;
  missing_evidence: string[];
  recommended_checks: string[];
  verified_claims: string[];
  rejected_claims: Array<{ claim: string; reason: string }>;
  verifications: AiVerificationItem[];
  prompt_injection_detected: boolean;
  prompt_injection_evidence: string[];
  limitations: string[];
  created_at: string;
}

export interface RiskAssessmentSummary {
  risk_level: RiskLevel;
  risk_score: number | null;
  confidence: ConfidenceLevel;
  score_breakdown: Array<{
    factor: string;
    points: number;
    evidence_ref: string;
    deduplicated: boolean;
  }>;
  limitations: string[];
  rationale: string;
}

export interface GraphNode {
  id: string;
  type: 'investigation' | 'sender' | 'domain' | 'ip' | 'url' | 'attachment' | 'reply_to';
  label: string;
  risk_level?: RiskLevel;
}

export interface GraphEdge {
  source: string;
  target: string;
  relationship: string;
}

export interface InvestigationEventRecord {
  id: string;
  investigation_id: string;
  stage: string;
  status: string;
  message: string;
  created_at: string;
}

export interface EvidenceItemRecord {
  id: string;
  investigation_id: string;
  evidence_type: string;
  sha256: string;
  filename: string;
  size_bytes: number;
  storage_path: string;
  retention_expires_at: string;
  created_at: string;
}

export interface IndicatorMemoryItem {
  indicator: string;
  indicator_type: string;
  observation_count: number;
  first_observed: string;
  last_observed: string;
  related_investigation_ids: string[];
}

export interface AnalystFeedbackRecord {
  id: string;
  investigation_id: string;
  verdict: string;
  false_positive: boolean;
  false_negative: boolean;
  override_risk_level: RiskLevel | null;
  rationale: string;
  created_at: string;
}

export interface AnalystNoteRecord {
  id: string;
  investigation_id: string;
  author: string;
  note: string;
  created_at: string;
}

export interface WhatIfDecision {
  finding_id: string;
  state: 'ACCEPTED' | 'REJECTED' | 'UNCERTAIN';
}

export interface ToolDefinition {
  tool_id: string;
  name: string;
  description: string;
  version: string;
  category:
    | 'Email parsing'
    | 'DNS intelligence'
    | 'Authentication analysis'
    | 'URL reputation'
    | 'File analysis'
    | 'Malware static analysis'
    | 'Threat intelligence'
    | 'AI analysis'
    | 'Campaign correlation'
    | 'Reporting';
  dependencies: string[];
  permissions: string[];
  timeout_ms: number;
  enabled: boolean;
  availability: 'AVAILABLE' | 'UNCONFIGURED' | 'MISSING_DEPENDENCY';
  health_status: 'HEALTHY' | 'DEGRADED' | 'UNAVAILABLE';
  health_detail: string;
  config_schema: Record<string, string>;
}

export type AiProviderKind =
  | 'gemini'
  | 'openai'
  | 'ollama'
  | 'openai_compatible'
  | 'anthropic'
  | 'groq'
  | 'deepseek'
  | 'mistral'
  | 'xai';

export type AiProviderConnectionStatus =
  | 'CONNECTED'
  | 'NOT_CONFIGURED'
  | 'CONNECTION_FAILED'
  | 'INVALID_API_KEY'
  | 'MODEL_UNAVAILABLE'
  | 'DISABLED';

export interface AiProviderRecord {
  id: string;
  provider_type: AiProviderKind;
  name: string;
  enabled: boolean;
  is_default: boolean;
  base_url: string | null;
  organization: string | null;
  project: string | null;
  default_model: string;
  temperature: number;
  max_output_tokens: number;
  timeout_ms: number;
  retry_count: number;
  allow_local_endpoint: boolean;
  last_status: AiProviderConnectionStatus;
  last_tested_at: string | null;
  last_latency_ms: number | null;
  last_error: string | null;
  has_saved_secret: boolean;
  has_env_secret: boolean;
  masked_key: string | null;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface AiModelCatalogItem {
  id: string;
  provider_id: string;
  provider_type: AiProviderKind;
  model_id: string;
  display_name: string;
  context_window: number | null;
  capabilities: string[];
  available: boolean;
  source: 'api_discovered' | 'maintained_catalog';
  notes?: string;
}

export interface AiPreferencesRecord {
  id: string;
  mode: 'simple' | 'advanced';
  default_provider_id: string;
  default_model: string;
  fallback_provider_id: string | null;
  fallback_model: string | null;
  investigation_provider_id: string | null;
  investigation_model: string | null;
  chatbot_provider_id: string | null;
  chatbot_model: string | null;
  verification_provider_id: string | null;
  verification_model: string | null;
  report_provider_id: string | null;
  report_model: string | null;
  temperature: number;
  max_output_tokens: number;
  timeout_ms: number;
  retry_count: number;
  context_max_findings: number;
  system_prompt_custom: string;
  local_only_mode: boolean;
  updated_at: string;
}

export interface AiConversationRecord {
  id: string;
  investigation_id: string;
  title: string;
  explanation_mode: 'beginner' | 'analyst';
  created_at: string;
  updated_at: string;
}

export interface CopilotCitation {
  finding_id?: string;
  evidence_ref: string;
  label: string;
  category: string;
}

export interface AiMessageRecord {
  id: string;
  conversation_id: string;
  investigation_id: string;
  role: 'user' | 'assistant';
  content: string;
  provider: string | null;
  model: string | null;
  mode: 'ai' | 'deterministic';
  explanation_mode: 'beginner' | 'analyst';
  citations: CopilotCitation[];
  limitations: string[];
  latency_ms: number | null;
  input_tokens: number | null;
  output_tokens: number | null;
  created_at: string;
}

export interface AiUsageRecord {
  id: string;
  investigation_id: string | null;
  operation: 'investigation' | 'copilot' | 'verification' | 'report' | 'connection_test';
  provider_id: string;
  provider_type: string;
  model: string;
  status: 'SUCCESS' | 'FAILED' | 'SKIPPED';
  input_tokens: number | null;
  output_tokens: number | null;
  estimated_cost_usd: number | null;
  latency_ms: number | null;
  error_message: string | null;
  created_at: string;
}

