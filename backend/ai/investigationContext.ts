import { getInvestigationDetail } from '../db/database.ts';
import type {
  AiAnalysisRecord,
  AnalystNoteRecord,
  AttachmentRecord,
  AuthResultRecord,
  FindingRecord,
  IndicatorMemoryItem,
  RiskAssessmentSummary,
  ThreatIntelResultRecord,
  UrlRecord,
} from '../types.ts';

export interface ControlledInvestigationContext {
  investigation_id: string;
  source_type: string;
  status: string;
  created_at: string;
  subject: string | null;
  sender: {
    from: string | null;
    reply_to: string | null;
    return_path: string | null;
    sender_email: string | null;
    sender_domain: string | null;
    message_id: string | null;
    date_header: string | null;
    x_originating_ip: string | null;
  };
  headers_summary: {
    received_hops: number;
    top_received_headers: string[];
    authentication_results: string[];
    parse_warnings: string[];
  };
  body_excerpt: string;
  authentication: Array<{
    protocol: AuthResultRecord['protocol'];
    header_status: string;
    alignment_status: string;
    dns_lookup_status: string;
    signing_domain: string | null;
    selector: string | null;
    policy_mode: string | null;
    explanation: string;
    limitations: string[];
  }>;
  urls: Array<{
    id: string;
    defanged_url: string;
    domain: string;
    display_text: string | null;
    text_mismatch: boolean;
    is_shortener: boolean;
    is_ip_url: boolean;
    is_punycode: boolean;
    uses_https: boolean;
    lookalike_target: string | null;
    risk_level: string;
    evidence: string[];
    reputation: UrlRecord['reputation'];
  }>;
  attachments: Array<{
    id: string;
    safe_filename: string;
    declared_mime: string;
    detected_type: string;
    sha256: string;
    size_bytes: number;
    macro_indicators: string[];
    static_indicators: string[];
    embedded_urls: string[];
    risk_level: string;
    limitations: string[];
  }>;
  findings: Array<{
    id: string;
    short_id: string;
    module: string;
    category: string;
    title: string;
    description: string;
    observed_value: string | null;
    expected_value: string | null;
    severity: string;
    confidence: string;
    evidence_ref: string;
    is_ai_generated: boolean;
    verification_status: string;
    score_impact: number;
  }>;
  threat_intel: Array<{
    provider: string;
    indicator: string;
    indicator_type: string;
    status: string;
    verdict: string;
    summary: string;
    checked_at: string;
  }>;
  ai_analysis: {
    classification: string;
    summary: string;
    intent: string[];
    social_engineering_tactics: string[];
    claimed_brands: string[];
    prompt_injection_detected: boolean;
    prompt_injection_evidence: string[];
    limitations: string[];
  } | null;
  risk_assessment: RiskAssessmentSummary | null;
  analyst_notes: AnalystNoteRecord[];
  indicator_memory: IndicatorMemoryItem[];
}

export function buildInvestigationContext(
  investigationId: string,
  maxFindings = 30
): ControlledInvestigationContext {
  const detail = getInvestigationDetail(investigationId);
  if (!detail) {
    throw new Error(`Investigation "${investigationId}" not found.`);
  }

  const email = detail.email;
  const rawBody =
    (email?.body_text && email.body_text.trim()) ||
    (email?.body_html_raw ? email.body_html_raw.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() : '');

  const activeFindings = (detail.findings as FindingRecord[])
    .filter((f) => f.verification_status !== 'REJECTED')
    .slice(0, Math.max(5, Math.min(100, maxFindings)));

  const ai: AiAnalysisRecord | null = detail.aiAnalysis;

  return {
    investigation_id: detail.investigation.id,
    source_type: detail.investigation.source_type,
    status: detail.investigation.status,
    created_at: detail.investigation.created_at,
    subject: detail.investigation.subject,
    sender: {
      from: email?.from_addr || detail.investigation.sender_email || null,
      reply_to: email?.reply_to || null,
      return_path: email?.return_path || null,
      sender_email: detail.investigation.sender_email,
      sender_domain: detail.investigation.sender_domain,
      message_id: email?.message_id || null,
      date_header: email?.date_header || null,
      x_originating_ip: email?.x_originating_ip || null,
    },
    headers_summary: {
      received_hops: email?.received_headers?.length || 0,
      top_received_headers: (email?.received_headers || []).slice(0, 5),
      authentication_results: (email?.authentication_results || []).slice(0, 4),
      parse_warnings: email?.parse_warnings || [],
    },
    body_excerpt: rawBody.slice(0, 3500),
    authentication: (detail.authResults as AuthResultRecord[]).map((a) => ({
      protocol: a.protocol,
      header_status: a.header_status,
      alignment_status: a.alignment_status,
      dns_lookup_status: a.dns_lookup_status,
      signing_domain: a.signing_domain,
      selector: a.selector,
      policy_mode: a.policy_mode,
      explanation: a.explanation,
      limitations: a.limitations,
    })),
    urls: (detail.urls as UrlRecord[]).slice(0, 25).map((u) => ({
      id: u.id,
      defanged_url: u.defanged_url,
      domain: u.domain,
      display_text: u.display_text,
      text_mismatch: u.text_mismatch,
      is_shortener: u.is_shortener,
      is_ip_url: u.is_ip_url,
      is_punycode: u.is_punycode,
      uses_https: u.uses_https,
      lookalike_target: u.lookalike_target,
      risk_level: u.risk_level,
      evidence: u.evidence,
      reputation: u.reputation,
    })),
    attachments: (detail.attachments as AttachmentRecord[]).slice(0, 15).map((a) => ({
      id: a.id,
      safe_filename: a.safe_filename,
      declared_mime: a.declared_mime,
      detected_type: a.detected_type,
      sha256: a.sha256,
      size_bytes: a.size_bytes,
      macro_indicators: a.macro_indicators,
      static_indicators: a.static_indicators,
      embedded_urls: a.embedded_urls,
      risk_level: a.risk_level,
      limitations: a.limitations,
    })),
    findings: activeFindings.map((f) => ({
      id: f.id,
      short_id: f.id.slice(0, 8),
      module: f.module,
      category: f.category,
      title: f.title,
      description: f.description,
      observed_value: f.observed_value,
      expected_value: f.expected_value,
      severity: f.severity,
      confidence: f.confidence,
      evidence_ref: f.evidence_ref,
      is_ai_generated: f.is_ai_generated,
      verification_status: f.verification_status,
      score_impact: f.score_impact,
    })),
    threat_intel: (detail.threatIntel as ThreatIntelResultRecord[]).slice(0, 20).map((t) => ({
      provider: t.provider,
      indicator: t.indicator,
      indicator_type: t.indicator_type,
      status: t.status,
      verdict: t.verdict,
      summary: t.summary,
      checked_at: t.checked_at,
    })),
    ai_analysis: ai
      ? {
          classification: ai.classification,
          summary: ai.summary || ai.contextual_explanation,
          intent: ai.intent || [],
          social_engineering_tactics: ai.social_engineering_tactics || ai.social_engineering?.tactics_detected || [],
          claimed_brands: ai.claimed_brands || [],
          prompt_injection_detected: ai.prompt_injection_detected,
          prompt_injection_evidence: ai.prompt_injection_evidence,
          limitations: ai.limitations,
        }
      : null,
    risk_assessment: detail.riskAssessment,
    analyst_notes: detail.notes,
    indicator_memory: detail.indicatorMemory,
  };
}
