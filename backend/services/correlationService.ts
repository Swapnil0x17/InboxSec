import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';
import type { AttachmentRecord, FindingRecord, ParsedEmailData, UrlRecord } from '../types.ts';
import { extractDomainFromAddress, extractEmailAddress } from './headerForensicsService.ts';

export interface StoredGraphEdge {
  id: string;
  investigation_id: string;
  source_node_id: string;
  source_type: string;
  source_label: string;
  source_risk: string | null;
  target_node_id: string;
  target_type: string;
  target_label: string;
  target_risk: string | null;
  relationship: string;
}

export function buildCorrelationAndCampaigns(params: {
  investigationId: string;
  subject: string | null;
  parsed: ParsedEmailData;
  originatingIps: string[];
  urls: UrlRecord[];
  attachments: AttachmentRecord[];
}): { edges: StoredGraphEdge[]; campaignFindings: FindingRecord[] } {
  const { investigationId, subject, parsed, originatingIps, urls, attachments } = params;
  const db = getDb();
  const now = new Date().toISOString();
  const edges: StoredGraphEdge[] = [];
  const campaignFindings: FindingRecord[] = [];

  const invNodeId = `inv:${investigationId}`;
  const addEdge = (
    srcId: string,
    srcType: string,
    srcLabel: string,
    srcRisk: string | null,
    tgtId: string,
    tgtType: string,
    tgtLabel: string,
    tgtRisk: string | null,
    relationship: string
  ) => {
    edges.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      source_node_id: srcId,
      source_type: srcType,
      source_label: srcLabel,
      source_risk: srcRisk,
      target_node_id: tgtId,
      target_type: tgtType,
      target_label: tgtLabel,
      target_risk: tgtRisk,
      relationship,
    });
  };

  const senderEmail = extractEmailAddress(parsed.from_addr);
  const senderDomain = extractDomainFromAddress(parsed.from_addr);
  const replyToEmail = extractEmailAddress(parsed.reply_to);

  if (senderEmail) {
    const senderNodeId = `sender:${senderEmail}`;
    addEdge(invNodeId, 'investigation', investigationId, null, senderNodeId, 'sender', senderEmail, null, 'SENT_BY');
    if (senderDomain) {
      const domNodeId = `domain:${senderDomain}`;
      addEdge(senderNodeId, 'sender', senderEmail, null, domNodeId, 'domain', senderDomain, null, 'SENDER_DOMAIN');
    }
  }

  if (replyToEmail && replyToEmail !== senderEmail) {
    const replyNodeId = `reply_to:${replyToEmail}`;
    addEdge(invNodeId, 'investigation', investigationId, null, replyNodeId, 'reply_to', replyToEmail, 'MEDIUM', 'REPLY_TO');
  }

  for (const ip of originatingIps.slice(0, 5)) {
    const ipNodeId = `ip:${ip}`;
    addEdge(invNodeId, 'investigation', investigationId, null, ipNodeId, 'ip', ip, null, 'ROUTED_VIA_IP');
  }

  for (const u of urls.slice(0, 20)) {
    const urlNodeId = `url:${u.defanged_url}`;
    const domNodeId = `domain:${u.domain}`;
    addEdge(invNodeId, 'investigation', investigationId, null, urlNodeId, 'url', u.defanged_url, u.risk_level, 'CONTAINS_URL');
    addEdge(urlNodeId, 'url', u.defanged_url, u.risk_level, domNodeId, 'domain', u.domain, u.risk_level, 'RESOLVES_DOMAIN');
  }

  for (const att of attachments) {
    const attNodeId = `att:${att.sha256}`;
    addEdge(
      invNodeId,
      'investigation',
      investigationId,
      null,
      attNodeId,
      'attachment',
      `${att.safe_filename} (${att.sha256.slice(0, 10)})`,
      att.risk_level,
      'CONTAINS_ATTACHMENT'
    );
  }

  // Campaign correlation across historical investigations (using real stored entities)
  const relatedIds = new Set<string>();
  const correlationReasons: string[] = [];

  if (senderDomain) {
    const rows = db
      .prepare('SELECT id FROM investigations WHERE sender_domain = ? AND id != ? LIMIT 10')
      .all(senderDomain, investigationId) as Array<{ id: string }>;
    for (const r of rows) {
      relatedIds.add(r.id);
      correlationReasons.push(`Shared sender domain (${senderDomain}) with ${r.id}`);
    }
  }

  for (const u of urls.slice(0, 10)) {
    const rows = db
      .prepare('SELECT DISTINCT investigation_id FROM urls WHERE domain = ? AND investigation_id != ? LIMIT 10')
      .all(u.domain, investigationId) as Array<{ investigation_id: string }>;
    for (const r of rows) {
      relatedIds.add(r.investigation_id);
      correlationReasons.push(`Shared URL domain (${u.domain}) with ${r.investigation_id}`);
    }
  }

  for (const att of attachments) {
    const rows = db
      .prepare('SELECT DISTINCT investigation_id FROM attachments WHERE sha256 = ? AND investigation_id != ? LIMIT 10')
      .all(att.sha256, investigationId) as Array<{ investigation_id: string }>;
    for (const r of rows) {
      relatedIds.add(r.investigation_id);
      correlationReasons.push(`Identical attachment SHA-256 (${att.sha256.slice(0, 12)}...) with ${r.investigation_id}`);
    }
  }

  if (subject && subject.trim().length > 8) {
    const rows = db
      .prepare('SELECT id FROM investigations WHERE subject = ? AND id != ? LIMIT 10')
      .all(subject, investigationId) as Array<{ id: string }>;
    for (const r of rows) {
      relatedIds.add(r.id);
      correlationReasons.push(`Identical subject ("${subject.slice(0, 40)}") with ${r.id}`);
    }
  }

  for (const relId of relatedIds) {
    addEdge(invNodeId, 'investigation', investigationId, null, `inv:${relId}`, 'investigation', relId, null, 'CORRELATED_CAMPAIGN');
  }

  if (relatedIds.size > 0) {
    campaignFindings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'correlation_engine',
      category: 'Campaign Correlation',
      title: `Correlated With ${relatedIds.size} Prior Investigation(s)`,
      description: correlationReasons.slice(0, 6).join(' | '),
      observed_value: Array.from(relatedIds).join(', '),
      expected_value: null,
      severity: 'MEDIUM',
      confidence: 'HIGH',
      evidence_ref: `Cross-Investigation Graph (${Array.from(relatedIds).join(', ')})`,
      is_ai_generated: false,
      verification_status: 'CONFIRMED',
      verification_note: 'Database entity correlation',
      score_impact: 8,
      dedup_key: 'campaign_correlation',
      created_at: now,
    });
  }

  return { edges, campaignFindings };
}
