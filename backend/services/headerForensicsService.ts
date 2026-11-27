import crypto from 'node:crypto';
import type { FindingRecord, ParsedEmailData } from '../types.ts';

export function extractEmailAddress(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const angleMatch = raw.match(/<([^<>\s]+@[^<>\s]+)>/);
  if (angleMatch) return angleMatch[1].toLowerCase().trim();
  const plainMatch = raw.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return plainMatch ? plainMatch[1].toLowerCase().trim() : null;
}

export function extractDomainFromAddress(raw: string | null | undefined): string | null {
  const addr = extractEmailAddress(raw);
  if (!addr) return null;
  const parts = addr.split('@');
  return parts.length === 2 ? parts[1].toLowerCase() : null;
}

function extractOrganizationalDomain(domain: string | null): string | null {
  if (!domain) return null;
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const twoPartTlds = new Set(['co.uk', 'org.uk', 'com.au', 'co.jp', 'co.in', 'com.br']);
  const lastTwo = parts.slice(-2).join('.');
  if (twoPartTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function extractMessageIdDomain(messageId: string | null): string | null {
  if (!messageId) return null;
  const m = messageId.match(/@([A-Za-z0-9.-]+)>/);
  if (m) return m[1].toLowerCase();
  const m2 = messageId.match(/@([A-Za-z0-9.-]+)/);
  return m2 ? m2[1].toLowerCase() : null;
}

export interface ReceivedHop {
  index: number;
  raw: string;
  from_host: string | null;
  by_host: string | null;
  ip: string | null;
  timestamp: string | null;
  epoch_ms: number | null;
}

export function parseReceivedChain(receivedHeaders: string[]): ReceivedHop[] {
  // Received headers appear top-to-bottom (most recent hop first)
  return receivedHeaders.map((raw, idx) => {
    const fromMatch = raw.match(/\bfrom\s+([^\s(]+)/i);
    const byMatch = raw.match(/\bby\s+([^\s(]+)/i);
    const ipMatch = raw.match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]/);
    const datePart = raw.includes(';') ? raw.split(';').slice(-1)[0].trim() : null;
    let epochMs: number | null = null;
    if (datePart) {
      const parsed = Date.parse(datePart);
      if (!Number.isNaN(parsed)) epochMs = parsed;
    }
    return {
      index: idx + 1,
      raw,
      from_host: fromMatch ? fromMatch[1] : null,
      by_host: byMatch ? byMatch[1] : null,
      ip: ipMatch ? ipMatch[1] : null,
      timestamp: datePart,
      epoch_ms: epochMs,
    };
  });
}

export function analyzeHeaders(
  investigationId: string,
  parsed: ParsedEmailData,
  sourceType: string
): { findings: FindingRecord[]; hops: ReceivedHop[]; originatingIps: string[] } {
  const findings: FindingRecord[] = [];
  const now = new Date().toISOString();

  const makeFinding = (
    partial: Omit<FindingRecord, 'id' | 'investigation_id' | 'module' | 'is_ai_generated' | 'verification_status' | 'verification_note' | 'created_at'>
  ) => {
    findings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'header_forensics',
      is_ai_generated: false,
      verification_status: partial.severity === 'INFORMATIONAL' ? 'CONFIRMED' : 'SUSPICIOUS_INDICATOR',
      verification_note: 'Deterministic header inspection',
      created_at: now,
      ...partial,
    });
  };

  const fromEmail = extractEmailAddress(parsed.from_addr);
  const fromDomain = extractDomainFromAddress(parsed.from_addr);
  const replyToEmail = extractEmailAddress(parsed.reply_to);
  const replyToDomain = extractDomainFromAddress(parsed.reply_to);
  const returnPathEmail = extractEmailAddress(parsed.return_path);
  const returnPathDomain = extractDomainFromAddress(parsed.return_path);
  const msgIdDomain = extractMessageIdDomain(parsed.message_id);

  // Skip missing-header alerts if user intentionally submitted body_text or url_only
  const isHeaderCapable = sourceType !== 'body_text' && sourceType !== 'url_only' && sourceType !== 'attachment_only';

  if (isHeaderCapable && !parsed.from_addr) {
    makeFinding({
      category: 'Header Integrity',
      title: 'Missing From Header',
      description: 'The email lacks a standard From header, which violates RFC 5322 formatting and prevents sender attribution.',
      observed_value: 'Absent',
      expected_value: 'Valid RFC 5322 From address',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      evidence_ref: 'Header: From',
      score_impact: 12,
      dedup_key: 'missing_from',
    });
  }

  // Display name spoofing (e.g., "PayPal Support <attacker@evil.com>" or embedded @ inside display name)
  if (parsed.from_addr) {
    const displayMatch = parsed.from_addr.match(/^"?([^"<]+)"?\s*<([^>]+)>/);
    if (displayMatch) {
      const displayName = displayMatch[1].trim();
      const actualAddr = displayMatch[2].trim().toLowerCase();
      const embeddedEmailInDisplay = displayName.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
      if (embeddedEmailInDisplay && embeddedEmailInDisplay[1].toLowerCase() !== actualAddr) {
        makeFinding({
          category: 'Sender Spoofing',
          title: 'Display Name Contains Different Email Address',
          description:
            'The From display name embeds an email address that differs from the actual mailbox address. Attackers use this technique to deceive recipients in mail clients that hide the underlying address.',
          observed_value: parsed.from_addr,
          expected_value: `Display name consistent with <${actualAddr}>`,
          severity: 'HIGH',
          confidence: 'HIGH',
          evidence_ref: `Header: From = "${parsed.from_addr}"`,
          score_impact: 22,
          dedup_key: 'display_name_email_mismatch',
        });
      }
    }
  }

  // From vs Reply-To mismatch
  if (fromDomain && replyToDomain && extractOrganizationalDomain(fromDomain) !== extractOrganizationalDomain(replyToDomain)) {
    makeFinding({
      category: 'Sender Routing Mismatch',
      title: 'From and Reply-To Domain Mismatch',
      description:
        'Replies are directed to a different organizational domain than the visible From address. Note: some legitimate ticketing or marketing systems use separate reply domains, so this is an indicator requiring context rather than standalone proof of phishing.',
      observed_value: replyToEmail || parsed.reply_to,
      expected_value: fromEmail || parsed.from_addr,
      severity: 'MEDIUM',
      confidence: 'HIGH',
      evidence_ref: `From (${fromDomain}) vs Reply-To (${replyToDomain})`,
      score_impact: 15,
      dedup_key: 'from_reply_to_mismatch',
    });
  }

  // From vs Return-Path mismatch
  if (fromDomain && returnPathDomain && extractOrganizationalDomain(fromDomain) !== extractOrganizationalDomain(returnPathDomain)) {
    makeFinding({
      category: 'Sender Routing Mismatch',
      title: 'From and Return-Path Domain Mismatch',
      description:
        'The RFC 5321 envelope Return-Path domain differs from the visible RFC 5322 From domain. Legitimate bulk mailers (ESPs) sometimes use custom bounce domains, but mismatched Return-Path is also common in domain spoofing and breaks DMARC SPF alignment.',
      observed_value: returnPathEmail || parsed.return_path,
      expected_value: fromEmail || parsed.from_addr,
      severity: 'LOW',
      confidence: 'HIGH',
      evidence_ref: `From (${fromDomain}) vs Return-Path (${returnPathDomain})`,
      score_impact: 8,
      dedup_key: 'from_return_path_mismatch',
    });
  }

  // From vs Message-ID domain mismatch
  if (fromDomain && msgIdDomain && extractOrganizationalDomain(fromDomain) !== extractOrganizationalDomain(msgIdDomain)) {
    makeFinding({
      category: 'Header Integrity',
      title: 'Message-ID Domain Differs from Sender Domain',
      description:
        'The domain part of the Message-ID header does not match the From domain. This can occur with third-party mail relays, or indicate forged sender headers generated on unrelated infrastructure.',
      observed_value: parsed.message_id,
      expected_value: `*@${fromDomain}`,
      severity: 'LOW',
      confidence: 'MEDIUM',
      evidence_ref: `Header: Message-ID (${parsed.message_id})`,
      score_impact: 5,
      dedup_key: 'msgid_domain_mismatch',
    });
  }

  // Missing Date or Message-ID
  if (isHeaderCapable && (!parsed.date_header || !parsed.message_id)) {
    makeFinding({
      category: 'Header Integrity',
      title: 'Missing Standard Tracking Headers (Date / Message-ID)',
      description: 'One or more standard RFC 5322 identification headers (Date or Message-ID) are absent.',
      observed_value: `Date: ${parsed.date_header || 'Missing'} | Message-ID: ${parsed.message_id || 'Missing'}`,
      expected_value: 'Both Date and Message-ID present',
      severity: 'LOW',
      confidence: 'HIGH',
      evidence_ref: 'Headers: Date / Message-ID',
      score_impact: 5,
      dedup_key: 'missing_std_headers',
    });
  }

  // Received chain & timestamps
  const hops = parseReceivedChain(parsed.received_headers);
  const originatingIps: string[] = [];
  if (parsed.x_originating_ip) originatingIps.push(parsed.x_originating_ip);
  for (let i = hops.length - 1; i >= 0; i--) {
    const ip = hops[i].ip;
    if (ip && !ip.startsWith('127.') && !ip.startsWith('10.') && !ip.startsWith('192.168.') && !originatingIps.includes(ip)) {
      originatingIps.push(ip);
    }
  }

  // Check timestamp inversion in Received chain (top hop should be >= bottom hop)
  for (let i = 0; i < hops.length - 1; i++) {
    const newer = hops[i];
    const older = hops[i + 1];
    if (newer.epoch_ms && older.epoch_ms && newer.epoch_ms + 300_000 < older.epoch_ms) {
      makeFinding({
        category: 'Routing Anomaly',
        title: 'Received Chain Timestamp Inversion Detected',
        description:
          'A downstream mail hop recorded a timestamp more than 5 minutes earlier than its upstream hop. This can indicate unsynchronized server clocks or forged Received headers.',
        observed_value: `Hop #${newer.index} (${newer.timestamp}) < Hop #${older.index} (${older.timestamp})`,
        expected_value: 'Chronologically increasing hop timestamps',
        severity: 'MEDIUM',
        confidence: 'MEDIUM',
        evidence_ref: `Received Hop #${newer.index} vs #${older.index}`,
        score_impact: 10,
        dedup_key: 'received_timestamp_inversion',
      });
      break;
    }
  }

  if (parsed.parse_warnings.length > 0) {
    makeFinding({
      category: 'MIME / Structure',
      title: 'Email Parsing or HTML Structure Warnings',
      description: parsed.parse_warnings.join(' | '),
      observed_value: `${parsed.parse_warnings.length} structural warning(s)`,
      expected_value: 'Clean MIME and HTML structure',
      severity: parsed.parse_warnings.some((w) => w.includes('<script>') || w.includes('<form>')) ? 'MEDIUM' : 'LOW',
      confidence: 'HIGH',
      evidence_ref: 'MIME / HTML Parser',
      score_impact: parsed.parse_warnings.some((w) => w.includes('<script>') || w.includes('<form>')) ? 12 : 3,
      dedup_key: 'mime_parse_warnings',
    });
  }

  return { findings, hops, originatingIps };
}
