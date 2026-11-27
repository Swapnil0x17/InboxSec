import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type { AuthResultRecord, AuthStatus, FindingRecord, ParsedEmailData } from '../types.ts';
import { extractDomainFromAddress } from './headerForensicsService.ts';

function normalizeAuthStatus(raw: string | undefined): AuthStatus {
  if (!raw) return 'UNKNOWN';
  const upper = raw.toUpperCase();
  const valid: AuthStatus[] = ['PASS', 'FAIL', 'SOFTFAIL', 'NEUTRAL', 'NONE', 'TEMPERROR', 'PERMERROR', 'UNKNOWN', 'NOT_AVAILABLE'];
  return valid.includes(upper as AuthStatus) ? (upper as AuthStatus) : 'UNKNOWN';
}

function getOrgDomain(domain: string | null): string | null {
  if (!domain) return null;
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  return parts.length <= 2 ? parts.join('.') : parts.slice(-2).join('.');
}

async function resolveTxtSafe(hostname: string): Promise<{ status: 'CHECKED' | 'NXDOMAIN' | 'UNAVAILABLE' | 'ERROR'; records: string[] }> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4000);
    const rows = await Promise.race([
      dns.resolveTxt(hostname),
      new Promise<never>((_, reject) => {
        controller.signal.addEventListener('abort', () => reject(new Error('DNS lookup timed out')));
      }),
    ]);
    clearTimeout(timeout);
    return { status: 'CHECKED', records: rows.map((chunks) => chunks.join('')) };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOTFOUND' || code === 'ENODATA') {
      return { status: 'NXDOMAIN', records: [] };
    }
    return { status: 'UNAVAILABLE', records: [] };
  }
}

export async function analyzeAuthentication(
  investigationId: string,
  parsed: ParsedEmailData,
  externalLookupConsent: boolean
): Promise<{ authResults: AuthResultRecord[]; findings: FindingRecord[] }> {
  const authResults: AuthResultRecord[] = [];
  const findings: FindingRecord[] = [];
  const now = new Date().toISOString();

  const fromDomain = extractDomainFromAddress(parsed.from_addr);
  const returnPathDomain = extractDomainFromAddress(parsed.return_path);
  const combinedAuthHeaders = parsed.authentication_results.join(' ; ');

  // 1. SPF Analysis
  let spfStatus: AuthStatus = 'NOT_AVAILABLE';
  const spfMatch = combinedAuthHeaders.match(/\bspf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
  if (spfMatch) {
    spfStatus = normalizeAuthStatus(spfMatch[1]);
  } else if (parsed.received_spf.length > 0) {
    const recSpf = parsed.received_spf[0].match(/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
    if (recSpf) spfStatus = normalizeAuthStatus(recSpf[1]);
  }

  const spfDomainToInspect = returnPathDomain || fromDomain;
  let spfDnsRecord: string | null = null;
  let spfDnsStatus: AuthResultRecord['dns_lookup_status'] = 'NOT_CHECKED';
  const spfLimitations: string[] = [
    'An SPF DNS record defines authorized sending policy; it does not prove an individual email passed SPF unless a trustworthy receiving MTA verified the connecting IP.',
  ];

  if (externalLookupConsent && spfDomainToInspect) {
    const dnsRes = await resolveTxtSafe(spfDomainToInspect);
    spfDnsStatus = dnsRes.status;
    const spfTxt = dnsRes.records.find((r) => r.toLowerCase().startsWith('v=spf1'));
    spfDnsRecord = spfTxt || null;
  } else if (!externalLookupConsent) {
    spfLimitations.push('DNS SPF policy inspection skipped because external network lookup consent was not granted.');
  }

  let spfExplanation = '';
  if (spfStatus === 'NOT_AVAILABLE') {
    spfExplanation = 'No Authentication-Results or Received-SPF header was present in the submitted evidence to confirm SPF evaluation.';
  } else if (spfStatus === 'PASS') {
    spfExplanation = 'Receiving mail server header reports SPF=PASS for the envelope sender IP.';
  } else {
    spfExplanation = `Receiving mail server header reports SPF=${spfStatus}.`;
  }
  if (spfDnsRecord && spfDnsRecord.includes('+all')) {
    spfExplanation += ' Warning: published SPF DNS policy ends with +all (permits any host on the internet to send).';
  }

  const spfAlignment: AuthResultRecord['alignment_status'] =
    fromDomain && returnPathDomain
      ? getOrgDomain(fromDomain) === getOrgDomain(returnPathDomain)
        ? 'ALIGNED'
        : 'MISALIGNED'
      : 'NOT_AVAILABLE';

  authResults.push({
    id: crypto.randomUUID(),
    investigation_id: investigationId,
    protocol: 'SPF',
    header_status: spfStatus,
    dns_record: spfDnsRecord,
    dns_lookup_status: spfDnsStatus,
    alignment_status: spfAlignment,
    signing_domain: spfDomainToInspect,
    selector: null,
    policy_mode: spfDnsRecord?.match(/([~?\-+]all)\b/i)?.[1] || null,
    explanation: spfExplanation,
    limitations: spfLimitations,
  });

  if (spfStatus === 'FAIL' || spfStatus === 'SOFTFAIL') {
    findings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'auth_analysis',
      category: 'Email Authentication',
      title: `SPF Authentication ${spfStatus}`,
      description: `The Authentication-Results / Received-SPF header indicates the sending IP failed SPF authorization (${spfStatus}). Note: SPF failure alone can occur from unconfigured forwarding and is not standalone proof of phishing.`,
      observed_value: spfStatus,
      expected_value: 'PASS',
      severity: spfStatus === 'FAIL' ? 'HIGH' : 'MEDIUM',
      confidence: 'HIGH',
      evidence_ref: 'Header: Authentication-Results / Received-SPF',
      is_ai_generated: false,
      verification_status: 'CONFIRMED',
      verification_note: 'Parsed from receiving MTA headers',
      score_impact: spfStatus === 'FAIL' ? 18 : 10,
      dedup_key: 'auth_spf_fail',
      created_at: now,
    });
  }

  if (spfDnsRecord && spfDnsRecord.includes('+all')) {
    findings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'auth_analysis',
      category: 'DNS Policy Weakness',
      title: 'Overly Permissive SPF Record (+all)',
      description: `Domain ${spfDomainToInspect} publishes "+all" in its SPF TXT record, allowing any IP address to pass SPF.`,
      observed_value: spfDnsRecord,
      expected_value: '-all or ~all qualifier',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      evidence_ref: `DNS TXT: ${spfDomainToInspect}`,
      is_ai_generated: false,
      verification_status: 'CONFIRMED',
      verification_note: 'Verified via live DNS TXT lookup',
      score_impact: 8,
      dedup_key: 'spf_plus_all',
      created_at: now,
    });
  }

  // 2. DKIM Analysis
  let dkimStatus: AuthStatus = 'NOT_AVAILABLE';
  const dkimHeaderMatch = combinedAuthHeaders.match(/\bdkim\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
  if (dkimHeaderMatch) {
    dkimStatus = normalizeAuthStatus(dkimHeaderMatch[1]);
  } else if (parsed.dkim_signatures.length > 0) {
    dkimStatus = 'UNKNOWN';
  }

  let dkimDomain: string | null = null;
  let dkimSelector: string | null = null;
  if (parsed.dkim_signatures.length > 0) {
    const firstSig = parsed.dkim_signatures[0];
    const dMatch = firstSig.match(/\bd=([^;\s]+)/i);
    const sMatch = firstSig.match(/\bs=([^;\s]+)/i);
    dkimDomain = dMatch ? dMatch[1].toLowerCase() : null;
    dkimSelector = sMatch ? sMatch[1] : null;
  }

  let dkimDnsRecord: string | null = null;
  let dkimDnsStatus: AuthResultRecord['dns_lookup_status'] = 'NOT_CHECKED';
  const dkimLimitations: string[] = [
    'Cryptographic DKIM body-hash verification requires exact unaltered raw message bytes; Authentication-Results headers reflect the receiving MTA evaluation.',
  ];

  if (externalLookupConsent && dkimDomain && dkimSelector) {
    const dkimHost = `${dkimSelector}._domainkey.${dkimDomain}`;
    const dnsRes = await resolveTxtSafe(dkimHost);
    dkimDnsStatus = dnsRes.status;
    dkimDnsRecord = dnsRes.records.find((r) => r.includes('p=')) || dnsRes.records[0] || null;
  } else if (!externalLookupConsent) {
    dkimLimitations.push('Public DKIM selector DNS key lookup skipped without external network consent.');
  }

  const dkimAlignment: AuthResultRecord['alignment_status'] =
    fromDomain && dkimDomain
      ? getOrgDomain(fromDomain) === getOrgDomain(dkimDomain)
        ? 'ALIGNED'
        : 'MISALIGNED'
      : 'NOT_AVAILABLE';

  authResults.push({
    id: crypto.randomUUID(),
    investigation_id: investigationId,
    protocol: 'DKIM',
    header_status: dkimStatus,
    dns_record: dkimDnsRecord,
    dns_lookup_status: dkimDnsStatus,
    alignment_status: dkimAlignment,
    signing_domain: dkimDomain,
    selector: dkimSelector,
    policy_mode: null,
    explanation:
      parsed.dkim_signatures.length > 0
        ? `DKIM-Signature present (d=${dkimDomain || 'unknown'}, s=${dkimSelector || 'unknown'}). Reported MTA status: ${dkimStatus}.`
        : `No DKIM-Signature header found. Reported MTA status: ${dkimStatus}.`,
    limitations: dkimLimitations,
  });

  if (dkimStatus === 'FAIL') {
    findings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'auth_analysis',
      category: 'Email Authentication',
      title: 'DKIM Signature Verification Failed',
      description: 'The receiving server reported DKIM=FAIL, meaning message headers or body were altered in transit or the signature is invalid.',
      observed_value: 'FAIL',
      expected_value: 'PASS',
      severity: 'HIGH',
      confidence: 'HIGH',
      evidence_ref: 'Header: Authentication-Results (dkim=fail)',
      is_ai_generated: false,
      verification_status: 'CONFIRMED',
      verification_note: 'Parsed from Authentication-Results',
      score_impact: 18,
      dedup_key: 'auth_dkim_fail',
      created_at: now,
    });
  } else if (parsed.dkim_signatures.length === 0 && parsed.from_addr) {
    findings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'auth_analysis',
      category: 'Email Authentication',
      title: 'No DKIM Signature Present',
      description: 'The message does not carry a DKIM-Signature header, preventing cryptographic verification of sender domain integrity.',
      observed_value: 'Absent',
      expected_value: 'Signed DKIM-Signature aligned with sender domain',
      severity: 'LOW',
      confidence: 'HIGH',
      evidence_ref: 'Header: DKIM-Signature',
      is_ai_generated: false,
      verification_status: 'CONFIRMED',
      verification_note: 'Deterministic header check',
      score_impact: 6,
      dedup_key: 'auth_dkim_missing',
      created_at: now,
    });
  }

  // 3. DMARC Analysis
  let dmarcStatus: AuthStatus = 'NOT_AVAILABLE';
  const dmarcHeaderMatch = combinedAuthHeaders.match(/\bdmarc\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
  if (dmarcHeaderMatch) {
    dmarcStatus = normalizeAuthStatus(dmarcHeaderMatch[1]);
  }

  let dmarcDnsRecord: string | null = null;
  let dmarcDnsStatus: AuthResultRecord['dns_lookup_status'] = 'NOT_CHECKED';
  let dmarcPolicy: string | null = null;
  const dmarcLimitations: string[] = [
    'A published DMARC DNS policy indicates domain owner intent (p=none/quarantine/reject) but does not prove this specific email passed DMARC.',
  ];

  if (externalLookupConsent && fromDomain) {
    const dnsRes = await resolveTxtSafe(`_dmarc.${fromDomain}`);
    dmarcDnsStatus = dnsRes.status;
    dmarcDnsRecord = dnsRes.records.find((r) => r.toLowerCase().startsWith('v=dmarc1')) || null;
    if (dmarcDnsRecord) {
      const pMatch = dmarcDnsRecord.match(/\bp\s*=\s*(none|quarantine|reject)\b/i);
      dmarcPolicy = pMatch ? `p=${pMatch[1].toLowerCase()}` : null;
    }
  } else if (!externalLookupConsent) {
    dmarcLimitations.push('DMARC DNS policy lookup skipped because external network lookup consent was not granted.');
  }

  const dmarcAligned: AuthResultRecord['alignment_status'] =
    spfAlignment === 'ALIGNED' || dkimAlignment === 'ALIGNED'
      ? 'ALIGNED'
      : spfAlignment === 'MISALIGNED' && dkimAlignment === 'MISALIGNED'
      ? 'MISALIGNED'
      : 'NOT_AVAILABLE';

  authResults.push({
    id: crypto.randomUUID(),
    investigation_id: investigationId,
    protocol: 'DMARC',
    header_status: dmarcStatus,
    dns_record: dmarcDnsRecord,
    dns_lookup_status: dmarcDnsStatus,
    alignment_status: dmarcAligned,
    signing_domain: fromDomain,
    selector: null,
    policy_mode: dmarcPolicy,
    explanation:
      dmarcStatus === 'NOT_AVAILABLE'
        ? `No DMARC Authentication-Results header present.${dmarcPolicy ? ` Published DNS policy: ${dmarcPolicy}.` : ''}`
        : `Receiving MTA reported DMARC=${dmarcStatus}.${dmarcPolicy ? ` Published DNS policy: ${dmarcPolicy}.` : ''}`,
    limitations: dmarcLimitations,
  });

  if (dmarcStatus === 'FAIL') {
    findings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'auth_analysis',
      category: 'Email Authentication',
      title: 'DMARC Evaluation Failed',
      description:
        'The receiving server reported DMARC=FAIL, meaning neither SPF nor DKIM aligned with the visible From domain.',
      observed_value: 'FAIL',
      expected_value: 'PASS',
      severity: 'HIGH',
      confidence: 'HIGH',
      evidence_ref: 'Header: Authentication-Results (dmarc=fail)',
      is_ai_generated: false,
      verification_status: 'CONFIRMED',
      verification_note: 'Parsed from Authentication-Results',
      score_impact: 20,
      dedup_key: 'auth_dmarc_fail',
      created_at: now,
    });
  } else if (dmarcPolicy === 'p=none') {
    findings.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      module: 'auth_analysis',
      category: 'DNS Policy Weakness',
      title: 'Sender Domain Uses Monitoring-Only DMARC Policy (p=none)',
      description: `Domain ${fromDomain} publishes DMARC p=none, which instructs receiving servers to take no quarantine/reject action on unauthenticated spoofing.`,
      observed_value: dmarcDnsRecord,
      expected_value: 'p=quarantine or p=reject',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      evidence_ref: `DNS TXT: _dmarc.${fromDomain}`,
      is_ai_generated: false,
      verification_status: 'CONFIRMED',
      verification_note: 'Verified via live DNS TXT lookup',
      score_impact: 2,
      dedup_key: 'dmarc_p_none',
      created_at: now,
    });
  }

  return { authResults, findings };
}
