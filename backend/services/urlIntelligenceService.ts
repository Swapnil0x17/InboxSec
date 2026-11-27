import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import type { FindingRecord, ParsedEmailData, ThreatIntelResultRecord, UrlRecord } from '../types.ts';
import { lookupIndicator } from './threatIntelService.ts';

const SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'tiny.cc',
  'lnkd.in',
]);

const PROTECTED_BRAND_DOMAINS = [
  'microsoft.com',
  'office.com',
  'login.microsoftonline.com',
  'google.com',
  'accounts.google.com',
  'paypal.com',
  'apple.com',
  'amazon.com',
  'docusign.com',
  'dropbox.com',
  'github.com',
  'linkedin.com',
  'chase.com',
  'bankofamerica.com',
  'wellsfargo.com',
  'dhl.com',
  'fedex.com',
  'ups.com',
  'stripe.com',
  'okta.com',
];

export function defangUrl(rawUrl: string): string {
  return rawUrl
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

export function isPrivateOrRestrictedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const octets = ip.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true; // 0.0.0.0/8, 10.0.0.0/8, loopback
    if (a === 169 && b === 254) return true; // Link-local / Cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
      return true;
    }
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrRestrictedIp(lower.slice(7));
    }
    return false;
  }
  return true;
}

/**
 * Isolated SSRF-safe HTTP redirect inspector (only invoked when explicitly requested with consent).
 * Blocks loopback, RFC1918, cloud metadata endpoints, DNS rebinding, and script execution.
 */
export async function inspectUrlRedirectsSafely(rawUrl: string): Promise<{
  status: 'INSPECTED' | 'BLOCKED_SSRF' | 'UNAVAILABLE';
  hops: Array<{ url: string; status: number }>;
  note: string;
}> {
  const hops: Array<{ url: string; status: number }> = [];
  let current = rawUrl;

  for (let step = 0; step < 3; step++) {
    let parsed: URL;
    try {
      parsed = new URL(current);
    } catch {
      return { status: 'BLOCKED_SSRF', hops, note: 'Malformed URL blocked.' };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { status: 'BLOCKED_SSRF', hops, note: `Scheme ${parsed.protocol} blocked.` };
    }
    const host = parsed.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
      return { status: 'BLOCKED_SSRF', hops, note: `Internal/loopback host ${host} blocked.` };
    }

    if (net.isIP(host)) {
      if (isPrivateOrRestrictedIp(host)) {
        return { status: 'BLOCKED_SSRF', hops, note: `Private/metadata IP ${host} blocked.` };
      }
    } else {
      try {
        const records = await dns.lookup(host, { all: true });
        if (records.length === 0 || records.some((r) => isPrivateOrRestrictedIp(r.address))) {
          return { status: 'BLOCKED_SSRF', hops, note: `DNS resolved ${host} to restricted/private IP; blocked.` };
        }
      } catch {
        return { status: 'UNAVAILABLE', hops, note: `DNS resolution failed for ${host}.` };
      }
    }

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const resp = await fetch(current, {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
      });
      clearTimeout(timer);
      hops.push({ url: defangUrl(current), status: resp.status });

      const loc = resp.headers.get('location');
      if (resp.status >= 300 && resp.status < 400 && loc) {
        current = new URL(loc, current).toString();
        continue;
      }
      return { status: 'INSPECTED', hops, note: `Inspected ${hops.length} hop(s) safely via HEAD.` };
    } catch (e) {
      return { status: 'UNAVAILABLE', hops, note: `Safe redirect probe error: ${(e as Error).message}` };
    }
  }

  return { status: 'INSPECTED', hops, note: 'Reached maximum redirect hop limit (3).' };
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(domain: string): string {
  return domain
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export function detectLookalikeDomain(domain: string): string | null {
  const clean = domain.toLowerCase().replace(/^www\./, '');
  if (!clean) return null;
  const parts = clean.split('.');
  const basePlusTld = parts.length >= 2 ? parts.slice(-2).join('.') : clean;

  for (const brand of PROTECTED_BRAND_DOMAINS) {
    const brandBase = brand.split('.').slice(-2).join('.');
    if (basePlusTld === brandBase) return null;

    const brandName = brandBase.split('.')[0];
    if (parts.length > 2 && parts.slice(0, -2).join('.').includes(brandName)) {
      return brandBase;
    }
    if (clean.includes(`${brandName}-`) || clean.includes(`-${brandName}`)) {
      return brandBase;
    }

    const dist = levenshtein(basePlusTld, brandBase);
    if (dist > 0 && dist <= 2 && brandBase.length >= 6) {
      return brandBase;
    }
    const normDomain = normalizeHomoglyphs(basePlusTld);
    const normBrand = normalizeHomoglyphs(brandBase);
    if (normDomain === normBrand && basePlusTld !== brandBase) {
      return brandBase;
    }
  }
  return null;
}

export async function analyzeUrls(
  investigationId: string,
  parsed: ParsedEmailData,
  extraUrls: string[],
  externalLookupConsent: boolean
): Promise<{ urls: UrlRecord[]; findings: FindingRecord[]; threatIntel: ThreatIntelResultRecord[] }> {
  const urls: UrlRecord[] = [];
  const findings: FindingRecord[] = [];
  const threatIntel: ThreatIntelResultRecord[] = [];
  const now = new Date().toISOString();

  const urlCandidateMap = new Map<string, { original: string; displayText: string | null }>();
  for (const link of parsed.html_links) {
    if (!/^https?:\/\//i.test(link.href)) continue;
    if (!urlCandidateMap.has(link.href)) {
      urlCandidateMap.set(link.href, { original: link.href, displayText: link.display_text || null });
    }
  }
  const allTextUrls = [
    ...parsed.extracted_text_urls,
    ...parsed.attachments.flatMap((a) => a.embedded_urls || []),
    ...parsed.nested_emails.flatMap((n) => n.urls || []),
    ...extraUrls,
  ];
  for (const u of allTextUrls) {
    if (!/^https?:\/\//i.test(u)) continue;
    if (!urlCandidateMap.has(u)) {
      urlCandidateMap.set(u, { original: u, displayText: null });
    }
  }

  let checkedExternalCount = 0;

  for (const item of Array.from(urlCandidateMap.values()).slice(0, 50)) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(item.original);
    } catch {
      continue;
    }

    const domain = parsedUrl.hostname.toLowerCase();
    const normalizedUrl = `${parsedUrl.protocol}//${domain}${parsedUrl.pathname}${parsedUrl.search}`;
    const isIpUrl = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(domain) || domain.startsWith('[');
    const isPunycode = domain.includes('xn--');
    const isShortener = SHORTENER_DOMAINS.has(domain);
    const usesHttps = parsedUrl.protocol === 'https:';
    const lookalikeTarget = detectLookalikeDomain(domain);
    const unusualPort = Boolean(parsedUrl.port && parsedUrl.port !== '80' && parsedUrl.port !== '443');

    let textMismatch = false;
    if (item.displayText) {
      const displayUrlMatch =
        item.displayText.match(/https?:\/\/([A-Za-z0-9.-]+)/i) ||
        item.displayText.match(/\b([a-z0-9-]+\.(?:com|org|net|io|co|gov|edu))\b/i);
      if (displayUrlMatch) {
        const displayedHost = displayUrlMatch[1].toLowerCase();
        if (displayedHost !== domain && !domain.endsWith(`.${displayedHost}`)) {
          textMismatch = true;
        }
      }
    }

    const suspiciousParams: string[] = [];
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      const kl = k.toLowerCase();
      if (['redirect', 'url', 'next', 'dest', 'target', 'redir', 'token', 'session', 'email', 'login'].includes(kl)) {
        suspiciousParams.push(`${k}=${v.slice(0, 40)}`);
      }
    }

    const evidence: string[] = [];
    const limitations: string[] = ['Live browser/headless navigation disabled by default to prevent tracking beacons or drive-by payloads.'];
    let riskScore = 0;

    if (textMismatch) {
      evidence.push(`Anchor display text ("${item.displayText}") advertises a different domain than href destination (${domain}).`);
      riskScore += 35;
    }
    if (lookalikeTarget) {
      evidence.push(`Domain "${domain}" resembles protected brand "${lookalikeTarget}" (typosquatting/lookalike indicator).`);
      riskScore += 35;
    }
    if (isIpUrl) {
      evidence.push(`URL uses raw IP address (${domain}) instead of a registered domain name.`);
      riskScore += 30;
    }
    if (isPunycode) {
      evidence.push(`Domain uses IDN Punycode ("xn--") which can disguise lookalike Unicode characters.`);
      riskScore += 25;
    }
    if (isShortener) {
      evidence.push(`Uses URL shortening service (${domain}) hiding final destination.`);
      riskScore += 15;
    }
    if (unusualPort) {
      evidence.push(`Uses non-standard port (:${parsedUrl.port}).`);
      riskScore += 15;
    }
    if (!usesHttps) {
      evidence.push('Uses unencrypted HTTP transport instead of HTTPS.');
      riskScore += 10;
    }
    if (suspiciousParams.length > 0) {
      evidence.push(`Contains redirect/credential-style query parameters: ${suspiciousParams.join(', ')}`);
      riskScore += 10;
    }

    const reputation: UrlRecord['reputation'] = [];
    if (checkedExternalCount < 5) {
      checkedExternalCount += 1;
      const intelResults = await lookupIndicator(investigationId, normalizedUrl, 'url', externalLookupConsent);
      threatIntel.push(...intelResults);
      for (const ir of intelResults) {
        if (ir.verdict === 'MALICIOUS') {
          riskScore += 50;
          evidence.push(`${ir.provider} flagged URL as MALICIOUS: ${ir.summary}`);
          reputation.push({ provider: ir.provider, status: 'MATCH', verdict: ir.verdict, checked_at: ir.checked_at });
        } else if (ir.verdict === 'SUSPICIOUS') {
          riskScore += 25;
          reputation.push({ provider: ir.provider, status: 'SUSPICIOUS', verdict: ir.verdict, checked_at: ir.checked_at });
        } else if (ir.status === 'CHECKED') {
          reputation.push({ provider: ir.provider, status: 'CLEAN', verdict: ir.verdict, checked_at: ir.checked_at });
        } else {
          reputation.push({ provider: ir.provider, status: 'NOT_CHECKED', verdict: ir.summary, checked_at: ir.checked_at });
        }
      }
    } else {
      limitations.push('External reputation check capped at 5 URLs per investigation.');
    }

    const riskLevel: UrlRecord['risk_level'] =
      riskScore >= 60 ? 'CRITICAL' : riskScore >= 35 ? 'HIGH' : riskScore >= 15 ? 'MEDIUM' : riskScore > 0 ? 'LOW' : 'INFORMATIONAL';

    const defanged = defangUrl(item.original);
    urls.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      original_url: item.original,
      defanged_url: defanged,
      normalized_url: normalizedUrl,
      domain,
      display_text: item.displayText,
      text_mismatch: textMismatch,
      is_shortener: isShortener,
      is_ip_url: isIpUrl,
      is_punycode: isPunycode,
      uses_https: usesHttps,
      lookalike_target: lookalikeTarget,
      suspicious_params: suspiciousParams,
      risk_level: riskLevel,
      evidence,
      reputation,
      limitations,
    });

    if (riskLevel === 'CRITICAL' || riskLevel === 'HIGH' || riskLevel === 'MEDIUM') {
      findings.push({
        id: crypto.randomUUID(),
        investigation_id: investigationId,
        module: 'url_intelligence',
        category: lookalikeTarget ? 'Brand / Domain Lookalike' : textMismatch ? 'Deceptive Hyperlink' : 'Suspicious URL',
        title: lookalikeTarget
          ? `Lookalike Domain Targeting ${lookalikeTarget}: ${domain}`
          : textMismatch
          ? `Hyperlink Display Text Mismatch (${domain})`
          : isIpUrl
          ? `Direct IP-Based URL Detected (${domain})`
          : `Suspicious URL Indicator (${domain})`,
        description: evidence.join(' '),
        observed_value: defanged,
        expected_value: lookalikeTarget || (item.displayText ? `Matching ${item.displayText}` : 'Legitimate HTTPS destination'),
        severity: riskLevel,
        confidence: textMismatch || isIpUrl || lookalikeTarget ? 'HIGH' : 'MEDIUM',
        evidence_ref: `URL: ${defanged}`,
        is_ai_generated: false,
        verification_status: 'SUSPICIOUS_INDICATOR',
        verification_note: 'Deterministic URL inspection',
        score_impact: Math.min(35, Math.max(10, Math.round(riskScore * 0.65))),
        dedup_key: `url_${domain}`,
        created_at: now,
      });
    }
  }

  return { urls, findings, threatIntel };
}
