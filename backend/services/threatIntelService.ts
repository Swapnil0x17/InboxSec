import crypto from 'node:crypto';
import type { ThreatIntelResultRecord } from '../types.ts';

export interface ThreatIntelProviderStatus {
  provider: string;
  configured: boolean;
  requiresKey: boolean;
  description: string;
  supportedTypes: Array<'url' | 'domain' | 'ip' | 'hash'>;
}

interface CacheEntry {
  result: Omit<ThreatIntelResultRecord, 'id' | 'investigation_id'>;
  expiresAt: number;
}

const intelCache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 10 * 60 * 1000;

export function getThreatIntelProviders(): ThreatIntelProviderStatus[] {
  return [
    {
      provider: 'URLhaus',
      configured: true, // Public API (optional auth-key header supported)
      requiresKey: false,
      description: 'abuse.ch URLhaus malicious URL and payload database',
      supportedTypes: ['url', 'domain', 'hash'],
    },
    {
      provider: 'VirusTotal',
      configured: Boolean(process.env.VIRUSTOTAL_API_KEY),
      requiresKey: true,
      description: 'VirusTotal v3 multi-engine URL, domain, IP, and SHA-256 reputation',
      supportedTypes: ['url', 'domain', 'ip', 'hash'],
    },
    {
      provider: 'Google Safe Browsing',
      configured: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY),
      requiresKey: true,
      description: 'Google Safe Browsing Lookup API v4 for phishing and malware URLs',
      supportedTypes: ['url'],
    },
    {
      provider: 'AbuseIPDB',
      configured: Boolean(process.env.ABUSEIPDB_API_KEY),
      requiresKey: true,
      description: 'AbuseIPDB v2 sending IP abuse confidence lookup',
      supportedTypes: ['ip'],
    },
  ];
}

async function fetchWithTimeout(url: string, init: RequestInit, timeoutMs = 6000): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function queryUrlhaus(indicator: string, type: 'url' | 'domain' | 'hash'): Promise<Omit<ThreatIntelResultRecord, 'id' | 'investigation_id'>> {
  const now = new Date().toISOString();
  const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (process.env.URLHAUS_AUTH_KEY) {
    headers['Auth-Key'] = process.env.URLHAUS_AUTH_KEY;
  }

  try {
    const endpoint =
      type === 'url'
        ? 'https://urlhaus-api.abuse.ch/v1/url/'
        : type === 'domain'
        ? 'https://urlhaus-api.abuse.ch/v1/host/'
        : 'https://urlhaus-api.abuse.ch/v1/payload/';
    const paramKey = type === 'url' ? 'url' : type === 'domain' ? 'host' : 'sha256_hash';
    const body = new URLSearchParams({ [paramKey]: indicator }).toString();

    const resp = await fetchWithTimeout(endpoint, { method: 'POST', headers, body });
    if (resp.status === 429) {
      return {
        provider: 'URLhaus',
        indicator,
        indicator_type: type,
        status: 'RATE_LIMITED',
        verdict: 'RATE_LIMITED',
        summary: 'URLhaus API rate limit reached; retry later.',
        checked_at: now,
      };
    }
    if (!resp.ok) {
      return {
        provider: 'URLhaus',
        indicator,
        indicator_type: type,
        status: 'UNAVAILABLE',
        verdict: 'PROVIDER_UNAVAILABLE',
        summary: `URLhaus returned HTTP ${resp.status}.`,
        checked_at: now,
      };
    }
    const json = (await resp.json()) as Record<string, unknown>;
    const qStatus = String(json.query_status || '');
    if (qStatus === 'ok') {
      const threat = json.threat ? String(json.threat) : 'malware/phishing payload';
      return {
        provider: 'URLhaus',
        indicator,
        indicator_type: type,
        status: 'CHECKED',
        verdict: 'MALICIOUS',
        summary: `Matched in URLhaus database (${threat}).`,
        checked_at: now,
      };
    }
    if (qStatus === 'no_results') {
      return {
        provider: 'URLhaus',
        indicator,
        indicator_type: type,
        status: 'CHECKED',
        verdict: 'NOT_LISTED',
        summary: 'Not listed in URLhaus database (absence of listing does not prove indicator is benign).',
        checked_at: now,
      };
    }
    return {
      provider: 'URLhaus',
      indicator,
      indicator_type: type,
      status: 'CHECKED',
      verdict: 'UNKNOWN',
      summary: `URLhaus status: ${qStatus || 'unknown'}.`,
      checked_at: now,
    };
  } catch (err) {
    return {
      provider: 'URLhaus',
      indicator,
      indicator_type: type,
      status: 'UNAVAILABLE',
      verdict: 'PROVIDER_UNAVAILABLE',
      summary: `URLhaus lookup unavailable: ${(err as Error).message}`,
      checked_at: now,
    };
  }
}

async function queryVirusTotal(
  indicator: string,
  type: 'url' | 'domain' | 'ip' | 'hash'
): Promise<Omit<ThreatIntelResultRecord, 'id' | 'investigation_id'>> {
  const now = new Date().toISOString();
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) {
    return {
      provider: 'VirusTotal',
      indicator,
      indicator_type: type,
      status: 'NOT_CHECKED',
      verdict: 'PROVIDER_UNAVAILABLE',
      summary: 'NOT CHECKED / PROVIDER UNAVAILABLE (VIRUSTOTAL_API_KEY not configured).',
      checked_at: now,
    };
  }

  try {
    let url = '';
    if (type === 'url') {
      const urlId = Buffer.from(indicator).toString('base64url');
      url = `https://www.virustotal.com/api/v3/urls/${urlId}`;
    } else if (type === 'domain') {
      url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(indicator)}`;
    } else if (type === 'ip') {
      url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(indicator)}`;
    } else {
      url = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(indicator)}`;
    }

    const resp = await fetchWithTimeout(url, { headers: { 'x-apikey': apiKey } });
    if (resp.status === 429) {
      return {
        provider: 'VirusTotal',
        indicator,
        indicator_type: type,
        status: 'RATE_LIMITED',
        verdict: 'RATE_LIMITED',
        summary: 'VirusTotal API quota/rate limit exceeded.',
        checked_at: now,
      };
    }
    if (resp.status === 404) {
      return {
        provider: 'VirusTotal',
        indicator,
        indicator_type: type,
        status: 'CHECKED',
        verdict: 'NOT_LISTED',
        summary: 'Indicator has no existing VirusTotal record.',
        checked_at: now,
      };
    }
    if (!resp.ok) {
      return {
        provider: 'VirusTotal',
        indicator,
        indicator_type: type,
        status: 'ERROR',
        verdict: 'ERROR',
        summary: `VirusTotal returned HTTP ${resp.status}.`,
        checked_at: now,
      };
    }

    const data = (await resp.json()) as {
      data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number } } };
    };
    const stats = data.data?.attributes?.last_analysis_stats;
    const mal = stats?.malicious || 0;
    const susp = stats?.suspicious || 0;
    const verdict = mal > 0 ? 'MALICIOUS' : susp > 0 ? 'SUSPICIOUS' : 'NO_DETECTIONS';

    return {
      provider: 'VirusTotal',
      indicator,
      indicator_type: type,
      status: 'CHECKED',
      verdict,
      summary: `VirusTotal detections: ${mal} malicious, ${susp} suspicious, ${stats?.harmless || 0} harmless.`,
      checked_at: now,
    };
  } catch (err) {
    return {
      provider: 'VirusTotal',
      indicator,
      indicator_type: type,
      status: 'UNAVAILABLE',
      verdict: 'PROVIDER_UNAVAILABLE',
      summary: `VirusTotal unreachable: ${(err as Error).message}`,
      checked_at: now,
    };
  }
}

async function queryGoogleSafeBrowsing(urlIndicator: string): Promise<Omit<ThreatIntelResultRecord, 'id' | 'investigation_id'>> {
  const now = new Date().toISOString();
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!apiKey) {
    return {
      provider: 'Google Safe Browsing',
      indicator: urlIndicator,
      indicator_type: 'url',
      status: 'NOT_CHECKED',
      verdict: 'PROVIDER_UNAVAILABLE',
      summary: 'NOT CHECKED / PROVIDER UNAVAILABLE (GOOGLE_SAFE_BROWSING_API_KEY not configured).',
      checked_at: now,
    };
  }
  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    const payload = {
      client: { clientId: 'inboxsec', clientVersion: '1.0.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url: urlIndicator }],
      },
    };
    const resp = await fetchWithTimeout(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      return {
        provider: 'Google Safe Browsing',
        indicator: urlIndicator,
        indicator_type: 'url',
        status: 'ERROR',
        verdict: 'ERROR',
        summary: `Google Safe Browsing returned HTTP ${resp.status}.`,
        checked_at: now,
      };
    }
    const json = (await resp.json()) as { matches?: Array<{ threatType?: string }> };
    if (json.matches && json.matches.length > 0) {
      return {
        provider: 'Google Safe Browsing',
        indicator: urlIndicator,
        indicator_type: 'url',
        status: 'CHECKED',
        verdict: 'MALICIOUS',
        summary: `Flagged by Safe Browsing: ${json.matches.map((m) => m.threatType).join(', ')}.`,
        checked_at: now,
      };
    }
    return {
      provider: 'Google Safe Browsing',
      indicator: urlIndicator,
      indicator_type: 'url',
      status: 'CHECKED',
      verdict: 'NOT_LISTED',
      summary: 'No threat matches found in Google Safe Browsing.',
      checked_at: now,
    };
  } catch (err) {
    return {
      provider: 'Google Safe Browsing',
      indicator: urlIndicator,
      indicator_type: 'url',
      status: 'UNAVAILABLE',
      verdict: 'PROVIDER_UNAVAILABLE',
      summary: `Google Safe Browsing unreachable: ${(err as Error).message}`,
      checked_at: now,
    };
  }
}

async function queryAbuseIpDb(ip: string): Promise<Omit<ThreatIntelResultRecord, 'id' | 'investigation_id'>> {
  const now = new Date().toISOString();
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  if (!apiKey) {
    return {
      provider: 'AbuseIPDB',
      indicator: ip,
      indicator_type: 'ip',
      status: 'NOT_CHECKED',
      verdict: 'PROVIDER_UNAVAILABLE',
      summary: 'NOT CHECKED / PROVIDER UNAVAILABLE (ABUSEIPDB_API_KEY not configured).',
      checked_at: now,
    };
  }
  try {
    const resp = await fetchWithTimeout(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      { headers: { Key: apiKey, Accept: 'application/json' } }
    );
    if (!resp.ok) {
      return {
        provider: 'AbuseIPDB',
        indicator: ip,
        indicator_type: 'ip',
        status: 'ERROR',
        verdict: 'ERROR',
        summary: `AbuseIPDB returned HTTP ${resp.status}.`,
        checked_at: now,
      };
    }
    const json = (await resp.json()) as { data?: { abuseConfidenceScore?: number; totalReports?: number } };
    const score = json.data?.abuseConfidenceScore ?? 0;
    const reports = json.data?.totalReports ?? 0;
    return {
      provider: 'AbuseIPDB',
      indicator: ip,
      indicator_type: 'ip',
      status: 'CHECKED',
      verdict: score >= 50 ? 'MALICIOUS' : score > 15 ? 'SUSPICIOUS' : 'LOW_ABUSE',
      summary: `AbuseIPDB confidence score: ${score}% (${reports} reports in 90 days).`,
      checked_at: now,
    };
  } catch (err) {
    return {
      provider: 'AbuseIPDB',
      indicator: ip,
      indicator_type: 'ip',
      status: 'UNAVAILABLE',
      verdict: 'PROVIDER_UNAVAILABLE',
      summary: `AbuseIPDB unreachable: ${(err as Error).message}`,
      checked_at: now,
    };
  }
}

export async function lookupIndicator(
  investigationId: string,
  indicator: string,
  type: 'url' | 'domain' | 'ip' | 'hash',
  externalConsent: boolean
): Promise<ThreatIntelResultRecord[]> {
  const now = new Date().toISOString();
  if (!externalConsent) {
    return [
      {
        id: crypto.randomUUID(),
        investigation_id: investigationId,
        provider: 'External Threat Intel',
        indicator,
        indicator_type: type,
        status: 'NOT_CHECKED',
        verdict: 'NOT_CHECKED_CONSENT_REQUIRED',
        summary: 'NOT CHECKED / CONSENT NOT GRANTED — External lookup withheld to protect private email indicators.',
        checked_at: now,
      },
    ];
  }

  const tasks: Array<Promise<Omit<ThreatIntelResultRecord, 'id' | 'investigation_id'>>> = [];

  const runCached = async (
    providerKey: string,
    fn: () => Promise<Omit<ThreatIntelResultRecord, 'id' | 'investigation_id'>>
  ) => {
    const cacheKey = `${providerKey}:${type}:${indicator}`;
    const cached = intelCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.result;
    }
    const res = await fn();
    if (res.status === 'CHECKED') {
      intelCache.set(cacheKey, { result: res, expiresAt: Date.now() + CACHE_TTL_MS });
    }
    return res;
  };

  if (type === 'url' || type === 'domain' || type === 'hash') {
    tasks.push(runCached('urlhaus', () => queryUrlhaus(indicator, type)));
  }
  if (type === 'url') {
    tasks.push(runCached('gsb', () => queryGoogleSafeBrowsing(indicator)));
  }
  if (type === 'ip') {
    tasks.push(runCached('abuseipdb', () => queryAbuseIpDb(indicator)));
  }
  tasks.push(runCached('virustotal', () => queryVirusTotal(indicator, type)));

  const results = await Promise.all(tasks);
  return results.map((r) => ({
    id: crypto.randomUUID(),
    investigation_id: investigationId,
    ...r,
  }));
}
