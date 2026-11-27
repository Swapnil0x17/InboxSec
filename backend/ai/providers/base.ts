import dns from 'node:dns/promises';
import net from 'node:net';
import { isPrivateOrRestrictedIp } from '../../services/urlIntelligenceService.ts';
import type { AiModelCatalogItem, AiProviderConnectionStatus, AiProviderKind } from '../../types.ts';

export interface AiGenerationRequest {
  model: string;
  systemPrompt: string;
  userPrompt: string;
  messages?: Array<{ role: 'user' | 'assistant'; content: string }>;
  temperature?: number;
  maxOutputTokens?: number;
  timeoutMs?: number;
  jsonMode?: boolean;
  responseSchema?: unknown;
}

export interface AiGenerationResponse {
  text: string;
  model: string;
  inputTokens: number | null;
  outputTokens: number | null;
}

export interface ProviderRuntimeConfig {
  providerId: string;
  providerType: AiProviderKind;
  apiKey: string | null;
  baseUrl: string | null;
  organization: string | null;
  project: string | null;
  allowLocalEndpoint: boolean;
  defaultModel: string;
  temperature: number;
  maxOutputTokens: number;
  timeoutMs: number;
}

export interface ProviderTestResult {
  ok: boolean;
  status: AiProviderConnectionStatus;
  latencyMs: number;
  testedAt: string;
  model: string;
  detail: string;
  error: string | null;
}

export interface AiProviderAdapter {
  readonly type: AiProviderKind;
  readonly displayName: string;
  readonly requiresApiKey: boolean;
  readonly isLocal: boolean;
  readonly supportsTemperature: boolean;
  readonly supportsStreaming: boolean;

  generate(config: ProviderRuntimeConfig, req: AiGenerationRequest): Promise<AiGenerationResponse>;
  generateStream?(
    config: ProviderRuntimeConfig,
    req: AiGenerationRequest,
    onChunk: (delta: string) => void
  ): Promise<AiGenerationResponse>;
  listModels(config: ProviderRuntimeConfig): Promise<AiModelCatalogItem[]>;
  testConnection(config: ProviderRuntimeConfig): Promise<ProviderTestResult>;
}

/**
 * Validates custom AI endpoint URLs against SSRF / cloud-metadata / unsafe private addresses.
 * Allows explicit localhost/LAN endpoints ONLY when allowLocalEndpoint === true, and ALWAYS blocks cloud metadata 169.254.0.0/16.
 */
export async function validateProviderEndpointUrl(
  rawUrl: string,
  allowLocalEndpoint: boolean
): Promise<{ valid: boolean; normalizedUrl?: string; reason?: string }> {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    return { valid: false, reason: 'Endpoint base URL is empty.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: 'Endpoint URL is malformed.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: `Unsupported URL scheme ${parsed.protocol}; only http:// and https:// are permitted.` };
  }

  const host = parsed.hostname.toLowerCase();
  if (host === '169.254.169.254' || host.startsWith('169.254.') || host === 'metadata.google.internal') {
    return { valid: false, reason: 'Cloud metadata addresses (169.254.0.0/16) are strictly blocked.' };
  }

  const isLocalName = host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal') || host === '127.0.0.1' || host === '::1';
  if (net.isIP(host)) {
    if (isPrivateOrRestrictedIp(host) && !allowLocalEndpoint) {
      return {
        valid: false,
        reason: `Private or loopback IP (${host}) rejected. Enable "Authorize Local Endpoint" explicitly if running a trusted local server.`,
      };
    }
  } else if (isLocalName) {
    if (!allowLocalEndpoint) {
      return {
        valid: false,
        reason: `Local hostname (${host}) rejected. Enable "Authorize Local Endpoint" explicitly if running a local model server.`,
      };
    }
  } else {
    try {
      const records = await dns.lookup(host, { all: true });
      if (records.some((r) => r.address.startsWith('169.254.'))) {
        return { valid: false, reason: `DNS for ${host} resolved to blocked link-local metadata range.` };
      }
      if (!allowLocalEndpoint && records.some((r) => isPrivateOrRestrictedIp(r.address))) {
        return {
          valid: false,
          reason: `DNS for ${host} resolved to a private/loopback IP. Enable "Authorize Local Endpoint" to allow private LAN destinations.`,
        };
      }
    } catch {
      return { valid: false, reason: `Could not resolve hostname ${host}.` };
    }
  }

  return { valid: true, normalizedUrl: trimmed.replace(/\/+$/, '') };
}

export function classifyHttpAuthOrModelError(err: unknown): {
  status: AiProviderConnectionStatus;
  message: string;
} {
  const msg = err instanceof Error ? err.message : String(err);
  const lower = msg.toLowerCase();
  const statusCode = (err as { status?: number; statusCode?: number })?.status ?? (err as { statusCode?: number })?.statusCode;

  if (statusCode === 401 || statusCode === 403 || lower.includes('invalid api key') || lower.includes('api_key_invalid') || lower.includes('incorrect api key') || lower.includes('authentication_error') || lower.includes('permission_denied')) {
    return { status: 'INVALID_API_KEY', message: msg };
  }
  if (statusCode === 404 || lower.includes('model_not_found') || (lower.includes('model') && lower.includes('not found'))) {
    return { status: 'MODEL_UNAVAILABLE', message: msg };
  }
  return { status: 'CONNECTION_FAILED', message: msg };
}
