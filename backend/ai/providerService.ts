import crypto from 'node:crypto';
import { getDb, writeAuditLog } from '../db/database.ts';
import type { AiProviderKind, AiProviderRecord } from '../types.ts';
import { getAiPreferences } from './modelRegistry.ts';
import { getProviderAdapter } from './providerRegistry.ts';
import {
  validateProviderEndpointUrl,
  type AiGenerationRequest,
  type AiGenerationResponse,
  type ProviderRuntimeConfig,
} from './providers/base.ts';
import {
  deleteProviderSecret,
  getEnvApiKeyForProvider,
  getStoredSecretMetadata,
  maskApiKey,
  resolveProviderApiKey,
  saveEncryptedProviderSecret,
  scrubSecretsFromError,
} from './secretManager.ts';
import { recordAiUsage } from './usageTracker.ts';

function mapProviderRow(row: Record<string, unknown>): AiProviderRecord {
  const id = String(row.id);
  const providerType = String(row.provider_type) as AiProviderKind;
  const savedMeta = getStoredSecretMetadata(id);
  const envKey = getEnvApiKeyForProvider(providerType);
  const masked = savedMeta.keyHint || (envKey ? maskApiKey(envKey) : null);

  let status = String(row.last_status || 'NOT_CONFIGURED') as AiProviderRecord['last_status'];
  const enabled = Boolean(row.enabled);
  if (!enabled) {
    status = 'DISABLED';
  } else if (status === 'DISABLED') {
    status = 'NOT_CONFIGURED';
  }

  return {
    id,
    provider_type: providerType,
    name: String(row.name),
    enabled,
    is_default: Boolean(row.is_default),
    base_url: row.base_url ? String(row.base_url) : null,
    organization: row.organization ? String(row.organization) : null,
    project: row.project ? String(row.project) : null,
    default_model: String(row.default_model),
    temperature: Number(row.temperature ?? 0.2),
    max_output_tokens: Number(row.max_output_tokens ?? 2048),
    timeout_ms: Number(row.timeout_ms ?? 30000),
    retry_count: Number(row.retry_count ?? 1),
    allow_local_endpoint: Boolean(row.allow_local_endpoint),
    last_status: status,
    last_tested_at: row.last_tested_at ? String(row.last_tested_at) : null,
    last_latency_ms: typeof row.last_latency_ms === 'number' ? row.last_latency_ms : null,
    last_error: row.last_error ? String(row.last_error) : null,
    has_saved_secret: savedMeta.hasSavedSecret,
    has_env_secret: Boolean(envKey),
    masked_key: masked,
    is_builtin: Boolean(row.is_builtin),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

export function listAiProviders(): AiProviderRecord[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM ai_providers ORDER BY is_default DESC, is_builtin DESC, name ASC').all() as Array<
    Record<string, unknown>
  >;
  return rows.map(mapProviderRow);
}

export function getAiProvider(id: string): AiProviderRecord | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  return row ? mapProviderRow(row) : null;
}

export function toProviderRuntimeConfig(provider: AiProviderRecord): ProviderRuntimeConfig {
  const resolved = resolveProviderApiKey(provider.id, provider.provider_type);
  return {
    providerId: provider.id,
    providerType: provider.provider_type,
    apiKey: resolved.apiKey,
    baseUrl: provider.base_url,
    organization: provider.organization,
    project: provider.project,
    allowLocalEndpoint: provider.allow_local_endpoint,
    defaultModel: provider.default_model,
    temperature: provider.temperature,
    maxOutputTokens: provider.max_output_tokens,
    timeoutMs: provider.timeout_ms,
  };
}

export async function createAiProvider(input: {
  id?: string;
  provider_type: AiProviderKind;
  name: string;
  enabled?: boolean;
  is_default?: boolean;
  base_url?: string | null;
  organization?: string | null;
  project?: string | null;
  default_model: string;
  temperature?: number;
  max_output_tokens?: number;
  timeout_ms?: number;
  retry_count?: number;
  allow_local_endpoint?: boolean;
  api_key?: string;
}): Promise<AiProviderRecord> {
  const db = getDb();
  const id = input.id || `${input.provider_type}_${crypto.randomBytes(4).toString('hex')}`;
  const now = new Date().toISOString();

  if (input.base_url && (input.provider_type === 'openai_compatible' || input.provider_type === 'ollama')) {
    const check = await validateProviderEndpointUrl(
      input.base_url,
      input.provider_type === 'ollama' ? true : Boolean(input.allow_local_endpoint)
    );
    if (!check.valid) {
      throw new Error(check.reason || 'Unsafe or invalid endpoint URL.');
    }
  }

  if (input.is_default) {
    db.prepare('UPDATE ai_providers SET is_default = 0').run();
  }

  db.prepare(
    `INSERT INTO ai_providers (
      id, provider_type, name, enabled, is_default, base_url, organization, project,
      default_model, temperature, max_output_tokens, timeout_ms, retry_count,
      allow_local_endpoint, last_status, is_builtin, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NOT_CONFIGURED', 0, ?, ?)`
  ).run(
    id,
    input.provider_type,
    input.name.trim(),
    input.enabled === false ? 0 : 1,
    input.is_default ? 1 : 0,
    input.base_url || null,
    input.organization || null,
    input.project || null,
    input.default_model.trim(),
    Number(input.temperature ?? 0.2),
    Number(input.max_output_tokens ?? 2048),
    Number(input.timeout_ms ?? 30000),
    Number(input.retry_count ?? 1),
    input.allow_local_endpoint ? 1 : 0,
    now,
    now
  );

  if (input.api_key && input.api_key.trim().length > 0) {
    try {
      saveEncryptedProviderSecret(id, input.api_key);
    } catch (err) {
      db.prepare('DELETE FROM ai_providers WHERE id = ?').run(id);
      throw err;
    }
  }

  writeAuditLog('CREATE_AI_PROVIDER', id, { provider_type: input.provider_type, name: input.name });
  return getAiProvider(id)!;
}

export async function updateAiProvider(
  id: string,
  patch: {
    name?: string;
    enabled?: boolean;
    is_default?: boolean;
    base_url?: string | null;
    organization?: string | null;
    project?: string | null;
    default_model?: string;
    temperature?: number;
    max_output_tokens?: number;
    timeout_ms?: number;
    retry_count?: number;
    allow_local_endpoint?: boolean;
    api_key?: string | null;
    delete_secret?: boolean;
  }
): Promise<AiProviderRecord> {
  const db = getDb();
  const current = getAiProvider(id);
  if (!current) {
    throw new Error(`AI provider "${id}" not found.`);
  }

  const nextAllowLocal = patch.allow_local_endpoint ?? current.allow_local_endpoint;
  const nextBaseUrl = patch.base_url !== undefined ? patch.base_url : current.base_url;

  if (nextBaseUrl && nextBaseUrl.trim() && (current.provider_type === 'openai_compatible' || current.provider_type === 'ollama')) {
    const check = await validateProviderEndpointUrl(
      nextBaseUrl,
      current.provider_type === 'ollama' ? true : nextAllowLocal
    );
    if (!check.valid) {
      throw new Error(check.reason || 'Unsafe or invalid endpoint URL.');
    }
  }

  if (patch.delete_secret) {
    deleteProviderSecret(id);
  } else if (typeof patch.api_key === 'string' && patch.api_key.trim().length > 0) {
    saveEncryptedProviderSecret(id, patch.api_key);
  }

  if (patch.is_default) {
    db.prepare('UPDATE ai_providers SET is_default = 0').run();
    db.prepare("UPDATE ai_preferences SET default_provider_id = ?, default_model = ?, updated_at = ? WHERE id = 'default'").run(
      id,
      patch.default_model || current.default_model,
      new Date().toISOString()
    );
  }

  const now = new Date().toISOString();
  db.prepare(
    `UPDATE ai_providers SET
      name = ?, enabled = ?, is_default = ?, base_url = ?, organization = ?, project = ?,
      default_model = ?, temperature = ?, max_output_tokens = ?, timeout_ms = ?, retry_count = ?,
      allow_local_endpoint = ?, updated_at = ?
     WHERE id = ?`
  ).run(
    patch.name !== undefined ? patch.name.trim() : current.name,
    (patch.enabled ?? current.enabled) ? 1 : 0,
    (patch.is_default ?? current.is_default) ? 1 : 0,
    nextBaseUrl || null,
    patch.organization !== undefined ? patch.organization : current.organization,
    patch.project !== undefined ? patch.project : current.project,
    patch.default_model !== undefined ? patch.default_model.trim() : current.default_model,
    patch.temperature !== undefined ? Math.min(2, Math.max(0, Number(patch.temperature))) : current.temperature,
    patch.max_output_tokens !== undefined ? Math.min(32768, Math.max(64, Number(patch.max_output_tokens))) : current.max_output_tokens,
    patch.timeout_ms !== undefined ? Math.min(120000, Math.max(3000, Number(patch.timeout_ms))) : current.timeout_ms,
    patch.retry_count !== undefined ? Math.min(3, Math.max(0, Number(patch.retry_count))) : current.retry_count,
    nextAllowLocal ? 1 : 0,
    now,
    id
  );

  writeAuditLog('UPDATE_AI_PROVIDER', id, {
    enabled: patch.enabled ?? current.enabled,
    is_default: patch.is_default ?? current.is_default,
    secret_updated: Boolean(patch.api_key),
    secret_deleted: Boolean(patch.delete_secret),
  });

  return getAiProvider(id)!;
}

export function deleteAiProviderOrSecret(id: string): { deletedProvider: boolean; clearedSecret: boolean } {
  const db = getDb();
  const current = getAiProvider(id);
  if (!current) {
    throw new Error(`AI provider "${id}" not found.`);
  }
  deleteProviderSecret(id);

  if (current.is_builtin) {
    db.prepare(
      "UPDATE ai_providers SET last_status = 'NOT_CONFIGURED', last_error = NULL, enabled = 0, is_default = 0, updated_at = ? WHERE id = ?"
    ).run(new Date().toISOString(), id);
    writeAuditLog('CLEAR_AI_PROVIDER_CONFIG', id, {});
    return { deletedProvider: false, clearedSecret: true };
  }

  db.prepare('DELETE FROM ai_providers WHERE id = ?').run(id);
  writeAuditLog('DELETE_AI_PROVIDER', id, {});
  return { deletedProvider: true, clearedSecret: true };
}

export type AiTaskKind = 'investigation' | 'chatbot' | 'verification' | 'report';

export function resolveProviderAndModelForTask(task: AiTaskKind): {
  primary: { provider: AiProviderRecord; model: string } | null;
  fallback: { provider: AiProviderRecord; model: string } | null;
  prefs: ReturnType<typeof getAiPreferences>;
} {
  const prefs = getAiPreferences();
  const providers = listAiProviders();

  const pickPair = (prefProvId: string | null, prefModel: string | null): { provider: AiProviderRecord; model: string } | null => {
    const prov =
      (prefProvId ? providers.find((p) => p.id === prefProvId) : null) ||
      providers.find((p) => p.id === prefs.default_provider_id) ||
      providers.find((p) => p.is_default && p.enabled) ||
      providers.find((p) => p.enabled) ||
      null;
    if (!prov || !prov.enabled) return null;
    const model = prefModel || (prov.id === prefs.default_provider_id ? prefs.default_model : prov.default_model) || prov.default_model;
    return { provider: prov, model };
  };

  let primary: { provider: AiProviderRecord; model: string } | null = null;
  if (prefs.mode === 'advanced') {
    if (task === 'investigation') primary = pickPair(prefs.investigation_provider_id, prefs.investigation_model);
    if (task === 'chatbot') primary = pickPair(prefs.chatbot_provider_id, prefs.chatbot_model);
    if (task === 'verification') primary = pickPair(prefs.verification_provider_id, prefs.verification_model);
    if (task === 'report') primary = pickPair(prefs.report_provider_id, prefs.report_model);
  }
  if (!primary) {
    primary = pickPair(prefs.default_provider_id, prefs.default_model);
  }

  const fallback =
    prefs.fallback_provider_id
      ? pickPair(prefs.fallback_provider_id, prefs.fallback_model)
      : null;

  return { primary, fallback, prefs };
}

export async function executeTaskWithFallback(params: {
  task: AiTaskKind;
  investigationId?: string | null;
  aiConsent: boolean;
  buildRequest: (systemCustomPrompt: string) => AiGenerationRequest;
  onStreamChunk?: (delta: string) => void;
}): Promise<{
  response: AiGenerationResponse;
  provider: AiProviderRecord;
  usedFallback: boolean;
  latencyMs: number;
}> {
  const { primary, fallback, prefs } = resolveProviderAndModelForTask(params.task);

  const candidates = [primary, fallback].filter(
    (c, idx, arr): c is { provider: AiProviderRecord; model: string } =>
      Boolean(c) && arr.findIndex((x) => x?.provider.id === c!.provider.id && x?.model === c!.model) === idx
  );

  if (candidates.length === 0) {
    throw new Error('No enabled AI provider is configured.');
  }

  let lastError: Error | null = null;

  for (let i = 0; i < candidates.length; i++) {
    const candidate = candidates[i];
    const adapter = getProviderAdapter(candidate.provider.provider_type);

    if (prefs.local_only_mode && !adapter.isLocal) {
      lastError = new Error('Local-only mode is active; external cloud AI providers are blocked.');
      continue;
    }

    if (!adapter.isLocal && !params.aiConsent) {
      lastError = new Error('External AI transmission requires explicit user consent.');
      continue;
    }

    const runtime = toProviderRuntimeConfig(candidate.provider);
    if (adapter.requiresApiKey && !runtime.apiKey) {
      lastError = new Error(`${candidate.provider.name} API key is not configured.`);
      continue;
    }

    const req = params.buildRequest(prefs.system_prompt_custom);
    req.model = candidate.model;
    if (req.temperature === undefined) req.temperature = prefs.mode === 'advanced' ? prefs.temperature : candidate.provider.temperature;
    if (req.maxOutputTokens === undefined) req.maxOutputTokens = prefs.mode === 'advanced' ? prefs.max_output_tokens : candidate.provider.max_output_tokens;
    if (req.timeoutMs === undefined) req.timeoutMs = prefs.mode === 'advanced' ? prefs.timeout_ms : candidate.provider.timeout_ms;

    const maxAttempts = 1 + (prefs.mode === 'advanced' ? prefs.retry_count : candidate.provider.retry_count);

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const start = Date.now();
      try {
        const response =
          params.onStreamChunk && adapter.generateStream && i === 0
            ? await adapter.generateStream(runtime, req, params.onStreamChunk)
            : await adapter.generate(runtime, req);
        const latencyMs = Date.now() - start;

        recordAiUsage({
          investigationId: params.investigationId,
          operation: params.task === 'chatbot' ? 'copilot' : params.task,
          providerId: candidate.provider.id,
          providerType: candidate.provider.provider_type,
          model: response.model,
          status: 'SUCCESS',
          inputTokens: response.inputTokens,
          outputTokens: response.outputTokens,
          latencyMs,
        });

        return {
          response,
          provider: candidate.provider,
          usedFallback: i > 0,
          latencyMs,
        };
      } catch (err) {
        const latencyMs = Date.now() - start;
        const safeMsg = scrubSecretsFromError((err as Error).message, runtime.apiKey);
        lastError = new Error(safeMsg);
        recordAiUsage({
          investigationId: params.investigationId,
          operation: params.task === 'chatbot' ? 'copilot' : params.task,
          providerId: candidate.provider.id,
          providerType: candidate.provider.provider_type,
          model: candidate.model,
          status: 'FAILED',
          latencyMs,
          errorMessage: safeMsg,
        });
      }
    }
  }

  throw lastError || new Error('All configured AI providers failed.');
}
