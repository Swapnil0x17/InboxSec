import { getDb, writeAuditLog } from '../db/database.ts';
import type { AiModelCatalogItem, AiPreferencesRecord, AiProviderRecord } from '../types.ts';
import { getProviderAdapter } from './providerRegistry.ts';
import { listAiProviders, toProviderRuntimeConfig } from './providerService.ts';

export async function listAllModels(refreshRemote = false): Promise<AiModelCatalogItem[]> {
  const db = getDb();
  const providers = listAiProviders();
  const all: AiModelCatalogItem[] = [];

  for (const p of providers) {
    if (!refreshRemote) {
      const cachedRows = db
        .prepare('SELECT * FROM ai_models WHERE provider_id = ?')
        .all(p.id) as Array<Record<string, unknown>>;
      if (cachedRows.length > 0) {
        for (const r of cachedRows) {
          all.push({
            id: String(r.id),
            provider_id: String(r.provider_id),
            provider_type: p.provider_type,
            model_id: String(r.model_id),
            display_name: String(r.display_name),
            context_window: typeof r.context_window === 'number' ? r.context_window : null,
            capabilities: JSON.parse(String(r.capabilities_json || '[]')),
            available: Boolean(r.available) && (p.enabled && (p.has_saved_secret || p.has_env_secret || p.provider_type === 'ollama' || p.provider_type === 'openai_compatible')),
            source: (r.source as AiModelCatalogItem['source']) || 'maintained_catalog',
          });
        }
        continue;
      }
    }

    const adapter = getProviderAdapter(p.provider_type);
    const runtime = toProviderRuntimeConfig(p);
    const models = await adapter.listModels(runtime);
    const now = new Date().toISOString();

    db.prepare('DELETE FROM ai_models WHERE provider_id = ?').run(p.id);
    const ins = db.prepare(
      `INSERT INTO ai_models (id, provider_id, model_id, display_name, context_window, capabilities_json, available, source, discovered_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const m of models) {
      ins.run(
        m.id,
        p.id,
        m.model_id,
        m.display_name,
        m.context_window,
        JSON.stringify(m.capabilities),
        m.available ? 1 : 0,
        m.source,
        now
      );
      all.push(m);
    }
  }

  return all;
}

export async function listModelsForProvider(provider: AiProviderRecord, refreshRemote = true): Promise<AiModelCatalogItem[]> {
  const db = getDb();
  const adapter = getProviderAdapter(provider.provider_type);
  const runtime = toProviderRuntimeConfig(provider);
  const models = refreshRemote ? await adapter.listModels(runtime) : [];

  if (models.length > 0) {
    const now = new Date().toISOString();
    db.prepare('DELETE FROM ai_models WHERE provider_id = ?').run(provider.id);
    const ins = db.prepare(
      `INSERT INTO ai_models (id, provider_id, model_id, display_name, context_window, capabilities_json, available, source, discovered_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const m of models) {
      ins.run(m.id, provider.id, m.model_id, m.display_name, m.context_window, JSON.stringify(m.capabilities), m.available ? 1 : 0, m.source, now);
    }
    return models;
  }

  const all = await listAllModels(false);
  return all.filter((m) => m.provider_id === provider.id);
}

export function getAiPreferences(): AiPreferencesRecord {
  const db = getDb();
  const row = db.prepare("SELECT * FROM ai_preferences WHERE id = 'default'").get() as Record<string, unknown> | undefined;
  if (!row) {
    const now = new Date().toISOString();
    return {
      id: 'default',
      mode: 'simple',
      default_provider_id: 'gemini',
      default_model: 'gemini-4-hydrogen',
      fallback_provider_id: null,
      fallback_model: null,
      investigation_provider_id: null,
      investigation_model: null,
      chatbot_provider_id: null,
      chatbot_model: null,
      verification_provider_id: null,
      verification_model: null,
      report_provider_id: null,
      report_model: null,
      temperature: 0.2,
      max_output_tokens: 2048,
      timeout_ms: 30000,
      retry_count: 1,
      context_max_findings: 30,
      system_prompt_custom: '',
      local_only_mode: false,
      updated_at: now,
    };
  }
  return {
    id: String(row.id),
    mode: (row.mode === 'advanced' ? 'advanced' : 'simple') as 'simple' | 'advanced',
    default_provider_id: String(row.default_provider_id),
    default_model: String(row.default_model),
    fallback_provider_id: row.fallback_provider_id ? String(row.fallback_provider_id) : null,
    fallback_model: row.fallback_model ? String(row.fallback_model) : null,
    investigation_provider_id: row.investigation_provider_id ? String(row.investigation_provider_id) : null,
    investigation_model: row.investigation_model ? String(row.investigation_model) : null,
    chatbot_provider_id: row.chatbot_provider_id ? String(row.chatbot_provider_id) : null,
    chatbot_model: row.chatbot_model ? String(row.chatbot_model) : null,
    verification_provider_id: row.verification_provider_id ? String(row.verification_provider_id) : null,
    verification_model: row.verification_model ? String(row.verification_model) : null,
    report_provider_id: row.report_provider_id ? String(row.report_provider_id) : null,
    report_model: row.report_model ? String(row.report_model) : null,
    temperature: Number(row.temperature ?? 0.2),
    max_output_tokens: Number(row.max_output_tokens ?? 2048),
    timeout_ms: Number(row.timeout_ms ?? 30000),
    retry_count: Number(row.retry_count ?? 1),
    context_max_findings: Number(row.context_max_findings ?? 30),
    system_prompt_custom: String(row.system_prompt_custom ?? ''),
    local_only_mode: Boolean(row.local_only_mode),
    updated_at: String(row.updated_at),
  };
}

export function updateAiPreferences(patch: Partial<AiPreferencesRecord>): AiPreferencesRecord {
  const db = getDb();
  const current = getAiPreferences();
  const next: AiPreferencesRecord = {
    ...current,
    ...patch,
    id: 'default',
    temperature: Math.min(2, Math.max(0, Number(patch.temperature ?? current.temperature))),
    max_output_tokens: Math.min(32768, Math.max(64, Math.round(Number(patch.max_output_tokens ?? current.max_output_tokens)))),
    timeout_ms: Math.min(120000, Math.max(3000, Math.round(Number(patch.timeout_ms ?? current.timeout_ms)))),
    retry_count: Math.min(3, Math.max(0, Math.round(Number(patch.retry_count ?? current.retry_count)))),
    context_max_findings: Math.min(100, Math.max(5, Math.round(Number(patch.context_max_findings ?? current.context_max_findings)))),
    updated_at: new Date().toISOString(),
  };

  db.prepare(
    `INSERT INTO ai_preferences (
      id, mode, default_provider_id, default_model, fallback_provider_id, fallback_model,
      investigation_provider_id, investigation_model, chatbot_provider_id, chatbot_model,
      verification_provider_id, verification_model, report_provider_id, report_model,
      temperature, max_output_tokens, timeout_ms, retry_count, context_max_findings,
      system_prompt_custom, local_only_mode, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      mode = excluded.mode,
      default_provider_id = excluded.default_provider_id,
      default_model = excluded.default_model,
      fallback_provider_id = excluded.fallback_provider_id,
      fallback_model = excluded.fallback_model,
      investigation_provider_id = excluded.investigation_provider_id,
      investigation_model = excluded.investigation_model,
      chatbot_provider_id = excluded.chatbot_provider_id,
      chatbot_model = excluded.chatbot_model,
      verification_provider_id = excluded.verification_provider_id,
      verification_model = excluded.verification_model,
      report_provider_id = excluded.report_provider_id,
      report_model = excluded.report_model,
      temperature = excluded.temperature,
      max_output_tokens = excluded.max_output_tokens,
      timeout_ms = excluded.timeout_ms,
      retry_count = excluded.retry_count,
      context_max_findings = excluded.context_max_findings,
      system_prompt_custom = excluded.system_prompt_custom,
      local_only_mode = excluded.local_only_mode,
      updated_at = excluded.updated_at`
  ).run(
    next.id,
    next.mode,
    next.default_provider_id,
    next.default_model,
    next.fallback_provider_id,
    next.fallback_model,
    next.investigation_provider_id,
    next.investigation_model,
    next.chatbot_provider_id,
    next.chatbot_model,
    next.verification_provider_id,
    next.verification_model,
    next.report_provider_id,
    next.report_model,
    next.temperature,
    next.max_output_tokens,
    next.timeout_ms,
    next.retry_count,
    next.context_max_findings,
    next.system_prompt_custom,
    next.local_only_mode ? 1 : 0,
    next.updated_at
  );

  writeAuditLog('UPDATE_AI_PREFERENCES', 'default', {
    mode: next.mode,
    default_provider_id: next.default_provider_id,
    default_model: next.default_model,
    local_only_mode: next.local_only_mode,
  });

  return next;
}
