import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';
import type { AiUsageRecord } from '../types.ts';

/**
 * Only compute estimated USD cost where public standard token rates are explicitly recorded.
 * Returns null whenever pricing is unavailable, local, or uncertain — never invents estimates.
 */
const KNOWN_TOKEN_RATES_PER_1M: Record<string, { input: number; output: number }> = {
  'gpt-4o-mini': { input: 0.15, output: 0.6 },
  'gpt-4o': { input: 2.5, output: 10.0 },
  'claude-3-5-haiku-20241022': { input: 0.8, output: 4.0 },
};

export function computeReliableCostUsd(
  providerType: string,
  model: string,
  inputTokens: number | null,
  outputTokens: number | null
): number | null {
  if (providerType === 'ollama') return 0;
  if (inputTokens === null || outputTokens === null) return null;
  const rate = KNOWN_TOKEN_RATES_PER_1M[model];
  if (!rate) return null;
  const total = (inputTokens / 1_000_000) * rate.input + (outputTokens / 1_000_000) * rate.output;
  return Number(total.toFixed(6));
}

export function recordAiUsage(params: {
  investigationId?: string | null;
  operation: AiUsageRecord['operation'];
  providerId: string;
  providerType: string;
  model: string;
  status: AiUsageRecord['status'];
  inputTokens?: number | null;
  outputTokens?: number | null;
  latencyMs?: number | null;
  errorMessage?: string | null;
}): AiUsageRecord {
  const db = getDb();
  const inputTokens = typeof params.inputTokens === 'number' ? params.inputTokens : null;
  const outputTokens = typeof params.outputTokens === 'number' ? params.outputTokens : null;
  const estimatedCost =
    params.status === 'SUCCESS'
      ? computeReliableCostUsd(params.providerType, params.model, inputTokens, outputTokens)
      : null;

  const rec: AiUsageRecord = {
    id: crypto.randomUUID(),
    investigation_id: params.investigationId ?? null,
    operation: params.operation,
    provider_id: params.providerId,
    provider_type: params.providerType,
    model: params.model,
    status: params.status,
    input_tokens: inputTokens,
    output_tokens: outputTokens,
    estimated_cost_usd: estimatedCost,
    latency_ms: typeof params.latencyMs === 'number' ? params.latencyMs : null,
    error_message: params.errorMessage ?? null,
    created_at: new Date().toISOString(),
  };

  db.prepare(
    `INSERT INTO ai_usage (
      id, investigation_id, operation, provider_id, provider_type, model, status,
      input_tokens, output_tokens, estimated_cost_usd, latency_ms, error_message, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    rec.id,
    rec.investigation_id,
    rec.operation,
    rec.provider_id,
    rec.provider_type,
    rec.model,
    rec.status,
    rec.input_tokens,
    rec.output_tokens,
    rec.estimated_cost_usd,
    rec.latency_ms,
    rec.error_message,
    rec.created_at
  );

  return rec;
}

export function getAiUsageSummary(limit = 100) {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM ai_usage ORDER BY created_at DESC LIMIT ?')
    .all(limit) as Array<Record<string, unknown>>;

  const entries: AiUsageRecord[] = rows.map((r) => ({
    id: String(r.id),
    investigation_id: r.investigation_id ? String(r.investigation_id) : null,
    operation: r.operation as AiUsageRecord['operation'],
    provider_id: String(r.provider_id),
    provider_type: String(r.provider_type),
    model: String(r.model),
    status: r.status as AiUsageRecord['status'],
    input_tokens: typeof r.input_tokens === 'number' ? r.input_tokens : null,
    output_tokens: typeof r.output_tokens === 'number' ? r.output_tokens : null,
    estimated_cost_usd: typeof r.estimated_cost_usd === 'number' ? r.estimated_cost_usd : null,
    latency_ms: typeof r.latency_ms === 'number' ? r.latency_ms : null,
    error_message: r.error_message ? String(r.error_message) : null,
    created_at: String(r.created_at),
  }));

  const agg = db
    .prepare(
      `SELECT
        COUNT(*) as total_requests,
        SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) as failed_requests,
        SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) as success_requests,
        SUM(COALESCE(input_tokens, 0)) as total_input_tokens,
        SUM(COALESCE(output_tokens, 0)) as total_output_tokens,
        SUM(CASE WHEN estimated_cost_usd IS NOT NULL THEN estimated_cost_usd ELSE 0 END) as known_cost_usd,
        COUNT(estimated_cost_usd) as priced_requests,
        AVG(latency_ms) as avg_latency_ms
      FROM ai_usage`
    )
    .get() as Record<string, unknown>;

  const byProvider = db
    .prepare(
      `SELECT provider_id, provider_type, model,
              COUNT(*) as requests,
              SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) as failed,
              SUM(COALESCE(input_tokens, 0)) as input_tokens,
              SUM(COALESCE(output_tokens, 0)) as output_tokens,
              AVG(latency_ms) as avg_latency_ms
       FROM ai_usage
       GROUP BY provider_id, provider_type, model
       ORDER BY requests DESC`
    )
    .all() as Array<Record<string, unknown>>;

  return {
    totals: {
      total_requests: Number(agg.total_requests || 0),
      success_requests: Number(agg.success_requests || 0),
      failed_requests: Number(agg.failed_requests || 0),
      total_input_tokens: Number(agg.total_input_tokens || 0),
      total_output_tokens: Number(agg.total_output_tokens || 0),
      known_estimated_cost_usd: Number(agg.priced_requests || 0) > 0 ? Number(Number(agg.known_cost_usd || 0).toFixed(6)) : null,
      avg_latency_ms: agg.avg_latency_ms !== null ? Math.round(Number(agg.avg_latency_ms)) : null,
    },
    by_provider: byProvider.map((p) => ({
      provider_id: String(p.provider_id),
      provider_type: String(p.provider_type),
      model: String(p.model),
      requests: Number(p.requests),
      failed: Number(p.failed),
      input_tokens: Number(p.input_tokens),
      output_tokens: Number(p.output_tokens),
      avg_latency_ms: p.avg_latency_ms !== null ? Math.round(Number(p.avg_latency_ms)) : null,
    })),
    entries,
  };
}

export function clearAiUsageLogs(): void {
  const db = getDb();
  db.prepare('DELETE FROM ai_usage').run();
}
