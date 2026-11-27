import { getDb, writeAuditLog } from '../db/database.ts';
import type { ProviderTestResult } from './providers/base.ts';
import { getProviderAdapter } from './providerRegistry.ts';
import { getAiProvider, toProviderRuntimeConfig } from './providerService.ts';
import { recordAiUsage } from './usageTracker.ts';

export async function testAiProviderById(providerId: string): Promise<ProviderTestResult & { provider_id: string }> {
  const provider = getAiProvider(providerId);
  if (!provider) {
    throw new Error(`Provider "${providerId}" not found.`);
  }

  const adapter = getProviderAdapter(provider.provider_type);
  const runtime = toProviderRuntimeConfig(provider);
  const res = await adapter.testConnection(runtime);

  const db = getDb();
  db.prepare(
    `UPDATE ai_providers
     SET last_status = ?, last_tested_at = ?, last_latency_ms = ?, last_error = ?, updated_at = ?
     WHERE id = ?`
  ).run(res.status, res.testedAt, res.latencyMs, res.error, res.testedAt, providerId);

  recordAiUsage({
    investigationId: null,
    operation: 'connection_test',
    providerId: provider.id,
    providerType: provider.provider_type,
    model: res.model,
    status: res.ok ? 'SUCCESS' : 'FAILED',
    latencyMs: res.latencyMs,
    errorMessage: res.error,
  });

  writeAuditLog('TEST_AI_PROVIDER', providerId, {
    status: res.status,
    ok: res.ok,
    latency_ms: res.latencyMs,
  });

  return {
    provider_id: providerId,
    ...res,
  };
}
