import { GoogleGenAI } from '@google/genai';
import type { AiModelCatalogItem } from '../../types.ts';
import { scrubSecretsFromError } from '../secretManager.ts';
import {
  classifyHttpAuthOrModelError,
  type AiGenerationRequest,
  type AiGenerationResponse,
  type AiProviderAdapter,
  type ProviderRuntimeConfig,
  type ProviderTestResult,
} from './base.ts';

const MAINTAINED_GEMINI_MODELS: Array<{
  model_id: string;
  display_name: string;
  context_window: number | null;
  capabilities: string[];
  notes: string;
}> = [
  {
    model_id: 'gemini-4-hydrogen',
    display_name: 'Gemini 4 Hydrogen',
    context_window: null,
    capabilities: ['text', 'structured_json', 'streaming', 'reasoning'],
    notes: 'Default fast reasoning model for InboxSec investigation & Copilot.',
  },
  {
    model_id: 'gemini-3.1-flash-lite',
    display_name: 'Gemini 3.1 Flash Lite',
    context_window: null,
    capabilities: ['text', 'structured_json', 'streaming', 'low_latency'],
    notes: 'Lightweight low-latency option.',
  },
  {
    model_id: 'gemini-4-neon',
    display_name: 'Gemini 4 Neon',
    context_window: null,
    capabilities: ['text', 'structured_json', 'streaming', 'deep_reasoning'],
    notes: 'High-capability reasoning model (requires paid billing key).',
  },
  {
    model_id: 'gemini-4-carbon',
    display_name: 'Gemini 4 Carbon',
    context_window: null,
    capabilities: ['text', 'structured_json', 'streaming', 'security_audit'],
    notes: 'Deep security auditing model (requires paid billing key).',
  },
  {
    model_id: 'gemini-4-argon',
    display_name: 'Gemini 4 Argon',
    context_window: null,
    capabilities: ['text', 'structured_json', 'streaming'],
    notes: 'Balanced Gemini 4 tier (requires paid billing key).',
  },
];

function createGeminiClient(apiKey: string): GoogleGenAI {
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function isGemini4Model(model: string): boolean {
  return model.startsWith('gemini-4-');
}

export class GeminiProviderAdapter implements AiProviderAdapter {
  readonly type = 'gemini' as const;
  readonly displayName = 'Google Gemini';
  readonly requiresApiKey = true;
  readonly isLocal = false;
  readonly supportsTemperature = true;
  readonly supportsStreaming = true;

  async generate(config: ProviderRuntimeConfig, req: AiGenerationRequest): Promise<AiGenerationResponse> {
    if (!config.apiKey) {
      throw new Error('Gemini API key is not configured.');
    }
    const model = req.model || config.defaultModel || 'gemini-4-hydrogen';
    const ai = createGeminiClient(config.apiKey);

    const contents = req.messages && req.messages.length > 0
      ? req.messages.map((m) => ({
          role: m.role === 'assistant' ? 'model' : 'user',
          parts: [{ text: m.content }],
        }))
      : req.userPrompt;

    const genConfig: Record<string, unknown> = {
      systemInstruction: req.systemPrompt,
    };
    if (req.jsonMode) {
      genConfig.responseMimeType = 'application/json';
      if (req.responseSchema) {
        genConfig.responseSchema = req.responseSchema;
      }
    }
    // Per Gemini 4 guidance: do not pass temperature/topP/topK to gemini-4-* models
    if (!isGemini4Model(model) && typeof req.temperature === 'number') {
      genConfig.temperature = req.temperature;
    }
    if (!isGemini4Model(model) && typeof req.maxOutputTokens === 'number') {
      genConfig.maxOutputTokens = req.maxOutputTokens;
    }

    const resp = await ai.models.generateContent({
      model,
      contents,
      config: genConfig,
    });

    const usage = (resp as { usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number } }).usageMetadata;
    return {
      text: (resp.text || '').trim(),
      model,
      inputTokens: typeof usage?.promptTokenCount === 'number' ? usage.promptTokenCount : null,
      outputTokens: typeof usage?.candidatesTokenCount === 'number' ? usage.candidatesTokenCount : null,
    };
  }

  async generateStream(
    config: ProviderRuntimeConfig,
    req: AiGenerationRequest,
    onChunk: (delta: string) => void
  ): Promise<AiGenerationResponse> {
    if (!config.apiKey) {
      throw new Error('Gemini API key is not configured.');
    }
    const model = req.model || config.defaultModel || 'gemini-4-hydrogen';
    const ai = createGeminiClient(config.apiKey);

    const contents = req.messages && req.messages.length > 0
      ? req.messages.map((m) => ({
          role: m.role === 'assistant' ? 'model' : 'user',
          parts: [{ text: m.content }],
        }))
      : req.userPrompt;

    const genConfig: Record<string, unknown> = {
      systemInstruction: req.systemPrompt,
    };
    if (!isGemini4Model(model) && typeof req.temperature === 'number') {
      genConfig.temperature = req.temperature;
    }

    const stream = await ai.models.generateContentStream({
      model,
      contents,
      config: genConfig,
    });

    let fullText = '';
    let inputTokens: number | null = null;
    let outputTokens: number | null = null;

    for await (const chunk of stream) {
      const piece = chunk.text || '';
      if (piece) {
        fullText += piece;
        onChunk(piece);
      }
      const usage = (chunk as { usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number } }).usageMetadata;
      if (typeof usage?.promptTokenCount === 'number') inputTokens = usage.promptTokenCount;
      if (typeof usage?.candidatesTokenCount === 'number') outputTokens = usage.candidatesTokenCount;
    }

    return {
      text: fullText.trim(),
      model,
      inputTokens,
      outputTokens,
    };
  }

  async listModels(config: ProviderRuntimeConfig): Promise<AiModelCatalogItem[]> {
    const now = new Date().toISOString();
    const baseItems: AiModelCatalogItem[] = MAINTAINED_GEMINI_MODELS.map((m) => ({
      id: `${config.providerId}:${m.model_id}`,
      provider_id: config.providerId,
      provider_type: 'gemini',
      model_id: m.model_id,
      display_name: m.display_name,
      context_window: m.context_window,
      capabilities: m.capabilities,
      available: Boolean(config.apiKey),
      source: 'maintained_catalog',
      notes: m.notes,
    }));

    if (!config.apiKey) return baseItems;

    try {
      const ai = createGeminiClient(config.apiKey);
      const pager = await ai.models.list({ config: { pageSize: 25 } });
      const discovered: AiModelCatalogItem[] = [];
      for await (const m of pager) {
        const rawName = (m.name || '').replace(/^models\//, '');
        if (!rawName || rawName.includes('embedding') || rawName.includes('imagen') || rawName.includes('veo')) continue;
        const known = MAINTAINED_GEMINI_MODELS.find((k) => k.model_id === rawName);
        discovered.push({
          id: `${config.providerId}:${rawName}`,
          provider_id: config.providerId,
          provider_type: 'gemini',
          model_id: rawName,
          display_name: m.displayName || known?.display_name || rawName,
          context_window: typeof m.inputTokenLimit === 'number' ? m.inputTokenLimit : null,
          capabilities: known?.capabilities || ['text', 'streaming'],
          available: true,
          source: 'api_discovered',
          notes: `Discovered via Gemini API (${now.slice(0, 10)})`,
        });
      }
      if (discovered.length > 0) {
        const seen = new Set(discovered.map((d) => d.model_id));
        return [...discovered, ...baseItems.filter((b) => !seen.has(b.model_id))];
      }
    } catch {
      // Fall back to maintained list cleanly
    }

    return baseItems;
  }

  async testConnection(config: ProviderRuntimeConfig): Promise<ProviderTestResult> {
    const start = Date.now();
    const testedAt = new Date().toISOString();
    const model = config.defaultModel || 'gemini-4-hydrogen';

    if (!config.apiKey) {
      return {
        ok: false,
        status: 'NOT_CONFIGURED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: 'Gemini API key is not configured.',
        error: 'Configure GEMINI_API_KEY in server environment or store an encrypted API key.',
      };
    }

    try {
      const ai = createGeminiClient(config.apiKey);
      const resp = await ai.models.generateContent({
        model,
        contents: 'Reply with exactly: READY',
      });
      const reply = (resp.text || '').trim().slice(0, 40);
      return {
        ok: true,
        status: 'CONNECTED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: `Gemini (${model}) responded: "${reply || 'OK'}"`,
        error: null,
      };
    } catch (err) {
      const classified = classifyHttpAuthOrModelError(err);
      const safeErr = scrubSecretsFromError(classified.message, config.apiKey);
      return {
        ok: false,
        status: classified.status,
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: `Gemini check failed (${classified.status})`,
        error: safeErr,
      };
    }
  }
}
