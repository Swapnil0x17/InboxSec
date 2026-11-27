import OpenAI from 'openai';
import type { AiModelCatalogItem, AiProviderKind } from '../../types.ts';
import { scrubSecretsFromError } from '../secretManager.ts';
import {
  classifyHttpAuthOrModelError,
  validateProviderEndpointUrl,
  type AiGenerationRequest,
  type AiGenerationResponse,
  type AiProviderAdapter,
  type ProviderRuntimeConfig,
  type ProviderTestResult,
} from './base.ts';

const PRESET_DEFAULTS: Record<string, { displayName: string; defaultBaseUrl: string; defaultModel: string }> = {
  openai_compatible: {
    displayName: 'OpenAI-Compatible API',
    defaultBaseUrl: '',
    defaultModel: 'gpt-4o-mini',
  },
  groq: {
    displayName: 'Groq',
    defaultBaseUrl: 'https://api.groq.com/openai/v1',
    defaultModel: 'llama-3.3-70b-versatile',
  },
  deepseek: {
    displayName: 'DeepSeek',
    defaultBaseUrl: 'https://api.deepseek.com',
    defaultModel: 'deepseek-chat',
  },
  mistral: {
    displayName: 'Mistral AI',
    defaultBaseUrl: 'https://api.mistral.ai/v1',
    defaultModel: 'mistral-small-latest',
  },
  xai: {
    displayName: 'xAI (Grok)',
    defaultBaseUrl: 'https://api.x.ai/v1',
    defaultModel: 'grok-3-mini',
  },
};

export class OpenAiCompatibleProviderAdapter implements AiProviderAdapter {
  readonly type: AiProviderKind;
  readonly displayName: string;
  readonly requiresApiKey = false;
  readonly isLocal = false;
  readonly supportsTemperature = true;
  readonly supportsStreaming = true;

  constructor(kind: AiProviderKind = 'openai_compatible') {
    this.type = kind;
    this.displayName = PRESET_DEFAULTS[kind]?.displayName || 'OpenAI-Compatible API';
  }

  private async createValidatedClient(config: ProviderRuntimeConfig): Promise<{ client: OpenAI; normalizedBaseUrl: string }> {
    const rawBase = config.baseUrl || PRESET_DEFAULTS[this.type]?.defaultBaseUrl || '';
    const check = await validateProviderEndpointUrl(rawBase, config.allowLocalEndpoint);
    if (!check.valid || !check.normalizedUrl) {
      throw new Error(check.reason || 'Invalid OpenAI-compatible base URL.');
    }
    const client = new OpenAI({
      apiKey: config.apiKey || 'no-key-configured',
      baseURL: check.normalizedUrl,
      organization: config.organization || undefined,
      project: config.project || undefined,
      timeout: config.timeoutMs || 30000,
      maxRetries: 0,
    });
    return { client, normalizedBaseUrl: check.normalizedUrl };
  }

  async generate(config: ProviderRuntimeConfig, req: AiGenerationRequest): Promise<AiGenerationResponse> {
    if (this.type !== 'openai_compatible' && !config.apiKey) {
      throw new Error(`${this.displayName} API key is not configured.`);
    }
    const { client } = await this.createValidatedClient(config);
    const model = req.model || config.defaultModel || PRESET_DEFAULTS[this.type]?.defaultModel || 'gpt-4o-mini';

    const msgs: Array<{ role: 'system' | 'user' | 'assistant'; content: string }> = [
      { role: 'system', content: req.systemPrompt },
      ...(req.messages && req.messages.length > 0
        ? req.messages.map((m) => ({ role: m.role, content: m.content }))
        : [{ role: 'user' as const, content: req.userPrompt }]),
    ];

    const resp = await client.chat.completions.create({
      model,
      messages: msgs,
      temperature: typeof req.temperature === 'number' ? req.temperature : config.temperature,
      max_tokens: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
      ...(req.jsonMode ? { response_format: { type: 'json_object' as const } } : {}),
    });

    return {
      text: (resp.choices[0]?.message?.content || '').trim(),
      model: resp.model || model,
      inputTokens: typeof resp.usage?.prompt_tokens === 'number' ? resp.usage.prompt_tokens : null,
      outputTokens: typeof resp.usage?.completion_tokens === 'number' ? resp.usage.completion_tokens : null,
    };
  }

  async generateStream(
    config: ProviderRuntimeConfig,
    req: AiGenerationRequest,
    onChunk: (delta: string) => void
  ): Promise<AiGenerationResponse> {
    const { client } = await this.createValidatedClient(config);
    const model = req.model || config.defaultModel || PRESET_DEFAULTS[this.type]?.defaultModel || 'gpt-4o-mini';

    const msgs: Array<{ role: 'system' | 'user' | 'assistant'; content: string }> = [
      { role: 'system', content: req.systemPrompt },
      ...(req.messages && req.messages.length > 0
        ? req.messages.map((m) => ({ role: m.role, content: m.content }))
        : [{ role: 'user' as const, content: req.userPrompt }]),
    ];

    const stream = await client.chat.completions.create({
      model,
      messages: msgs,
      stream: true,
      temperature: typeof req.temperature === 'number' ? req.temperature : config.temperature,
      max_tokens: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
    });

    let fullText = '';
    for await (const chunk of stream) {
      const delta = chunk.choices[0]?.delta?.content || '';
      if (delta) {
        fullText += delta;
        onChunk(delta);
      }
    }

    return {
      text: fullText.trim(),
      model,
      inputTokens: null,
      outputTokens: null,
    };
  }

  async listModels(config: ProviderRuntimeConfig): Promise<AiModelCatalogItem[]> {
    const defaultId = config.defaultModel || PRESET_DEFAULTS[this.type]?.defaultModel || 'custom-model';
    const groqMaintained = [
      { id: 'llama-3.3-70b-versatile', name: 'Llama 3.3 70B Versatile (Groq)', ctx: 131072 },
      { id: 'llama-3.1-8b-instant', name: 'Llama 3.1 8B Instant (Groq)', ctx: 131072 },
      { id: 'meta-llama/llama-4-scout-17b-16e-instruct', name: 'Llama 4 Scout 17B (Groq)', ctx: 131072 },
      { id: 'qwen/qwen3-32b', name: 'Qwen 3 32B (Groq)', ctx: 131072 },
    ];
    const fallback: AiModelCatalogItem[] =
      this.type === 'groq'
        ? groqMaintained.map((m) => ({
            id: `${config.providerId}:${m.id}`,
            provider_id: config.providerId,
            provider_type: 'groq',
            model_id: m.id,
            display_name: m.name,
            context_window: m.ctx,
            capabilities: ['text', 'structured_json', 'streaming'],
            available: Boolean(config.apiKey),
            source: 'maintained_catalog',
          }))
        : [
            {
              id: `${config.providerId}:${defaultId}`,
              provider_id: config.providerId,
              provider_type: this.type,
              model_id: defaultId,
              display_name: defaultId,
              context_window: null,
              capabilities: ['text', 'streaming'],
              available: Boolean(config.baseUrl || PRESET_DEFAULTS[this.type]?.defaultBaseUrl),
              source: 'maintained_catalog',
            },
          ];

    try {
      const { client } = await this.createValidatedClient(config);
      const list = await client.models.list();
      const discovered: AiModelCatalogItem[] = list.data.slice(0, 25).map((m) => ({
        id: `${config.providerId}:${m.id}`,
        provider_id: config.providerId,
        provider_type: this.type,
        model_id: m.id,
        display_name: m.id,
        context_window: null,
        capabilities: ['text', 'streaming'],
        available: true,
        source: 'api_discovered',
      }));
      return discovered.length > 0 ? discovered : fallback;
    } catch {
      return fallback;
    }
  }

  async testConnection(config: ProviderRuntimeConfig): Promise<ProviderTestResult> {
    const start = Date.now();
    const testedAt = new Date().toISOString();
    const model = config.defaultModel || PRESET_DEFAULTS[this.type]?.defaultModel || 'custom-model';

    const rawBase = config.baseUrl || PRESET_DEFAULTS[this.type]?.defaultBaseUrl || '';
    if (!rawBase) {
      return {
        ok: false,
        status: 'NOT_CONFIGURED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: 'Base URL is not configured.',
        error: 'Provide an HTTPS OpenAI-compatible base URL before testing.',
      };
    }

    if (this.type !== 'openai_compatible' && !config.apiKey) {
      return {
        ok: false,
        status: 'NOT_CONFIGURED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: `${this.displayName} API key is not configured.`,
        error: `Provide a ${this.displayName} API key or configure it on the server.`,
      };
    }

    try {
      const resp = await this.generate(config, {
        model,
        systemPrompt: 'Respond cleanly to health probes.',
        userPrompt: 'Reply with exactly: READY',
        maxOutputTokens: 20,
      });
      return {
        ok: true,
        status: 'CONNECTED',
        latencyMs: Date.now() - start,
        testedAt,
        model: resp.model,
        detail: `${this.displayName} (${resp.model}) responded: "${resp.text.slice(0, 40) || 'OK'}"`,
        error: null,
      };
    } catch (err) {
      const classified = classifyHttpAuthOrModelError(err);
      return {
        ok: false,
        status: classified.status,
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: `${this.displayName} check failed (${classified.status})`,
        error: scrubSecretsFromError(classified.message, config.apiKey),
      };
    }
  }
}
