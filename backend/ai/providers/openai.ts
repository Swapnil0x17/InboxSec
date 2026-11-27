import OpenAI from 'openai';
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

const MAINTAINED_OPENAI_MODELS: Array<{
  model_id: string;
  display_name: string;
  context_window: number | null;
  capabilities: string[];
  supportsTemp: boolean;
}> = [
  {
    model_id: 'gpt-4o-mini',
    display_name: 'GPT-4o Mini',
    context_window: 128000,
    capabilities: ['text', 'structured_json', 'streaming'],
    supportsTemp: true,
  },
  {
    model_id: 'gpt-4o',
    display_name: 'GPT-4o',
    context_window: 128000,
    capabilities: ['text', 'structured_json', 'streaming', 'reasoning'],
    supportsTemp: true,
  },
  {
    model_id: 'gpt-4.1-mini',
    display_name: 'GPT-4.1 Mini',
    context_window: null,
    capabilities: ['text', 'structured_json', 'streaming'],
    supportsTemp: true,
  },
  {
    model_id: 'gpt-4.1',
    display_name: 'GPT-4.1',
    context_window: null,
    capabilities: ['text', 'structured_json', 'streaming', 'reasoning'],
    supportsTemp: true,
  },
  {
    model_id: 'o4-mini',
    display_name: 'o4-mini (Reasoning)',
    context_window: null,
    capabilities: ['text', 'structured_json', 'reasoning'],
    supportsTemp: false,
  },
];

function supportsTemperatureParam(model: string): boolean {
  return !/^o[134](-|$)/i.test(model) && !/^gpt-5/i.test(model);
}

function createOpenAiClient(config: ProviderRuntimeConfig): OpenAI {
  return new OpenAI({
    apiKey: config.apiKey || '',
    organization: config.organization || undefined,
    project: config.project || undefined,
    timeout: config.timeoutMs || 30000,
    maxRetries: 0,
  });
}

export class OpenAiProviderAdapter implements AiProviderAdapter {
  readonly type = 'openai' as const;
  readonly displayName = 'OpenAI';
  readonly requiresApiKey = true;
  readonly isLocal = false;
  readonly supportsTemperature = true;
  readonly supportsStreaming = true;

  async generate(config: ProviderRuntimeConfig, req: AiGenerationRequest): Promise<AiGenerationResponse> {
    if (!config.apiKey) {
      throw new Error('OpenAI API key is not configured.');
    }
    const model = req.model || config.defaultModel || 'gpt-4o-mini';
    const client = createOpenAiClient(config);

    const msgs: Array<{ role: 'system' | 'user' | 'assistant'; content: string }> = [
      { role: 'system', content: req.systemPrompt },
      ...(req.messages && req.messages.length > 0
        ? req.messages.map((m) => ({ role: m.role, content: m.content }))
        : [{ role: 'user' as const, content: req.userPrompt }]),
    ];

    const params: OpenAI.Chat.Completions.ChatCompletionCreateParamsNonStreaming = {
      model,
      messages: msgs,
      max_completion_tokens: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
    };
    if (supportsTemperatureParam(model) && typeof req.temperature === 'number') {
      params.temperature = req.temperature;
    }
    if (req.jsonMode) {
      params.response_format = { type: 'json_object' };
    }

    const resp = await client.chat.completions.create(params);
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
    if (!config.apiKey) {
      throw new Error('OpenAI API key is not configured.');
    }
    const model = req.model || config.defaultModel || 'gpt-4o-mini';
    const client = createOpenAiClient(config);

    const msgs: Array<{ role: 'system' | 'user' | 'assistant'; content: string }> = [
      { role: 'system', content: req.systemPrompt },
      ...(req.messages && req.messages.length > 0
        ? req.messages.map((m) => ({ role: m.role, content: m.content }))
        : [{ role: 'user' as const, content: req.userPrompt }]),
    ];

    const params: OpenAI.Chat.Completions.ChatCompletionCreateParamsStreaming = {
      model,
      messages: msgs,
      stream: true,
      stream_options: { include_usage: true },
      max_completion_tokens: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
    };
    if (supportsTemperatureParam(model) && typeof req.temperature === 'number') {
      params.temperature = req.temperature;
    }

    const stream = await client.chat.completions.create(params);
    let fullText = '';
    let inputTokens: number | null = null;
    let outputTokens: number | null = null;

    for await (const chunk of stream) {
      const delta = chunk.choices[0]?.delta?.content || '';
      if (delta) {
        fullText += delta;
        onChunk(delta);
      }
      if (chunk.usage) {
        inputTokens = typeof chunk.usage.prompt_tokens === 'number' ? chunk.usage.prompt_tokens : inputTokens;
        outputTokens = typeof chunk.usage.completion_tokens === 'number' ? chunk.usage.completion_tokens : outputTokens;
      }
    }

    return {
      text: fullText.trim(),
      model,
      inputTokens,
      outputTokens,
    };
  }

  async listModels(config: ProviderRuntimeConfig): Promise<AiModelCatalogItem[]> {
    const fallback: AiModelCatalogItem[] = MAINTAINED_OPENAI_MODELS.map((m) => ({
      id: `${config.providerId}:${m.model_id}`,
      provider_id: config.providerId,
      provider_type: 'openai',
      model_id: m.model_id,
      display_name: m.display_name,
      context_window: m.context_window,
      capabilities: m.capabilities,
      available: Boolean(config.apiKey),
      source: 'maintained_catalog',
    }));

    if (!config.apiKey) return fallback;

    try {
      const client = createOpenAiClient(config);
      const list = await client.models.list();
      const discovered: AiModelCatalogItem[] = [];
      for (const m of list.data) {
        if (!/^(gpt-|o[134]-|chatgpt-)/i.test(m.id)) continue;
        if (/(audio|realtime|tts|transcribe|image|whisper)/i.test(m.id)) continue;
        const known = MAINTAINED_OPENAI_MODELS.find((k) => k.model_id === m.id);
        discovered.push({
          id: `${config.providerId}:${m.id}`,
          provider_id: config.providerId,
          provider_type: 'openai',
          model_id: m.id,
          display_name: known?.display_name || m.id,
          context_window: known?.context_window ?? null,
          capabilities: known?.capabilities || ['text', 'streaming'],
          available: true,
          source: 'api_discovered',
        });
      }
      if (discovered.length > 0) return discovered.slice(0, 30);
    } catch {
      // Fallback cleanly
    }

    return fallback;
  }

  async testConnection(config: ProviderRuntimeConfig): Promise<ProviderTestResult> {
    const start = Date.now();
    const testedAt = new Date().toISOString();
    const model = config.defaultModel || 'gpt-4o-mini';

    if (!config.apiKey) {
      return {
        ok: false,
        status: 'NOT_CONFIGURED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: 'OpenAI API key is not configured.',
        error: 'Provide an OpenAI API key via encrypted settings or OPENAI_API_KEY.',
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
        detail: `OpenAI (${resp.model}) responded: "${resp.text.slice(0, 40) || 'OK'}"`,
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
        detail: `OpenAI check failed (${classified.status})`,
        error: scrubSecretsFromError(classified.message, config.apiKey),
      };
    }
  }
}
