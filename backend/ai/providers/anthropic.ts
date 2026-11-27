import Anthropic from '@anthropic-ai/sdk';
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

const MAINTAINED_ANTHROPIC_MODELS: Array<{
  model_id: string;
  display_name: string;
  context_window: number | null;
  capabilities: string[];
}> = [
  {
    model_id: 'claude-sonnet-4-20250514',
    display_name: 'Claude Sonnet 4',
    context_window: 200000,
    capabilities: ['text', 'streaming', 'reasoning'],
  },
  {
    model_id: 'claude-3-7-sonnet-20250219',
    display_name: 'Claude 3.7 Sonnet',
    context_window: 200000,
    capabilities: ['text', 'streaming', 'reasoning'],
  },
  {
    model_id: 'claude-3-5-haiku-20241022',
    display_name: 'Claude 3.5 Haiku',
    context_window: 200000,
    capabilities: ['text', 'streaming', 'low_latency'],
  },
];

function createAnthropicClient(config: ProviderRuntimeConfig): Anthropic {
  return new Anthropic({
    apiKey: config.apiKey || '',
    timeout: config.timeoutMs || 30000,
    maxRetries: 0,
  });
}

export class AnthropicProviderAdapter implements AiProviderAdapter {
  readonly type = 'anthropic' as const;
  readonly displayName = 'Anthropic Claude';
  readonly requiresApiKey = true;
  readonly isLocal = false;
  readonly supportsTemperature = false;
  readonly supportsStreaming = true;

  async generate(config: ProviderRuntimeConfig, req: AiGenerationRequest): Promise<AiGenerationResponse> {
    if (!config.apiKey) {
      throw new Error('Anthropic API key is not configured.');
    }
    const model = req.model || config.defaultModel || 'claude-sonnet-4-20250514';
    const client = createAnthropicClient(config);

    const messages = req.messages && req.messages.length > 0
      ? req.messages.map((m) => ({ role: m.role, content: m.content }))
      : [{ role: 'user' as const, content: req.userPrompt }];

    const systemText = req.jsonMode
      ? `${req.systemPrompt}\nRespond strictly with a single valid JSON object matching the requested fields.`
      : req.systemPrompt;

    const resp = await client.messages.create({
      model,
      max_tokens: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
      system: systemText,
      messages,
    });

    const textParts = resp.content
      .filter((b): b is Anthropic.Messages.TextBlock => b.type === 'text')
      .map((b) => b.text);

    return {
      text: textParts.join('\n').trim(),
      model: resp.model || model,
      inputTokens: typeof resp.usage?.input_tokens === 'number' ? resp.usage.input_tokens : null,
      outputTokens: typeof resp.usage?.output_tokens === 'number' ? resp.usage.output_tokens : null,
    };
  }

  async generateStream(
    config: ProviderRuntimeConfig,
    req: AiGenerationRequest,
    onChunk: (delta: string) => void
  ): Promise<AiGenerationResponse> {
    if (!config.apiKey) {
      throw new Error('Anthropic API key is not configured.');
    }
    const model = req.model || config.defaultModel || 'claude-sonnet-4-20250514';
    const client = createAnthropicClient(config);

    const messages = req.messages && req.messages.length > 0
      ? req.messages.map((m) => ({ role: m.role, content: m.content }))
      : [{ role: 'user' as const, content: req.userPrompt }];

    const stream = client.messages.stream({
      model,
      max_tokens: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
      system: req.systemPrompt,
      messages,
    });

    let fullText = '';
    for await (const event of stream) {
      if (event.type === 'content_block_delta' && event.delta.type === 'text_delta') {
        fullText += event.delta.text;
        onChunk(event.delta.text);
      }
    }
    const finalMsg = await stream.finalMessage();

    return {
      text: fullText.trim(),
      model: finalMsg.model || model,
      inputTokens: typeof finalMsg.usage?.input_tokens === 'number' ? finalMsg.usage.input_tokens : null,
      outputTokens: typeof finalMsg.usage?.output_tokens === 'number' ? finalMsg.usage.output_tokens : null,
    };
  }

  async listModels(config: ProviderRuntimeConfig): Promise<AiModelCatalogItem[]> {
    return MAINTAINED_ANTHROPIC_MODELS.map((m) => ({
      id: `${config.providerId}:${m.model_id}`,
      provider_id: config.providerId,
      provider_type: 'anthropic',
      model_id: m.model_id,
      display_name: m.display_name,
      context_window: m.context_window,
      capabilities: m.capabilities,
      available: Boolean(config.apiKey),
      source: 'maintained_catalog',
    }));
  }

  async testConnection(config: ProviderRuntimeConfig): Promise<ProviderTestResult> {
    const start = Date.now();
    const testedAt = new Date().toISOString();
    const model = config.defaultModel || 'claude-sonnet-4-20250514';

    if (!config.apiKey) {
      return {
        ok: false,
        status: 'NOT_CONFIGURED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: 'Anthropic API key is not configured.',
        error: 'Provide an Anthropic API key via encrypted settings or ANTHROPIC_API_KEY.',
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
        detail: `Anthropic (${resp.model}) responded: "${resp.text.slice(0, 40) || 'OK'}"`,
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
        detail: `Anthropic check failed (${classified.status})`,
        error: scrubSecretsFromError(classified.message, config.apiKey),
      };
    }
  }
}
