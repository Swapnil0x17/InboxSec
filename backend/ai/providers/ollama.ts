import type { AiModelCatalogItem } from '../../types.ts';
import {
  validateProviderEndpointUrl,
  type AiGenerationRequest,
  type AiGenerationResponse,
  type AiProviderAdapter,
  type ProviderRuntimeConfig,
  type ProviderTestResult,
} from './base.ts';

export class OllamaProviderAdapter implements AiProviderAdapter {
  readonly type = 'ollama' as const;
  readonly displayName = 'Ollama (Local AI)';
  readonly requiresApiKey = false;
  readonly isLocal = true;
  readonly supportsTemperature = true;
  readonly supportsStreaming = true;

  private async resolveBaseUrl(config: ProviderRuntimeConfig): Promise<string> {
    const check = await validateProviderEndpointUrl(config.baseUrl || 'http://localhost:11434', true);
    if (!check.valid || !check.normalizedUrl) {
      throw new Error(check.reason || 'Invalid Ollama server URL.');
    }
    return check.normalizedUrl;
  }

  async generate(config: ProviderRuntimeConfig, req: AiGenerationRequest): Promise<AiGenerationResponse> {
    const baseUrl = await this.resolveBaseUrl(config);
    const model = req.model || config.defaultModel || 'llama3.1';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), req.timeoutMs || config.timeoutMs || 45000);

    try {
      const messages = req.messages && req.messages.length > 0
        ? [{ role: 'system', content: req.systemPrompt }, ...req.messages]
        : [
            { role: 'system', content: req.systemPrompt },
            { role: 'user', content: req.jsonMode ? `${req.userPrompt}\nRespond strictly with valid JSON.` : req.userPrompt },
          ];

      const resp = await fetch(`${baseUrl}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model,
          messages,
          stream: false,
          ...(req.jsonMode ? { format: 'json' } : {}),
          options: {
            temperature: typeof req.temperature === 'number' ? req.temperature : config.temperature,
            num_predict: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
          },
        }),
      });
      if (!resp.ok) {
        if (resp.status === 404) {
          throw new Error(`Model "${model}" not found on Ollama. Run: ollama pull ${model}`);
        }
        throw new Error(`Ollama returned HTTP ${resp.status}`);
      }
      const data = (await resp.json()) as {
        message?: { content?: string };
        prompt_eval_count?: number;
        eval_count?: number;
      };
      return {
        text: (data.message?.content || '').trim(),
        model,
        inputTokens: typeof data.prompt_eval_count === 'number' ? data.prompt_eval_count : null,
        outputTokens: typeof data.eval_count === 'number' ? data.eval_count : null,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async generateStream(
    config: ProviderRuntimeConfig,
    req: AiGenerationRequest,
    onChunk: (delta: string) => void
  ): Promise<AiGenerationResponse> {
    const baseUrl = await this.resolveBaseUrl(config);
    const model = req.model || config.defaultModel || 'llama3.1';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), req.timeoutMs || config.timeoutMs || 45000);

    try {
      const messages = req.messages && req.messages.length > 0
        ? [{ role: 'system', content: req.systemPrompt }, ...req.messages]
        : [
            { role: 'system', content: req.systemPrompt },
            { role: 'user', content: req.userPrompt },
          ];

      const resp = await fetch(`${baseUrl}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model,
          messages,
          stream: true,
          options: {
            temperature: typeof req.temperature === 'number' ? req.temperature : config.temperature,
            num_predict: req.maxOutputTokens ?? config.maxOutputTokens ?? 2048,
          },
        }),
      });
      if (!resp.ok || !resp.body) {
        throw new Error(`Ollama returned HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let fullText = '';
      let buffer = '';
      let inputTokens: number | null = null;
      let outputTokens: number | null = null;

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        for (const line of lines) {
          if (!line.trim()) continue;
          try {
            const parsed = JSON.parse(line) as {
              message?: { content?: string };
              prompt_eval_count?: number;
              eval_count?: number;
            };
            const piece = parsed.message?.content || '';
            if (piece) {
              fullText += piece;
              onChunk(piece);
            }
            if (typeof parsed.prompt_eval_count === 'number') inputTokens = parsed.prompt_eval_count;
            if (typeof parsed.eval_count === 'number') outputTokens = parsed.eval_count;
          } catch {
            // Ignore partial NDJSON lines
          }
        }
      }

      return { text: fullText.trim(), model, inputTokens, outputTokens };
    } finally {
      clearTimeout(timer);
    }
  }

  async listModels(config: ProviderRuntimeConfig): Promise<AiModelCatalogItem[]> {
    try {
      const baseUrl = await this.resolveBaseUrl(config);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        const resp = await fetch(`${baseUrl}/api/tags`, { signal: controller.signal });
        if (!resp.ok) return [];
        const json = (await resp.json()) as {
          models?: Array<{ name: string; details?: { parameter_size?: string; quantization_level?: string } }>;
        };
        return (json.models || []).map((m) => ({
          id: `${config.providerId}:${m.name}`,
          provider_id: config.providerId,
          provider_type: 'ollama',
          model_id: m.name,
          display_name: m.name,
          context_window: null,
          capabilities: ['local_inference', 'text', 'streaming'],
          available: true,
          source: 'api_discovered',
          notes: m.details?.parameter_size ? `${m.details.parameter_size} (${m.details.quantization_level || 'local'})` : 'Discovered via local Ollama',
        }));
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return [];
    }
  }

  async testConnection(config: ProviderRuntimeConfig): Promise<ProviderTestResult> {
    const start = Date.now();
    const testedAt = new Date().toISOString();
    const model = config.defaultModel || 'llama3.1';

    try {
      const baseUrl = await this.resolveBaseUrl(config);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      let tags: Array<{ name: string }> = [];
      try {
        const tagResp = await fetch(`${baseUrl}/api/tags`, { signal: controller.signal });
        if (!tagResp.ok) {
          return {
            ok: false,
            status: 'CONNECTION_FAILED',
            latencyMs: Date.now() - start,
            testedAt,
            model,
            detail: `Ollama returned HTTP ${tagResp.status}`,
            error: `Ollama server at ${baseUrl} responded with status ${tagResp.status}.`,
          };
        }
        const tagJson = (await tagResp.json()) as { models?: Array<{ name: string }> };
        tags = tagJson.models || [];
      } finally {
        clearTimeout(timer);
      }

      const hasModel = tags.some((t) => t.name === model || t.name.startsWith(`${model}:`));
      if (!hasModel) {
        return {
          ok: false,
          status: 'MODEL_UNAVAILABLE',
          latencyMs: Date.now() - start,
          testedAt,
          model,
          detail: `Ollama reachable, but model "${model}" is not pulled locally.`,
          error: `Run "ollama pull ${model}" in your terminal to install this local model (${tags.length} model(s) currently installed).`,
        };
      }

      const gen = await this.generate(config, {
        model,
        systemPrompt: 'Respond cleanly to health probes.',
        userPrompt: 'Reply with exactly: READY',
        maxOutputTokens: 20,
        timeoutMs: 15000,
      });

      return {
        ok: true,
        status: 'CONNECTED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: `Ollama (${model}) responded locally: "${gen.text.slice(0, 40) || 'OK'}"`,
        error: null,
      };
    } catch (err) {
      return {
        ok: false,
        status: 'CONNECTION_FAILED',
        latencyMs: Date.now() - start,
        testedAt,
        model,
        detail: `Ollama unreachable at ${config.baseUrl || 'http://localhost:11434'}`,
        error: `Ensure Ollama is running locally (${(err as Error).message}). Recommended RAM: 8 GB+ for 7B/8B quantized models.`,
      };
    }
  }
}
