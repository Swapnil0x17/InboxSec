import type { AiProviderKind } from '../types.ts';
import { AnthropicProviderAdapter } from './providers/anthropic.ts';
import type { AiProviderAdapter } from './providers/base.ts';
import { GeminiProviderAdapter } from './providers/gemini.ts';
import { OllamaProviderAdapter } from './providers/ollama.ts';
import { OpenAiProviderAdapter } from './providers/openai.ts';
import { OpenAiCompatibleProviderAdapter } from './providers/openaiCompatible.ts';

const adapterMap = new Map<AiProviderKind, AiProviderAdapter>([
  ['gemini', new GeminiProviderAdapter()],
  ['openai', new OpenAiProviderAdapter()],
  ['ollama', new OllamaProviderAdapter()],
  ['openai_compatible', new OpenAiCompatibleProviderAdapter('openai_compatible')],
  ['anthropic', new AnthropicProviderAdapter()],
  ['groq', new OpenAiCompatibleProviderAdapter('groq')],
  ['deepseek', new OpenAiCompatibleProviderAdapter('deepseek')],
  ['mistral', new OpenAiCompatibleProviderAdapter('mistral')],
  ['xai', new OpenAiCompatibleProviderAdapter('xai')],
]);

export function getProviderAdapter(kind: AiProviderKind): AiProviderAdapter {
  const adapter = adapterMap.get(kind);
  if (!adapter) {
    throw new Error(`Unsupported AI provider type: ${kind}`);
  }
  return adapter;
}

export function registerProviderAdapter(adapter: AiProviderAdapter): void {
  adapterMap.set(adapter.type, adapter);
}

export function listSupportedProviderTemplates(): Array<{
  provider_type: AiProviderKind;
  name: string;
  requires_api_key: boolean;
  is_local: boolean;
  default_base_url: string;
  default_model: string;
  description: string;
}> {
  return [
    {
      provider_type: 'gemini',
      name: 'Google Gemini',
      requires_api_key: true,
      is_local: false,
      default_base_url: '',
      default_model: 'gemini-4-hydrogen',
      description: 'Official Google GenAI SDK with Gemini 4 series structured reasoning and streaming.',
    },
    {
      provider_type: 'openai',
      name: 'OpenAI',
      requires_api_key: true,
      is_local: false,
      default_base_url: '',
      default_model: 'gpt-4o-mini',
      description: 'Official OpenAI SDK supporting GPT-4o, GPT-4.1, and reasoning models.',
    },
    {
      provider_type: 'ollama',
      name: 'Ollama (Local AI)',
      requires_api_key: false,
      is_local: true,
      default_base_url: 'http://localhost:11434',
      default_model: 'llama3.1',
      description: 'Privacy-preserving local LLM inference on workstation CPU/GPU via Ollama.',
    },
    {
      provider_type: 'openai_compatible',
      name: 'OpenAI-Compatible API',
      requires_api_key: false,
      is_local: false,
      default_base_url: '',
      default_model: 'gpt-4o-mini',
      description: 'Connect vLLM, LM Studio, Together, Groq, Azure OpenAI, or custom compatible endpoints.',
    },
    {
      provider_type: 'anthropic',
      name: 'Anthropic Claude',
      requires_api_key: true,
      is_local: false,
      default_base_url: '',
      default_model: 'claude-sonnet-4-20250514',
      description: 'Official Anthropic SDK supporting Claude Sonnet 4, Claude 3.7 Sonnet, and Claude 3.5 Haiku.',
    },
    {
      provider_type: 'groq',
      name: 'Groq',
      requires_api_key: true,
      is_local: false,
      default_base_url: 'https://api.groq.com/openai/v1',
      default_model: 'llama-3.3-70b-versatile',
      description: 'GroqCloud fast OpenAI-compatible LPU inference API (requires Groq API key).',
    },
    {
      provider_type: 'deepseek',
      name: 'DeepSeek',
      requires_api_key: true,
      is_local: false,
      default_base_url: 'https://api.deepseek.com',
      default_model: 'deepseek-chat',
      description: 'DeepSeek OpenAI-compatible API endpoint (requires user API key).',
    },
    {
      provider_type: 'mistral',
      name: 'Mistral AI',
      requires_api_key: true,
      is_local: false,
      default_base_url: 'https://api.mistral.ai/v1',
      default_model: 'mistral-small-latest',
      description: 'Mistral AI OpenAI-compatible API endpoint (requires user API key).',
    },
    {
      provider_type: 'xai',
      name: 'xAI (Grok)',
      requires_api_key: true,
      is_local: false,
      default_base_url: 'https://api.x.ai/v1',
      default_model: 'grok-3-mini',
      description: 'xAI Grok OpenAI-compatible API endpoint (requires user API key).',
    },
  ];
}
