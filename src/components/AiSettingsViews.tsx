import {
  Activity,
  Bot,
  Check,
  Cpu,
  Eye,
  EyeOff,
  KeyRound,
  Plus,
  RefreshCw,
  Server,
  Sliders,
  Sparkles,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api.ts';
import type {
  AiModelCatalogItem,
  AiPreferencesItem,
  AiProviderItem,
  AiProviderTemplate,
  AiUsageSummaryResponse,
} from '../types.ts';
import { formatUtcDate, RiskTag } from './StatusTag.tsx';

export function AiProvidersView() {
  const [providers, setProviders] = useState<AiProviderItem[]>([]);
  const [templates, setTemplates] = useState<AiProviderTemplate[]>([]);
  const [encryptionConfigured, setEncryptionConfigured] = useState(false);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  // Edit drawer / modal state
  const [editing, setEditing] = useState<AiProviderItem | null>(null);
  const [editName, setEditName] = useState('');
  const [editModel, setEditModel] = useState('');
  const [editBaseUrl, setEditBaseUrl] = useState('');
  const [editOrg, setEditOrg] = useState('');
  const [editProject, setEditProject] = useState('');
  const [editTemp, setEditTemp] = useState(0.2);
  const [editTokens, setEditTokens] = useState(2048);
  const [editTimeout, setEditTimeout] = useState(30000);
  const [editRetry, setEditRetry] = useState(1);
  const [editAllowLocal, setEditAllowLocal] = useState(false);
  const [editApiKey, setEditApiKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [editModels, setEditModels] = useState<AiModelCatalogItem[]>([]);
  const [loadingModels, setLoadingModels] = useState(false);
  const [saving, setSaving] = useState(false);

  // Add custom/preset provider
  const [adding, setAdding] = useState(false);
  const [addType, setAddType] = useState<AiProviderTemplate['provider_type']>('deepseek');
  const [addName, setAddName] = useState('DeepSeek');
  const [addBaseUrl, setAddBaseUrl] = useState('https://api.deepseek.com');
  const [addModel, setAddModel] = useState('deepseek-chat');
  const [addKey, setAddKey] = useState('');
  const [addAllowLocal, setAddAllowLocal] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listAiProviders();
      setProviders(res.providers);
      setTemplates(res.templates);
      setEncryptionConfigured(res.encryption_configured);
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function openConfigure(p: AiProviderItem) {
    setEditing(p);
    setEditName(p.name);
    setEditModel(p.default_model);
    setEditBaseUrl(p.base_url || '');
    setEditOrg(p.organization || '');
    setEditProject(p.project || '');
    setEditTemp(p.temperature);
    setEditTokens(p.max_output_tokens);
    setEditTimeout(p.timeout_ms);
    setEditRetry(p.retry_count);
    setEditAllowLocal(p.allow_local_endpoint);
    setEditApiKey('');
    setShowKey(false);
    setNotice(null);

    setLoadingModels(true);
    try {
      const r = await api.listProviderModels(p.id, true);
      setEditModels(r.models);
    } catch {
      setEditModels([]);
    } finally {
      setLoadingModels(false);
    }
  }

  async function refreshModelsForEditing() {
    if (!editing) return;
    setLoadingModels(true);
    try {
      const r = await api.listProviderModels(editing.id, true);
      setEditModels(r.models);
    } finally {
      setLoadingModels(false);
    }
  }

  async function saveProviderConfig(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    setSaving(true);
    setNotice(null);
    try {
      const payload: Record<string, unknown> = {
        name: editName,
        default_model: editModel,
        base_url: editBaseUrl.trim() || null,
        organization: editOrg.trim() || null,
        project: editProject.trim() || null,
        temperature: editTemp,
        max_output_tokens: editTokens,
        timeout_ms: editTimeout,
        retry_count: editRetry,
        allow_local_endpoint: editAllowLocal,
      };
      if (editApiKey.trim()) {
        payload.api_key = editApiKey.trim();
      }
      await api.updateAiProvider(editing.id, payload);
      setNotice({ ok: true, text: `Updated configuration for ${editName}.` });
      setEditing(null);
      await load();
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    } finally {
      setSaving(false);
    }
  }

  async function removeStoredSecret(providerId: string) {
    setNotice(null);
    try {
      await api.updateAiProvider(providerId, { delete_secret: true });
      setNotice({ ok: true, text: 'Stored encrypted API key deleted from SQLite.' });
      await load();
      if (editing && editing.id === providerId) {
        const refreshed = (await api.listAiProviders()).providers.find((x) => x.id === providerId);
        if (refreshed) setEditing(refreshed);
      }
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    }
  }

  async function toggleEnabled(p: AiProviderItem) {
    setNotice(null);
    try {
      await api.updateAiProvider(p.id, { enabled: !p.enabled });
      await load();
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    }
  }

  async function setAsDefault(p: AiProviderItem) {
    setNotice(null);
    try {
      await api.updateAiProvider(p.id, { enabled: true, is_default: true });
      setNotice({ ok: true, text: `${p.name} set as default AI provider.` });
      await load();
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    }
  }

  async function testConnection(providerId: string) {
    setTestingId(providerId);
    setNotice(null);
    try {
      const res = await api.testAiProvider(providerId);
      setNotice({
        ok: res.ok,
        text: `${res.detail}${res.error ? ` — ${res.error}` : ''} (${res.latencyMs} ms)`,
      });
      await load();
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    } finally {
      setTestingId(null);
    }
  }

  async function handleDeleteProvider(p: AiProviderItem) {
    setNotice(null);
    try {
      const r = await api.deleteAiProvider(p.id);
      setNotice({
        ok: true,
        text: r.deletedProvider
          ? `Removed custom provider ${p.name}.`
          : `Cleared saved credentials and disabled ${p.name}.`,
      });
      await load();
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    }
  }

  async function handleAddProvider(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    try {
      await api.createAiProvider({
        provider_type: addType,
        name: addName.trim(),
        base_url: addBaseUrl.trim() || null,
        default_model: addModel.trim(),
        allow_local_endpoint: addAllowLocal,
        api_key: addKey.trim() || undefined,
        enabled: true,
      });
      setNotice({ ok: true, text: `Added provider ${addName}.` });
      setAdding(false);
      setAddKey('');
      await load();
    } catch (err) {
      setNotice({ ok: false, text: (err as Error).message });
    }
  }

  function applyTemplate(type: AiProviderTemplate['provider_type']) {
    setAddType(type);
    const tpl = templates.find((t) => t.provider_type === type);
    if (tpl) {
      setAddName(tpl.name);
      setAddBaseUrl(tpl.default_base_url);
      setAddModel(tpl.default_model);
      setAddAllowLocal(tpl.is_local);
    }
  }

  return (
    <div className="space-y-6">
      {/* Header & Encryption Status Banner */}
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Bot className="w-4 h-4 text-cyan-500" />
            AI Providers & Credentials Management
          </h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Configure cloud and local LLM backends. API keys are encrypted server-side with AES-256-GCM or loaded from server environment variables.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`px-2.5 py-1 rounded text-[11px] font-mono border ${
              encryptionConfigured
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
                : 'border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-300'
            }`}
          >
            {encryptionConfigured ? 'AES-256-GCM Key Active' : 'INBOXSEC_SECRETS_KEY Unset (Env Keys Only)'}
          </span>
          <button
            type="button"
            onClick={() => setAdding((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 text-white"
          >
            <Plus className="w-3.5 h-3.5" />
            Add Custom / Preset Provider
          </button>
        </div>
      </div>

      {!encryptionConfigured && (
        <div className="p-4 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-800 dark:text-amber-200 space-y-1">
          <p className="font-semibold">Encrypted Key Storage Requires Server Master Key</p>
          <p>
            Set <code className="font-mono px-1 rounded bg-amber-500/20">INBOXSEC_SECRETS_KEY</code> in your server environment to store custom API keys in SQLite. Environment variables (<code className="font-mono">GEMINI_API_KEY</code>, <code className="font-mono">OPENAI_API_KEY</code>, <code className="font-mono">ANTHROPIC_API_KEY</code>, <code className="font-mono">GROQ_API_KEY</code>) work without database encryption.
          </p>
        </div>
      )}

      {notice && (
        <div
          className={`p-3.5 rounded-lg border text-xs font-mono ${
            notice.ok
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
              : 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300'
          }`}
        >
          {notice.text}
        </div>
      )}

      {/* Add Provider Form */}
      {adding && (
        <form
          onSubmit={handleAddProvider}
          className="p-5 rounded-lg border border-cyan-500/40 bg-white dark:bg-[#0D131F] space-y-4 text-xs"
        >
          <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-3">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Add Extensible AI Provider</h4>
            <button type="button" onClick={() => setAdding(false)} className="text-slate-500 hover:text-slate-800">
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-slate-500 mb-1">Provider Template</label>
              <select
                value={addType}
                onChange={(e) => applyTemplate(e.target.value as AiProviderTemplate['provider_type'])}
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2"
              >
                {templates
                  .filter((t) => ['groq', 'deepseek', 'mistral', 'xai', 'openai_compatible', 'ollama', 'openai', 'anthropic', 'gemini'].includes(t.provider_type))
                  .map((t) => (
                    <option key={t.provider_type} value={t.provider_type}>
                      {t.name}
                    </option>
                  ))}
              </select>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Display Name</label>
              <input
                type="text"
                required
                value={addName}
                onChange={(e) => setAddName(e.target.value)}
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Endpoint Base URL</label>
              <input
                type="text"
                value={addBaseUrl}
                onChange={(e) => setAddBaseUrl(e.target.value)}
                placeholder="https://api.example.com/v1"
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Default Model Identifier</label>
              <input
                type="text"
                required
                value={addModel}
                onChange={(e) => setAddModel(e.target.value)}
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">API Key (Optional for Local / Env)</label>
              <input
                type="password"
                value={addKey}
                onChange={(e) => setAddKey(e.target.value)}
                placeholder="Stored encrypted via AES-256-GCM"
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={addAllowLocal}
                  onChange={(e) => setAddAllowLocal(e.target.checked)}
                />
                Authorize local/private LAN endpoint (explicit SSRF override)
              </label>
            </div>
          </div>
          <button type="submit" className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
            Create Provider
          </button>
        </form>
      )}

      {/* Provider Cards Grid */}
      {loading ? (
        <div className="p-8 text-center text-xs text-slate-500">Loading AI providers...</div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {providers.map((p) => {
            const isLocal = p.provider_type === 'ollama';
            const testing = testingId === p.id;
            return (
              <div
                key={p.id}
                className={`p-5 rounded-lg border bg-white dark:bg-[#0D131F] space-y-4 transition-colors ${
                  p.is_default
                    ? 'border-cyan-500/50'
                    : 'border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      {isLocal ? (
                        <Server className="w-4 h-4 text-emerald-500 shrink-0" />
                      ) : (
                        <Sparkles className="w-4 h-4 text-cyan-500 shrink-0" />
                      )}
                      <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{p.name}</h4>
                      <span className="font-mono text-[11px] text-slate-500">
                        {isLocal ? 'LOCAL' : 'CLOUD API'}
                      </span>
                      {p.is_default && (
                        <span className="px-2 py-0.5 text-[11px] font-mono rounded bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30">
                          DEFAULT
                        </span>
                      )}
                    </div>
                    <p className="text-xs font-mono text-slate-500">
                      Model: <span className="text-slate-800 dark:text-slate-200">{p.default_model}</span>
                      {p.base_url ? ` · ${p.base_url}` : ''}
                    </p>
                  </div>
                  <RiskTag level={p.last_status} />
                </div>

                {/* Telemetry & Credential Summary */}
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px] font-mono">
                  <div className="p-2.5 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
                    <p className="text-slate-500">Credentials</p>
                    <p className="mt-0.5 text-slate-800 dark:text-slate-200 truncate">
                      {p.masked_key
                        ? p.masked_key
                        : isLocal
                        ? 'No key required'
                        : 'Not configured'}
                    </p>
                  </div>
                  <div className="p-2.5 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
                    <p className="text-slate-500">Last Test Latency</p>
                    <p className="mt-0.5 tabular-nums text-slate-800 dark:text-slate-200">
                      {p.last_latency_ms !== null ? `${p.last_latency_ms} ms` : 'Not tested'}
                    </p>
                  </div>
                  <div className="p-2.5 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 col-span-2 sm:col-span-1">
                    <p className="text-slate-500">Last Tested</p>
                    <p className="mt-0.5 tabular-nums text-slate-800 dark:text-slate-200 truncate">
                      {p.last_tested_at ? formatUtcDate(p.last_tested_at).slice(0, 16) : 'Never'}
                    </p>
                  </div>
                </div>

                {p.last_error && (
                  <p className="text-xs font-mono text-red-600 dark:text-red-400 bg-red-500/5 border border-red-500/20 rounded px-3 py-2 break-words">
                    {p.last_error}
                  </p>
                )}

                {/* Actions */}
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => openConfigure(p)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                    >
                      <Sliders className="w-3.5 h-3.5" /> Configure
                    </button>
                    <button
                      type="button"
                      disabled={testing}
                      onClick={() => testConnection(p.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-cyan-500/40 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50 font-medium"
                    >
                      <Zap className={`w-3.5 h-3.5 ${testing ? 'animate-pulse' : ''}`} />
                      {testing ? 'Testing...' : 'Test Connection'}
                    </button>
                    {!p.is_default && (
                      <button
                        type="button"
                        onClick={() => setAsDefault(p)}
                        className="px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        Set Default
                      </button>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => toggleEnabled(p)}
                      className={`px-2.5 py-1 rounded font-mono text-[11px] border ${
                        p.enabled
                          ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
                          : 'border-slate-300 dark:border-slate-700 text-slate-500'
                      }`}
                    >
                      {p.enabled ? 'ENABLED' : 'DISABLED'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteProvider(p)}
                      title={p.is_builtin ? 'Clear credentials & disable' : 'Remove provider'}
                      className="p-1.5 rounded text-slate-500 hover:text-red-500 hover:bg-red-500/10"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Provider Configuration Editor Modal / Panel */}
      {editing && (
        <form
          onSubmit={saveProviderConfig}
          className="p-6 rounded-lg border border-cyan-500/50 bg-white dark:bg-[#0D131F] space-y-5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
            <div>
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Configure {editing.name} ({editing.provider_type})
              </h4>
              <p className="text-slate-500">
                {editing.has_env_secret && !editing.has_saved_secret
                  ? `Using server environment key (${editing.masked_key}). You may optionally override with an encrypted database key.`
                  : editing.has_saved_secret
                  ? `Stored encrypted key: ${editing.masked_key}. Leave key field blank to keep existing secret.`
                  : 'Configure endpoint, API key, and model selection.'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setEditing(null)}
              className="px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700"
            >
              Close
            </button>
          </div>

          {editing.provider_type === 'groq' && (
            <div className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-1.5">
              <p className="font-semibold text-slate-800 dark:text-slate-200">GroqCloud OpenAI-Compatible API</p>
              <p className="text-slate-600 dark:text-slate-400">
                Create an API key (<code className="font-mono">gsk_...</code>) at <code className="font-mono">console.groq.com/keys</code> (groq.com). Default endpoint: <code className="font-mono">https://api.groq.com/openai/v1</code>. Server env variable <code className="font-mono">GROQ_API_KEY</code> is also supported automatically.
              </p>
            </div>
          )}

          {/* Ollama Hardware & Pull Guidance */}
          {editing.provider_type === 'ollama' && (
            <div className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-2">
              <p className="font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-500" /> Local Ollama Setup & Hardware Notes
              </p>
              <p className="text-slate-600 dark:text-slate-400">
                InboxSec never assumes Ollama is installed or automatically downloads multi-gigabyte weights. Ensure Ollama is running (<code className="font-mono">ollama serve</code>) and pull a model manually:
              </p>
              <pre className="p-2.5 rounded bg-white dark:bg-[#0D131F] border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-cyan-600 dark:text-cyan-400 overflow-x-auto">
                ollama pull {editModel || 'llama3.1'}
              </pre>
              <p className="text-slate-500">
                Hardware guide: ~4–8 GB free RAM/VRAM recommended for 3B–8B quantized models (<code className="font-mono">llama3.1</code>, <code className="font-mono">qwen2.5:7b</code>); ~16+ GB RAM recommended for 14B–32B models.
              </p>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-slate-500 mb-1">Provider Display Name</label>
              <input
                type="text"
                required
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-slate-500">Default Model</label>
                <button
                  type="button"
                  onClick={refreshModelsForEditing}
                  disabled={loadingModels}
                  className="inline-flex items-center gap-1 text-[11px] text-cyan-600 dark:text-cyan-400 hover:underline"
                >
                  <RefreshCw className={`w-3 h-3 ${loadingModels ? 'animate-spin' : ''}`} />
                  Discover Models
                </button>
              </div>
              {editModels.length > 0 ? (
                <select
                  value={editModel}
                  onChange={(e) => setEditModel(e.target.value)}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono mb-1.5"
                >
                  {!editModels.some((m) => m.model_id === editModel) && (
                    <option value={editModel}>{editModel} (custom)</option>
                  )}
                  {editModels.map((m) => (
                    <option key={m.model_id} value={m.model_id}>
                      {m.model_id} ({m.source === 'api_discovered' ? 'live' : 'catalog'})
                    </option>
                  ))}
                </select>
              ) : null}
              <input
                type="text"
                required
                value={editModel}
                onChange={(e) => setEditModel(e.target.value)}
                placeholder="Or enter exact model identifier..."
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
              />
            </div>

            {editing.provider_type !== 'ollama' && (
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-500 flex items-center gap-1">
                    <KeyRound className="w-3 h-3" /> API Key {editing.has_saved_secret ? `(Saved: ${editing.masked_key})` : ''}
                  </label>
                  {editing.has_saved_secret && (
                    <button
                      type="button"
                      onClick={() => removeStoredSecret(editing.id)}
                      className="text-[11px] text-red-500 hover:underline"
                    >
                      Delete Saved Key
                    </button>
                  )}
                </div>
                <div className="relative">
                  <input
                    type={showKey ? 'text' : 'password'}
                    value={editApiKey}
                    onChange={(e) => setEditApiKey(e.target.value)}
                    placeholder={
                      editing.has_saved_secret
                        ? 'Enter new key to rotate secret...'
                        : editing.has_env_secret
                        ? 'Env key active; optionally enter override...'
                        : editing.provider_type === 'groq'
                        ? 'Paste Groq API key (gsk_...) — stored encrypted...'
                        : 'Paste API key (stored AES-256-GCM encrypted)...'
                    }
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] pl-3 pr-9 py-2 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((v) => !v)}
                    aria-label={showKey ? 'Hide API key' : 'Reveal entered API key'}
                    className="absolute right-2.5 top-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                  >
                    {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>
            )}

            {(editing.provider_type === 'ollama' ||
              editing.provider_type === 'openai_compatible' ||
              editing.provider_type === 'groq' ||
              editing.provider_type === 'deepseek' ||
              editing.provider_type === 'mistral' ||
              editing.provider_type === 'xai' ||
              editing.provider_type === 'openai') && (
              <div>
                <label className="block text-slate-500 mb-1">Endpoint Base URL</label>
                <input
                  type="text"
                  value={editBaseUrl}
                  onChange={(e) => setEditBaseUrl(e.target.value)}
                  placeholder={
                    editing.provider_type === 'ollama'
                      ? 'http://localhost:11434'
                      : editing.provider_type === 'groq'
                      ? 'https://api.groq.com/openai/v1'
                      : 'https://api.openai.com/v1'
                  }
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
                />
              </div>
            )}

            {(editing.provider_type === 'openai' || editing.provider_type === 'openai_compatible') && (
              <>
                <div>
                  <label className="block text-slate-500 mb-1">Organization ID (Optional)</label>
                  <input
                    type="text"
                    value={editOrg}
                    onChange={(e) => setEditOrg(e.target.value)}
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Project ID (Optional)</label>
                  <input
                    type="text"
                    value={editProject}
                    onChange={(e) => setEditProject(e.target.value)}
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
                  />
                </div>
              </>
            )}

            <div>
              <label className="block text-slate-500 mb-1">
                Temperature ({editTemp.toFixed(1)})
                {editModel.startsWith('gemini-4-') && ' · Managed automatically on Gemini 4'}
              </label>
              <input
                type="range"
                min={0}
                max={1.5}
                step={0.1}
                value={editTemp}
                onChange={(e) => setEditTemp(Number(e.target.value))}
                className="w-full"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-slate-500 mb-1">Max Tokens</label>
                <input
                  type="number"
                  min={128}
                  max={32768}
                  value={editTokens}
                  onChange={(e) => setEditTokens(Number(e.target.value))}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-2 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Timeout (ms)</label>
                <input
                  type="number"
                  min={3000}
                  max={120000}
                  value={editTimeout}
                  onChange={(e) => setEditTimeout(Number(e.target.value))}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-2 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Retries</label>
                <input
                  type="number"
                  min={0}
                  max={3}
                  value={editRetry}
                  onChange={(e) => setEditRetry(Number(e.target.value))}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-2 font-mono"
                />
              </div>
            </div>
          </div>

          {editing.provider_type === 'openai_compatible' && (
            <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={editAllowLocal}
                onChange={(e) => setEditAllowLocal(e.target.checked)}
              />
              Authorize local / private-LAN endpoint (cloud metadata IPs 169.254.0.0/16 always remain blocked)
            </label>
          )}

          <div className="flex items-center gap-3 pt-2">
            <button
              type="submit"
              disabled={saving}
              className="px-5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold"
            >
              {saving ? 'Saving...' : 'Save Provider Configuration'}
            </button>
          </div>
        </form>
      )}
    </div>
  );
}

export function AiModelPreferencesView() {
  const [prefs, setPrefs] = useState<AiPreferencesItem | null>(null);
  const [providers, setProviders] = useState<AiProviderItem[]>([]);
  const [models, setModels] = useState<AiModelCatalogItem[]>([]);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async (refresh = false) => {
    setRefreshing(refresh);
    try {
      const [prefRes, provRes, modRes] = await Promise.all([
        api.getAiPreferences(),
        api.listAiProviders(),
        api.listAllAiModels(refresh),
      ]);
      setPrefs(prefRes.preferences);
      setProviders(provRes.providers);
      setModels(modRes.models);
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load]);

  async function savePreferences(e: React.FormEvent) {
    e.preventDefault();
    if (!prefs) return;
    setSavedNotice(null);
    const r = await api.updateAiPreferences(prefs);
    setPrefs(r.preferences);
    setSavedNotice('AI Model Preferences saved.');
  }

  if (!prefs) {
    return <div className="p-6 text-xs text-slate-500">Loading AI model preferences...</div>;
  }

  const modelsForProvider = (pid: string | null) =>
    models.filter((m) => m.provider_id === (pid || prefs.default_provider_id));

  return (
    <div className="space-y-6">
      <form
        onSubmit={savePreferences}
        className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-5 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-500" />
              AI Model Selector & Task Routing Preferences
            </h3>
            <p className="mt-1 text-slate-500">
              Use Simple Mode for a single primary/fallback model, or Advanced Mode to assign specialized models per security task.
            </p>
          </div>
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            {(['simple', 'advanced'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setPrefs({ ...prefs, mode: m })}
                className={`px-3 py-1 rounded text-xs font-medium capitalize ${
                  prefs.mode === m ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'
                }`}
              >
                {m} Mode
              </button>
            ))}
          </div>
        </div>

        {/* Simple Mode: Primary + Fallback */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-slate-500 mb-1">Default Primary Provider</label>
            <select
              value={prefs.default_provider_id}
              onChange={(e) => {
                const pid = e.target.value;
                const prov = providers.find((p) => p.id === pid);
                setPrefs({
                  ...prefs,
                  default_provider_id: pid,
                  default_model: prov?.default_model || prefs.default_model,
                });
              }}
              className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2"
            >
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.enabled ? p.last_status : 'DISABLED'})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-slate-500 mb-1">Default Primary Model</label>
            <input
              list="default-models-datalist"
              value={prefs.default_model}
              onChange={(e) => setPrefs({ ...prefs, default_model: e.target.value })}
              className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono"
            />
            <datalist id="default-models-datalist">
              {modelsForProvider(prefs.default_provider_id).map((m) => (
                <option key={m.model_id} value={m.model_id} />
              ))}
            </datalist>
          </div>

          <div>
            <label className="block text-slate-500 mb-1">Fallback Provider (Used if Primary Fails)</label>
            <select
              value={prefs.fallback_provider_id || ''}
              onChange={(e) => {
                const pid = e.target.value || null;
                const prov = providers.find((p) => p.id === pid);
                setPrefs({
                  ...prefs,
                  fallback_provider_id: pid,
                  fallback_model: prov ? prov.default_model : null,
                });
              }}
              className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2"
            >
              <option value="">None (Deterministic fallback only)</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-slate-500 mb-1">Fallback Model</label>
            <input
              type="text"
              disabled={!prefs.fallback_provider_id}
              value={prefs.fallback_model || ''}
              onChange={(e) => setPrefs({ ...prefs, fallback_model: e.target.value || null })}
              placeholder="Select fallback provider first..."
              className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono disabled:opacity-50"
            />
          </div>
        </div>

        {/* Advanced Mode: Per-task routing & generation controls */}
        {prefs.mode === 'advanced' && (
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
            <p className="font-semibold text-slate-900 dark:text-slate-100">Per-Function Model Routing</p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {(
                [
                  ['Email Investigation Analysis', 'investigation_provider_id', 'investigation_model'],
                  ['AI Copilot Chatbot', 'chatbot_provider_id', 'chatbot_model'],
                  ['Verification Agent Audit', 'verification_provider_id', 'verification_model'],
                  ['Executive Report Narrative', 'report_provider_id', 'report_model'],
                ] as const
              ).map(([label, provKey, modelKey]) => (
                <div key={label} className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-2">
                  <p className="font-medium text-slate-800 dark:text-slate-200">{label}</p>
                  <select
                    value={prefs[provKey] || ''}
                    onChange={(e) => {
                      const val = e.target.value || null;
                      const matched = providers.find((p) => p.id === val);
                      setPrefs({
                        ...prefs,
                        [provKey]: val,
                        [modelKey]: matched ? matched.default_model : null,
                      });
                    }}
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0D131F] px-2.5 py-1.5"
                  >
                    <option value="">Use Default Provider</option>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    value={prefs[modelKey] || ''}
                    onChange={(e) => setPrefs({ ...prefs, [modelKey]: e.target.value || null })}
                    placeholder={`Model override (default: ${prefs.default_model})`}
                    className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0D131F] px-2.5 py-1.5 font-mono"
                  />
                </div>
              ))}
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">Temperature</label>
                <input
                  type="number"
                  step={0.1}
                  min={0}
                  max={2}
                  value={prefs.temperature}
                  onChange={(e) => setPrefs({ ...prefs, temperature: Number(e.target.value) })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Max Output Tokens</label>
                <input
                  type="number"
                  min={64}
                  max={32768}
                  value={prefs.max_output_tokens}
                  onChange={(e) => setPrefs({ ...prefs, max_output_tokens: Number(e.target.value) })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Timeout (ms)</label>
                <input
                  type="number"
                  min={3000}
                  max={120000}
                  value={prefs.timeout_ms}
                  onChange={(e) => setPrefs({ ...prefs, timeout_ms: Number(e.target.value) })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Max Context Findings</label>
                <input
                  type="number"
                  min={5}
                  max={100}
                  value={prefs.context_max_findings}
                  onChange={(e) => setPrefs({ ...prefs, context_max_findings: Number(e.target.value) })}
                  className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-slate-500 mb-1">
                Custom Analyst Prompt Addendum (Appended safely after anti-injection security rules)
              </label>
              <textarea
                rows={2}
                value={prefs.system_prompt_custom}
                onChange={(e) => setPrefs({ ...prefs, system_prompt_custom: e.target.value })}
                placeholder="e.g. Always highlight BEC payment-diversion risks for finance recipients."
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] p-2.5"
              />
            </div>
          </div>
        )}

        <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300 pt-1">
          <input
            type="checkbox"
            checked={prefs.local_only_mode}
            onChange={(e) => setPrefs({ ...prefs, local_only_mode: e.target.checked })}
          />
          Enforce Local-Only Mode (block all external cloud AI providers; allow only local Ollama & deterministic forensics)
        </label>

        <div className="flex items-center gap-3">
          <button type="submit" className="inline-flex items-center gap-1.5 px-5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
            <Check className="w-3.5 h-3.5" /> Save Preferences
          </button>
          {savedNotice && <span className="text-emerald-500 font-mono">{savedNotice}</span>}
        </div>
      </form>

      {/* Model Catalog Table */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Discovered & Maintained Model Catalog ({models.length})
            </h4>
            <p className="text-xs text-slate-500">Context windows and availability are reported only when verified by provider metadata.</p>
          </div>
          <button
            type="button"
            disabled={refreshing}
            onClick={() => load(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh Discovery
          </button>
        </div>
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="py-2 px-4">Provider</th>
                <th className="py-2 px-4">Model ID</th>
                <th className="py-2 px-4">Source</th>
                <th className="py-2 px-4 text-right">Context Window</th>
                <th className="py-2 px-4">Capabilities</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m) => (
                <tr key={m.id} className="border-b border-slate-100 dark:border-slate-800/60">
                  <td className="py-2 px-4 font-mono text-slate-600 dark:text-slate-400">{m.provider_type}</td>
                  <td className="py-2 px-4 font-mono font-medium text-cyan-600 dark:text-cyan-400">{m.model_id}</td>
                  <td className="py-2 px-4 font-mono text-[11px] text-slate-500">
                    {m.source === 'api_discovered' ? 'API Discovered' : 'Maintained'}
                  </td>
                  <td className="py-2 px-4 font-mono tabular-nums text-right text-slate-700 dark:text-slate-300">
                    {m.context_window ? m.context_window.toLocaleString() : 'Unknown'}
                  </td>
                  <td className="py-2 px-4 font-mono text-[11px] text-slate-500">{m.capabilities.join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function AiUsageView() {
  const [usage, setUsage] = useState<AiUsageSummaryResponse | null>(null);
  const [clearing, setClearing] = useState(false);

  const load = useCallback(() => {
    api.getAiUsage(100).then(setUsage).catch(() => {});
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleClear() {
    setClearing(true);
    try {
      await api.clearAiUsage();
      load();
    } finally {
      setClearing(false);
    }
  }

  if (!usage) {
    return <div className="p-6 text-xs text-slate-500">Loading AI usage telemetry...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-500" />
            AI Token Usage, Latency & Cost Audit
          </h3>
          <p className="text-xs text-slate-500">
            Tracks actual LLM requests executed by InboxSec. Estimated USD cost is displayed only where exact model rates are known.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          <button
            type="button"
            disabled={clearing || usage.totals.total_requests === 0}
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded border border-red-500/40 text-red-600 dark:text-red-300 hover:bg-red-500/10 disabled:opacity-40"
          >
            <Trash2 className="w-3.5 h-3.5" /> Clear Usage Logs
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
        {[
          { label: 'Total Requests', val: usage.totals.total_requests.toLocaleString() },
          { label: 'Succeeded', val: usage.totals.success_requests.toLocaleString() },
          { label: 'Failed', val: usage.totals.failed_requests.toLocaleString() },
          { label: 'Input Tokens', val: usage.totals.total_input_tokens.toLocaleString() },
          { label: 'Output Tokens', val: usage.totals.total_output_tokens.toLocaleString() },
          {
            label: 'Known Est. Cost',
            val: usage.totals.known_estimated_cost_usd !== null ? `$${usage.totals.known_estimated_cost_usd.toFixed(4)}` : 'N/A',
          },
        ].map((card) => (
          <div key={card.label} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
            <p className="text-xs text-slate-500">{card.label}</p>
            <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">{card.val}</p>
          </div>
        ))}
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Recent AI Requests ({usage.entries.length})
          </h4>
          <span className="text-xs font-mono tabular-nums text-slate-500">
            Avg Latency: {usage.totals.avg_latency_ms !== null ? `${usage.totals.avg_latency_ms} ms` : '—'}
          </span>
        </div>
        {usage.entries.length === 0 ? (
          <p className="p-8 text-center text-xs text-slate-500">No AI provider requests logged yet.</p>
        ) : (
          <div className="overflow-x-auto max-h-80 overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 px-4">Timestamp</th>
                  <th className="py-2 px-4">Operation</th>
                  <th className="py-2 px-4">Provider / Model</th>
                  <th className="py-2 px-4">Status</th>
                  <th className="py-2 px-4 text-right">Tokens (In/Out)</th>
                  <th className="py-2 px-4 text-right">Latency</th>
                </tr>
              </thead>
              <tbody>
                {usage.entries.map((e) => (
                  <tr key={e.id} className="border-b border-slate-100 dark:border-slate-800/60 font-mono text-[11px]">
                    <td className="py-2 px-4 text-slate-500 whitespace-nowrap">{formatUtcDate(e.created_at)}</td>
                    <td className="py-2 px-4 text-slate-700 dark:text-slate-300">{e.operation}</td>
                    <td className="py-2 px-4 text-cyan-600 dark:text-cyan-400">
                      {e.provider_type} · {e.model}
                    </td>
                    <td className="py-2 px-4">
                      <span className={e.status === 'SUCCESS' ? 'text-emerald-500' : 'text-red-500'}>{e.status}</span>
                    </td>
                    <td className="py-2 px-4 text-right tabular-nums text-slate-600 dark:text-slate-400">
                      {e.input_tokens ?? '—'} / {e.output_tokens ?? '—'}
                    </td>
                    <td className="py-2 px-4 text-right tabular-nums text-slate-600 dark:text-slate-400">
                      {e.latency_ms !== null ? `${e.latency_ms} ms` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
