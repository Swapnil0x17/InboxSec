import {
  Bot,
  Check,
  Copy,
  History,
  MessageSquare,
  Plus,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../lib/api.ts';
import type {
  AiConversationItem,
  AiMessageItem,
  AiProviderItem,
  CopilotCitationItem,
  InvestigationDetail,
} from '../types.ts';
import { formatUtcDate } from './StatusTag.tsx';

const DEFAULT_SUGGESTIONS = [
  'Why was this email flagged?',
  'Is this likely phishing or safe?',
  'Explain SPF, DKIM and DMARC for this email in simple terms.',
  'Are any URLs suspicious, and why?',
  'Are the attachments safe?',
  'Why did Reply-To / sender mismatch trigger?',
  'What impersonation or social-engineering tactics are used?',
  'What evidence is observed vs AI interpretation?',
  'What information is missing from this investigation?',
  'What should the recipient or SOC do next?',
];

export function AiCopilotPanel({
  detail,
  onCiteClick,
}: {
  detail: InvestigationDetail;
  onCiteClick: (citation: CopilotCitationItem) => void;
}) {
  const [conversations, setConversations] = useState<AiConversationItem[]>([]);
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messages, setMessages] = useState<AiMessageItem[]>([]);
  const [explanationMode, setExplanationMode] = useState<'beginner' | 'analyst'>('analyst');
  const [aiConsent, setAiConsent] = useState(detail.investigation.ai_consent);
  const [question, setQuestion] = useState('');
  const [streamingText, setStreamingText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [activeProvider, setActiveProvider] = useState<AiProviderItem | null>(null);
  const [localOnlyMode, setLocalOnlyMode] = useState(false);

  const bottomRef = useRef<HTMLDivElement | null>(null);

  const loadProviderContext = useCallback(async () => {
    try {
      const [provRes, prefRes] = await Promise.all([api.listAiProviders(), api.getAiPreferences()]);
      setLocalOnlyMode(prefRes.preferences.local_only_mode);
      const targetId =
        prefRes.preferences.mode === 'advanced' && prefRes.preferences.chatbot_provider_id
          ? prefRes.preferences.chatbot_provider_id
          : prefRes.preferences.default_provider_id;
      const found =
        provRes.providers.find((p) => p.id === targetId && p.enabled) ||
        provRes.providers.find((p) => p.is_default && p.enabled) ||
        provRes.providers.find((p) => p.enabled) ||
        null;
      setActiveProvider(found);
    } catch {
      setActiveProvider(null);
    }
  }, []);

  const loadConversations = useCallback(async (invId: string, isDemo?: boolean) => {
    if (isDemo) {
      setConversations([]);
      setActiveConvId(null);
      setMessages([]);
      return;
    }
    try {
      const res = await api.listCopilotConversations(invId);
      setConversations(res.conversations);
      if (res.conversations.length > 0) {
        const latest = res.conversations[0];
        setActiveConvId(latest.id);
        const convDetail = await api.getCopilotConversation(latest.id);
        setMessages(convDetail.messages);
        setExplanationMode(convDetail.conversation.explanation_mode);
      } else {
        setActiveConvId(null);
        setMessages([]);
      }
    } catch {
      setConversations([]);
      setMessages([]);
    }
  }, []);

  // Strictly reset conversation state whenever active investigation changes
  useEffect(() => {
    setQuestion('');
    setStreamingText('');
    setError(null);
    setAiConsent(detail.investigation.ai_consent);
    void loadProviderContext();
    void loadConversations(detail.investigation.id, detail.is_demo);
  }, [detail.investigation.id, detail.investigation.ai_consent, detail.is_demo, loadProviderContext, loadConversations]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, streamingText]);

  async function selectConversation(convId: string) {
    setActiveConvId(convId);
    setError(null);
    const data = await api.getCopilotConversation(convId);
    setMessages(data.messages);
    setExplanationMode(data.conversation.explanation_mode);
  }

  async function startNewConversation() {
    setError(null);
    if (detail.is_demo) {
      setMessages([]);
      return;
    }
    const r = await api.createCopilotConversation(
      detail.investigation.id,
      `Session ${conversations.length + 1}`,
      explanationMode
    );
    setConversations((prev) => [r.conversation, ...prev]);
    setActiveConvId(r.conversation.id);
    setMessages([]);
  }

  async function removeConversation(convId: string) {
    await api.deleteCopilotConversation(convId);
    const remaining = conversations.filter((c) => c.id !== convId);
    setConversations(remaining);
    if (activeConvId === convId) {
      if (remaining.length > 0) {
        await selectConversation(remaining[0].id);
      } else {
        setActiveConvId(null);
        setMessages([]);
      }
    }
  }

  async function clearInvestigationHistory() {
    if (detail.is_demo) {
      setMessages([]);
      return;
    }
    await api.clearConversations(detail.investigation.id);
    setConversations([]);
    setActiveConvId(null);
    setMessages([]);
  }

  async function submitQuestion(qOverride?: string) {
    const q = (qOverride ?? question).trim();
    if (!q || busy) return;
    setError(null);

    if (detail.is_demo) {
      const now = new Date().toISOString();
      const userMsg: AiMessageItem = {
        id: `demo-u-${Date.now()}`,
        conversation_id: 'demo',
        investigation_id: detail.investigation.id,
        role: 'user',
        content: q,
        provider: null,
        model: null,
        mode: 'deterministic',
        explanation_mode: explanationMode,
        citations: [],
        limitations: [],
        latency_ms: null,
        input_tokens: null,
        output_tokens: null,
        created_at: now,
      };
      const assistantMsg: AiMessageItem = {
        id: `demo-a-${Date.now() + 1}`,
        conversation_id: 'demo',
        investigation_id: detail.investigation.id,
        role: 'assistant',
        content:
          explanationMode === 'beginner'
            ? `**DEMO DATA (${detail.investigation.risk_level} ${detail.investigation.risk_score}/100):** This synthetic email pretends to be PayPal Security, fails SPF and DMARC checks, and hides an IP address link (hxxp://198[.]51[.]100[.]77/login) behind official PayPal wording. Do not click the link.`
            : `**DEMO DATA (${detail.investigation.risk_level} ${detail.investigation.risk_score}/100):** Authentication checks failed (SPF=FAIL, DMARC=FAIL, misaligned), anchor-text mismatch points to raw IP \`hxxp://198[.]51[.]100[.]77/login\`, and urgency/credential-harvesting cues are present.`,
        provider: 'deterministic',
        model: 'demo-preview',
        mode: 'deterministic',
        explanation_mode: explanationMode,
        citations: detail.findings.slice(0, 3).map((f) => ({
          finding_id: f.id,
          evidence_ref: f.evidence_ref,
          label: `[${f.id.slice(0, 8)}] ${f.title}`,
          category: f.category,
        })),
        limitations: ['DEMO DATA preview uses isolated local deterministic explanation only.'],
        latency_ms: 1,
        input_tokens: null,
        output_tokens: null,
        created_at: now,
      };
      setMessages((prev) => [...prev, userMsg, assistantMsg]);
      if (!qOverride) setQuestion('');
      return;
    }

    setBusy(true);
    setStreamingText('');
    if (!qOverride) setQuestion('');

    try {
      const res = await api.streamCopilotChat(
        {
          investigation_id: detail.investigation.id,
          conversation_id: activeConvId || undefined,
          question: q,
          explanation_mode: explanationMode,
          ai_consent: aiConsent,
        },
        (delta) => {
          setStreamingText((prev) => prev + delta);
        }
      );

      setStreamingText('');
      setActiveConvId(res.conversation.id);
      setConversations((prev) => {
        const without = prev.filter((c) => c.id !== res.conversation.id);
        return [res.conversation, ...without];
      });
      setMessages((prev) => [...prev, res.user_message, res.assistant_message]);
    } catch (err) {
      setStreamingText('');
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function handleCopy(msg: AiMessageItem) {
    void navigator.clipboard?.writeText(msg.content);
    setCopiedId(msg.id);
    setTimeout(() => setCopiedId(null), 1600);
  }

  function handleRetryLastUserQuestion() {
    const lastUser = [...messages].reverse().find((m) => m.role === 'user');
    if (lastUser) {
      void submitQuestion(lastUser.content);
    }
  }

  const isExternalProvider = activeProvider && activeProvider.provider_type !== 'ollama';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-5">
      {/* Left Column: Conversation History & Context Status */}
      <div className="lg:col-span-1 space-y-4">
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <History className="w-3.5 h-3.5 text-cyan-500" /> Sessions
            </span>
            <button
              type="button"
              onClick={startNewConversation}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-[11px] font-medium"
            >
              <Plus className="w-3 h-3" /> New
            </button>
          </div>

          <div className="space-y-1.5 max-h-60 overflow-y-auto">
            {conversations.length === 0 ? (
              <p className="text-[11px] text-slate-500 py-2">
                No saved conversations for {detail.investigation.id} yet.
              </p>
            ) : (
              conversations.map((c) => (
                <div
                  key={c.id}
                  className={`p-2 rounded border flex items-center justify-between gap-2 cursor-pointer ${
                    activeConvId === c.id
                      ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300'
                      : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40 text-slate-700 dark:text-slate-300'
                  }`}
                  onClick={() => selectConversation(c.id)}
                >
                  <div className="min-w-0">
                    <p className="font-medium truncate">{c.title}</p>
                    <p className="font-mono text-[10px] text-slate-500">
                      {c.explanation_mode} · {formatUtcDate(c.updated_at).slice(5, 16)}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      void removeConversation(c.id);
                    }}
                    aria-label="Delete conversation"
                    className="p-1 text-slate-400 hover:text-red-500 shrink-0"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              ))
            )}
          </div>

          {conversations.length > 0 && (
            <button
              type="button"
              onClick={clearInvestigationHistory}
              className="w-full py-1.5 rounded border border-slate-300 dark:border-slate-700 text-[11px] text-slate-600 dark:text-slate-400 hover:text-red-500"
            >
              Clear Investigation Chat History
            </button>
          )}
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-2 text-[11px]">
          <p className="font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-cyan-500" /> Active Runtime
          </p>
          <p className="font-mono text-slate-600 dark:text-slate-400">
            Provider: <span className="text-cyan-600 dark:text-cyan-400">{activeProvider?.name || 'Deterministic Fallback'}</span>
          </p>
          <p className="font-mono text-slate-600 dark:text-slate-400">
            Model: <span className="text-slate-800 dark:text-slate-200">{activeProvider?.default_model || 'rule-engine'}</span>
          </p>
          <p className="font-mono text-slate-500">
            Scope: {detail.investigation.id} ({detail.findings.length} findings)
          </p>
          {localOnlyMode && (
            <p className="text-emerald-600 dark:text-emerald-400 font-mono">
              Local-Only Mode Active
            </p>
          )}
        </div>
      </div>

      {/* Right Column: Main Chat Workspace */}
      <div className="lg:col-span-3 p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4 flex flex-col">
        {/* Top Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Bot className="w-4 h-4 text-cyan-500" />
              InboxSec AI Copilot
            </h3>
            <p className="text-xs text-slate-500">
              Your AI assistant for this email investigation.
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setExplanationMode('beginner')}
              className={`px-3 py-1 text-xs rounded font-medium ${
                explanationMode === 'beginner'
                  ? 'bg-white dark:bg-slate-800 text-cyan-700 dark:text-cyan-300'
                  : 'text-slate-500'
              }`}
            >
              Beginner Mode
            </button>
            <button
              type="button"
              onClick={() => setExplanationMode('analyst')}
              className={`px-3 py-1 text-xs rounded font-medium ${
                explanationMode === 'analyst'
                  ? 'bg-white dark:bg-slate-800 text-cyan-700 dark:text-cyan-300'
                  : 'text-slate-500'
              }`}
            >
              Analyst Mode
            </button>
          </div>
        </div>

        {/* Privacy Warning & Consent Toggle */}
        <div className="px-3.5 py-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B12] flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
            <ShieldAlert className="w-4 h-4 text-amber-500 shrink-0" />
            <span>
              {localOnlyMode
                ? 'Local-Only Mode blocks cloud AI providers. Only local Ollama or offline deterministic Q&A will run.'
                : isExternalProvider
                ? `When consented, sanitized headers, defanged URLs, and evidence summaries are sent to ${activeProvider.name}.`
                : 'Local deterministic Q&A active unless a local/consented AI provider is enabled.'}
            </span>
          </div>
          {!localOnlyMode && (
            <label className="flex items-center gap-2 font-medium text-slate-800 dark:text-slate-200 shrink-0">
              <input
                type="checkbox"
                checked={aiConsent}
                onChange={(e) => setAiConsent(e.target.checked)}
              />
              Allow External AI Copilot
            </label>
          )}
        </div>

        {/* Suggested Prompts */}
        <div className="flex flex-wrap gap-1.5">
          {DEFAULT_SUGGESTIONS.map((prompt) => (
            <button
              key={prompt}
              type="button"
              disabled={busy}
              onClick={() => submitQuestion(prompt)}
              className="px-2.5 py-1.5 text-[11px] rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors text-left"
            >
              {prompt}
            </button>
          ))}
        </div>

        {/* Messages Feed */}
        <div className="flex-1 min-h-[260px] max-h-[460px] overflow-y-auto space-y-3 pr-1">
          {messages.length === 0 && !streamingText ? (
            <div className="p-8 text-center text-xs text-slate-500 bg-slate-50 dark:bg-[#070B12] rounded border border-slate-200 dark:border-slate-800">
              Ask a question below or pick a quick forensic prompt above to investigate {detail.investigation.id}.
            </div>
          ) : (
            <>
              {messages.map((m) => (
                <div
                  key={m.id}
                  className={`p-4 rounded-lg border text-xs space-y-2.5 ${
                    m.role === 'user'
                      ? 'bg-cyan-500/5 border-cyan-500/25 ml-6'
                      : 'bg-slate-50 dark:bg-[#070B12] border-slate-200 dark:border-slate-800 mr-4'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-cyan-700 dark:text-cyan-400">
                      {m.role === 'user' ? 'Analyst Question' : `InboxSec Copilot (${m.explanation_mode})`}
                    </span>
                    <div className="flex items-center gap-2 font-mono text-[11px] text-slate-500">
                      {m.role === 'assistant' && (
                        <>
                          <span>
                            {m.mode === 'ai' ? `${m.provider} · ${m.model}` : 'deterministic'}
                            {m.latency_ms !== null ? ` · ${m.latency_ms} ms` : ''}
                          </span>
                          <button
                            type="button"
                            onClick={() => handleCopy(m)}
                            className="p-1 rounded hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-500"
                            title="Copy response"
                          >
                            {copiedId === m.id ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="text-slate-800 dark:text-slate-200 leading-relaxed whitespace-pre-wrap">{m.content}</div>

                  {m.citations && m.citations.length > 0 && (
                    <div className="pt-2 border-t border-slate-200 dark:border-slate-800/80 space-y-1.5">
                      <p className="font-mono text-[11px] text-slate-500">Evidence Citations (click to inspect):</p>
                      <div className="flex flex-wrap gap-1.5">
                        {m.citations.map((c, idx) => (
                          <button
                            key={idx}
                            type="button"
                            onClick={() => onCiteClick(c)}
                            className="px-2 py-1 rounded text-[11px] font-mono bg-white dark:bg-[#0D131F] border border-cyan-500/30 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-500/10 text-left"
                          >
                            {c.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {m.limitations && m.limitations.length > 0 && (
                    <p className="font-mono text-[11px] text-amber-600 dark:text-amber-400">
                      Note: {m.limitations.join(' · ')}
                    </p>
                  )}
                </div>
              ))}

              {streamingText && (
                <div className="p-4 rounded-lg border bg-slate-50 dark:bg-[#070B12] border-cyan-500/40 mr-4 text-xs space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-cyan-600 dark:text-cyan-400">InboxSec Copilot (streaming...)</span>
                  </div>
                  <div className="text-slate-800 dark:text-slate-200 leading-relaxed whitespace-pre-wrap">{streamingText}</div>
                </div>
              )}
              <div ref={bottomRef} />
            </>
          )}
        </div>

        {error && (
          <div className="p-3 rounded border border-red-500/40 bg-red-500/10 text-xs text-red-700 dark:text-red-300 font-mono">
            {error}
          </div>
        )}

        {/* Composer */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void submitQuestion();
          }}
          className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-200 dark:border-slate-800"
        >
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder={`Ask InboxSec AI Copilot about ${detail.investigation.id}...`}
            className="flex-1 min-w-[220px] rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3.5 py-2 text-xs text-slate-900 dark:text-slate-100"
          />
          {messages.some((m) => m.role === 'user') && (
            <button
              type="button"
              disabled={busy}
              onClick={handleRetryLastUserQuestion}
              title="Regenerate response to last question"
              className="inline-flex items-center gap-1 px-3 py-2 text-xs rounded border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40"
            >
              <RotateCcw className="w-3.5 h-3.5" /> Retry
            </button>
          )}
          <button
            type="submit"
            disabled={busy || !question.trim()}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white"
          >
            <MessageSquare className="w-3.5 h-3.5" />
            {busy ? 'Thinking...' : 'Ask Copilot'}
          </button>
        </form>
      </div>
    </div>
  );
}
