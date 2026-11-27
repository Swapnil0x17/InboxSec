import type {
  AiConversationItem,
  AiMessageItem,
  AiModelCatalogItem,
  AiPreferencesItem,
  AiProviderItem,
  AiProviderTemplate,
  AiUsageSummaryResponse,
  AnalystFeedbackItem,
  AnalystNoteItem,
  DashboardResponse,
  EvaluationReport,
  IndicatorMemoryItem,
  InvestigationDetail,
  InvestigationSummary,
  RiskAssessmentSummary,
  ToolItem,
  WhatIfDecision,
} from '../types.ts';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, init);
  const text = await resp.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!resp.ok) {
    const errObj = data as { error?: string } | null;
    throw new Error(errObj?.error || `Request failed (${resp.status})`);
  }
  return data as T;
}

export const api = {
  getDashboard: () => requestJson<DashboardResponse>('/api/dashboard'),
  listInvestigations: (limit = 100) =>
    requestJson<{ investigations: InvestigationSummary[] }>(`/api/investigations?limit=${limit}`),
  getInvestigation: (id: string) => requestJson<InvestigationDetail>(`/api/investigations/${encodeURIComponent(id)}`),
  deleteInvestigation: (id: string) =>
    requestJson<{ deleted: boolean }>(`/api/investigations/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  retryInvestigation: (id: string) =>
    requestJson<{ id: string; status: string }>(`/api/investigations/${encodeURIComponent(id)}/retry`, { method: 'POST' }),
  cancelInvestigation: (id: string) =>
    requestJson<{ id: string; status: string }>(`/api/investigations/${encodeURIComponent(id)}/cancel`, { method: 'POST' }),

  submitTextInvestigation: (payload: {
    source_type: string;
    content: string;
    filename?: string;
    ai_consent: boolean;
    external_lookup_consent: boolean;
  }) =>
    requestJson<{ id: string; status: string; duplicate_of_id: string | null }>('/api/investigations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  submitFileInvestigation: (formData: FormData) =>
    requestJson<{ id: string; status: string; duplicate_of_id: string | null }>('/api/investigations', {
      method: 'POST',
      body: formData,
    }),

  submitFeedback: (
    id: string,
    payload: {
      verdict: string;
      false_positive: boolean;
      false_negative: boolean;
      override_risk_level: string | null;
      rationale: string;
    }
  ) =>
    requestJson<{ feedback: AnalystFeedbackItem }>(`/api/investigations/${encodeURIComponent(id)}/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  addNote: (id: string, note: string, author = 'local_analyst') =>
    requestJson<{ note: AnalystNoteItem }>(`/api/investigations/${encodeURIComponent(id)}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note, author }),
    }),

  simulateWhatIf: (id: string, decisions: WhatIfDecision[]) =>
    requestJson<{
      original: RiskAssessmentSummary | null;
      simulated: RiskAssessmentSummary;
      decisions: WhatIfDecision[];
    }>(`/api/investigations/${encodeURIComponent(id)}/what-if`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decisions }),
    }),

  askAiChat: (investigationId: string, question: string, aiConsent: boolean) =>
    requestJson<{ answer: string; cited_refs: string[]; mode: 'ai' | 'deterministic' }>('/api/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ investigation_id: investigationId, question, ai_consent: aiConsent }),
    }),

  inspectUrlRedirects: (url: string, consent: boolean) =>
    requestJson<{ status: 'INSPECTED' | 'BLOCKED_SSRF' | 'UNAVAILABLE'; hops: Array<{ url: string; status: number }>; note: string }>(
      '/api/urls/inspect-redirects',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, consent }),
      }
    ),

  analyzeAdhocHeaders: (rawHeaders: string) =>
    requestJson<{ parsed_headers: Array<{ name: string; value: string }>; findings: unknown[]; hops: unknown[] }>(
      '/api/headers/analyze',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_headers: rawHeaders }),
      }
    ),

  analyzeAdhocUrl: (url: string, externalLookupConsent: boolean) =>
    requestJson<{ urls: unknown[]; findings: unknown[] }>('/api/urls/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, external_lookup_consent: externalLookupConsent }),
    }),

  analyzeAdhocAttachment: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return requestJson<{ sha256: string; analysis: unknown }>('/api/attachments/analyze', {
      method: 'POST',
      body: fd,
    });
  },

  getReportHtml: (id: string) => requestJson<{ investigation_id: string; html_preview: string }>(`/api/reports/${encodeURIComponent(id)}`),
  getGlobalGraph: () =>
    requestJson<{
      nodes: Array<{ id: string; type: string; label: string; risk_level?: string }>;
      edges: Array<{ investigation_id: string; source: string; target: string; relationship: string }>;
    }>('/api/graph'),
  getGlobalIndicatorMemory: (limit = 50) =>
    requestJson<{ indicators: IndicatorMemoryItem[] }>(`/api/memory/indicators?limit=${limit}`),
  getEvidenceCenter: () =>
    requestJson<{
      evidence: Array<{
        id: string;
        investigation_id: string;
        subject: string | null;
        evidence_type: string;
        sha256: string;
        filename: string;
        size_bytes: number;
        retention_expires_at: string;
        created_at: string;
      }>;
    }>('/api/evidence'),
  getTools: (checkHealth = false) =>
    requestJson<{ tools: ToolItem[] }>(checkHealth ? '/api/tools/health' : '/api/tools'),
  toggleTool: (toolId: string, enabled: boolean) =>
    requestJson<{ tool_id: string; enabled: boolean }>(`/api/tools/${encodeURIComponent(toolId)}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    }),
  getThreatIntelProviders: () =>
    requestJson<{
      providers: Array<{
        provider: string;
        configured: boolean;
        requiresKey: boolean;
        description: string;
        supportedTypes: string[];
      }>;
    }>('/api/threat-intel/providers'),
  runEvaluation: () => requestJson<EvaluationReport>('/api/evaluation/run', { method: 'POST' }),
  getEvaluation: () => requestJson<EvaluationReport>('/api/evaluation'),
  getSettings: () =>
    requestJson<{
      ai_config: { provider: string; model: string; ollamaBaseUrl: string; openaiBaseUrl: string };
      ai_preferences: AiPreferencesItem;
      analysis_config: {
        url_lookups_enabled: boolean;
        attachment_static_enabled: boolean;
        redirect_probe_default: boolean;
        max_findings_display: number;
      };
      retention_days: number;
      default_external_consent: boolean;
      default_ai_consent: boolean;
      encryption_configured: boolean;
      secrets_status: Record<string, boolean>;
      limits: { max_upload_mb: number; evidence_max_mb: number };
    }>('/api/settings'),
  saveSettings: (payload: Record<string, unknown>) =>
    requestJson<{ saved: boolean }>('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  testAiConnection: (aiConfig: Record<string, unknown>) =>
    requestJson<{ ok: boolean; detail: string }>('/api/settings/test-ai', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ai_config: aiConfig }),
    }),
  getHealth: () =>
    requestJson<{
      status: string;
      timestamp_utc: string;
      database: { connected: boolean; path: string };
      python_forensics: { available: boolean; command: string | null; version: string | null };
      memory_mb: number;
      node_version: string;
    }>('/api/health'),
  getNotifications: () =>
    requestJson<{
      events: Array<{ id: string; investigation_id: string; stage: string; status: string; message: string; created_at: string }>;
    }>('/api/notifications'),

  // AI Provider Management
  listAiProviders: () =>
    requestJson<{
      providers: AiProviderItem[];
      templates: AiProviderTemplate[];
      encryption_configured: boolean;
    }>('/api/ai/providers'),
  createAiProvider: (payload: Record<string, unknown>) =>
    requestJson<{ provider: AiProviderItem }>('/api/ai/providers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  updateAiProvider: (providerId: string, payload: Record<string, unknown>) =>
    requestJson<{ provider: AiProviderItem }>(`/api/ai/providers/${encodeURIComponent(providerId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteAiProvider: (providerId: string) =>
    requestJson<{ deletedProvider: boolean; clearedSecret: boolean }>(
      `/api/ai/providers/${encodeURIComponent(providerId)}`,
      { method: 'DELETE' }
    ),
  testAiProvider: (providerId: string) =>
    requestJson<{
      provider_id: string;
      ok: boolean;
      status: string;
      latencyMs: number;
      testedAt: string;
      model: string;
      detail: string;
      error: string | null;
    }>(`/api/ai/providers/${encodeURIComponent(providerId)}/test`, { method: 'POST' }),
  listProviderModels: (providerId: string, refresh = true) =>
    requestJson<{ provider_id: string; models: AiModelCatalogItem[] }>(
      `/api/ai/providers/${encodeURIComponent(providerId)}/models?refresh=${refresh}`
    ),
  listAllAiModels: (refresh = false) =>
    requestJson<{ models: AiModelCatalogItem[] }>(`/api/ai/models?refresh=${refresh}`),
  getAiPreferences: () => requestJson<{ preferences: AiPreferencesItem }>('/api/ai/preferences'),
  updateAiPreferences: (payload: Partial<AiPreferencesItem>) =>
    requestJson<{ preferences: AiPreferencesItem }>('/api/ai/preferences', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  // AI Copilot & Conversations
  getCopilotSuggestions: () => requestJson<{ suggestions: string[] }>('/api/ai/copilot/suggestions'),
  listCopilotConversations: (investigationId: string) =>
    requestJson<{ conversations: AiConversationItem[] }>(
      `/api/ai/conversations?investigation_id=${encodeURIComponent(investigationId)}`
    ),
  createCopilotConversation: (investigationId: string, title?: string, explanationMode: 'beginner' | 'analyst' = 'analyst') =>
    requestJson<{ conversation: AiConversationItem }>('/api/ai/conversations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ investigation_id: investigationId, title, explanation_mode: explanationMode }),
    }),
  getCopilotConversation: (conversationId: string) =>
    requestJson<{ conversation: AiConversationItem; messages: AiMessageItem[] }>(
      `/api/ai/conversations/${encodeURIComponent(conversationId)}`
    ),
  deleteCopilotConversation: (conversationId: string) =>
    requestJson<{ deleted: boolean }>(`/api/ai/conversations/${encodeURIComponent(conversationId)}`, {
      method: 'DELETE',
    }),
  streamCopilotChat: async (
    payload: {
      investigation_id: string;
      conversation_id?: string;
      question: string;
      explanation_mode: 'beginner' | 'analyst';
      ai_consent: boolean;
    },
    onChunk: (delta: string) => void
  ): Promise<{
    conversation: AiConversationItem;
    user_message: AiMessageItem;
    assistant_message: AiMessageItem;
  }> => {
    const resp = await fetch('/api/ai/chat/stream', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok || !resp.body) {
      const text = await resp.text();
      throw new Error(text || `Copilot request failed (${resp.status})`);
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let finalPayload: {
      conversation: AiConversationItem;
      user_message: AiMessageItem;
      assistant_message: AiMessageItem;
    } | null = null;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split('\n\n');
      buffer = parts.pop() || '';
      for (const part of parts) {
        const line = part.trim();
        if (!line.startsWith('data:')) continue;
        const jsonStr = line.replace(/^data:\s*/, '');
        const evt = JSON.parse(jsonStr) as {
          type: 'chunk' | 'done' | 'error';
          delta?: string;
          error?: string;
          conversation?: AiConversationItem;
          user_message?: AiMessageItem;
          assistant_message?: AiMessageItem;
        };
        if (evt.type === 'chunk' && evt.delta) {
          onChunk(evt.delta);
        } else if (evt.type === 'error') {
          throw new Error(evt.error || 'Copilot streaming error');
        } else if (evt.type === 'done' && evt.conversation && evt.user_message && evt.assistant_message) {
          finalPayload = {
            conversation: evt.conversation,
            user_message: evt.user_message,
            assistant_message: evt.assistant_message,
          };
        }
      }
    }

    if (!finalPayload) {
      throw new Error('Copilot stream ended without a completed response.');
    }
    return finalPayload;
  },

  // Usage & Privacy Controls
  getAiUsage: (limit = 100) => requestJson<AiUsageSummaryResponse>(`/api/ai/usage?limit=${limit}`),
  clearAiUsage: () => requestJson<{ cleared: boolean }>('/api/ai/usage', { method: 'DELETE' }),
  clearConversations: (investigationId?: string) =>
    requestJson<{ cleared: boolean }>(
      investigationId
        ? `/api/privacy/conversations?investigation_id=${encodeURIComponent(investigationId)}`
        : '/api/privacy/conversations',
      { method: 'DELETE' }
    ),
  clearAllInvestigations: () =>
    requestJson<{ cleared: boolean; deleted_count: number }>('/api/privacy/investigations', {
      method: 'DELETE',
    }),
};
