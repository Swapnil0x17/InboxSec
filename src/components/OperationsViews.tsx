import { BarChart3, Check, Download, RefreshCw, RotateCcw, Shield, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../lib/api.ts';
import type { EvaluationReport, InvestigationDetail, InvestigationSummary, NavSection, ToolItem } from '../types.ts';
import { AiModelPreferencesView, AiProvidersView, AiUsageView } from './AiSettingsViews.tsx';
import { formatUtcDate, RiskTag } from './StatusTag.tsx';

export function InvestigationGraphView({ detail }: { detail: InvestigationDetail | null }) {
  const [scope, setScope] = useState<'active' | 'global'>('active');
  const [globalGraph, setGlobalGraph] = useState<{
    nodes: Array<{ id: string; type: string; label: string; risk_level?: string }>;
    edges: Array<{ source: string; target: string; relationship: string }>;
  } | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  useEffect(() => {
    if (scope === 'global' || !detail) {
      api.getGlobalGraph().then(setGlobalGraph).catch(() => {});
    }
  }, [scope, detail]);

  const graph = scope === 'active' && detail ? detail.graph : globalGraph || { nodes: [], edges: [] };

  // Deterministic circular/layered layout
  const width = 880;
  const height = 460;
  const cx = width / 2;
  const cy = height / 2;

  const positioned = graph.nodes.slice(0, 36).map((n, idx, arr) => {
    if (arr.length === 1) return { ...n, x: cx, y: cy };
    const ring = n.type === 'investigation' ? 95 : 185;
    const angle = (idx / arr.length) * Math.PI * 2 - Math.PI / 2;
    return {
      ...n,
      x: cx + Math.cos(angle) * ring * 1.45,
      y: cy + Math.sin(angle) * ring,
    };
  });
  const posMap = new Map(positioned.map((n) => [n.id, n]));

  const nodeColor = (type: string, risk?: string) => {
    if (risk === 'CRITICAL' || risk === 'HIGH') return '#EF4444';
    if (risk === 'MEDIUM') return '#F59E0B';
    if (type === 'investigation') return '#06B6D4';
    if (type === 'domain' || type === 'url') return '#3B82F6';
    if (type === 'attachment') return '#A855F7';
    return '#64748B';
  };

  const selectedNode = positioned.find((n) => n.id === selectedNodeId) || null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Evidence Correlation & Campaign Graph</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Visualizes real stored relationships between investigations, senders, domains, IPs, URLs, and file hashes.
          </p>
        </div>
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <button
            onClick={() => setScope('active')}
            disabled={!detail}
            className={`px-3 py-1.5 text-xs rounded-md ${scope === 'active' && detail ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'}`}
          >
            Active Investigation
          </button>
          <button
            onClick={() => setScope('global')}
            className={`px-3 py-1.5 text-xs rounded-md ${scope === 'global' || !detail ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'}`}
          >
            All Investigations
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] p-4">
        {positioned.length === 0 ? (
          <p className="py-16 text-center text-xs text-slate-500">No entity relationships recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-[460px] bg-slate-50 dark:bg-[#070B12] rounded border border-slate-200 dark:border-slate-800">
              {graph.edges.map((e, i) => {
                const s = posMap.get(e.source);
                const t = posMap.get(e.target);
                if (!s || !t) return null;
                return (
                  <g key={i}>
                    <line x1={s.x} y1={s.y} x2={t.x} y2={t.y} stroke="rgba(100,116,139,0.45)" strokeWidth={1.2} />
                    <text
                      x={(s.x + t.x) / 2}
                      y={(s.y + t.y) / 2 - 4}
                      textAnchor="middle"
                      fill="#64748B"
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {e.relationship}
                    </text>
                  </g>
                );
              })}

              {positioned.map((n) => (
                <g key={n.id} onClick={() => setSelectedNodeId(n.id)} className="cursor-pointer">
                  <circle
                    cx={n.x}
                    cy={n.y}
                    r={n.type === 'investigation' ? 14 : 10}
                    fill={nodeColor(n.type, n.risk_level)}
                    stroke={selectedNodeId === n.id ? '#FFFFFF' : '#0F172A'}
                    strokeWidth={selectedNodeId === n.id ? 2.5 : 1.5}
                  />
                  <text
                    x={n.x}
                    y={n.y + 22}
                    textAnchor="middle"
                    fill="currentColor"
                    className="text-slate-700 dark:text-slate-300"
                    fontSize="10"
                    fontFamily="monospace"
                  >
                    {n.label.length > 26 ? n.label.slice(0, 24) + '..' : n.label}
                  </text>
                </g>
              ))}
            </svg>
          </div>
        )}

        {selectedNode && (
          <div className="mt-3 p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 text-xs font-mono flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="text-slate-500">Type: </span>
              <span className="text-cyan-600 dark:text-cyan-400">{selectedNode.type}</span>
              <span className="mx-2">·</span>
              <span className="text-slate-800 dark:text-slate-200 break-all">{selectedNode.label}</span>
            </div>
            {selectedNode.risk_level && <RiskTag level={selectedNode.risk_level} />}
          </div>
        )}
      </div>

      {/* Accessible Filterable Relationship Table Fallback */}
      {graph.edges.length > 0 && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
          <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Graph Relationships Table ({graph.edges.length} edges)
            </h4>
          </div>
          <div className="overflow-x-auto max-h-64 overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 px-4">Source</th>
                  <th className="py-2 px-4">Relationship</th>
                  <th className="py-2 px-4">Target</th>
                </tr>
              </thead>
              <tbody>
                {graph.edges.map((e, i) => (
                  <tr key={i} className="border-b border-slate-100 dark:border-slate-800/60 font-mono text-[11px]">
                    <td className="py-2 px-4 text-slate-700 dark:text-slate-300 break-all">{e.source}</td>
                    <td className="py-2 px-4 text-cyan-600 dark:text-cyan-400 whitespace-nowrap">{e.relationship}</td>
                    <td className="py-2 px-4 text-slate-700 dark:text-slate-300 break-all">{e.target}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export function EvidenceCenterView({ onSelectInvestigation, onNavigate }: { onSelectInvestigation: (id: string) => void; onNavigate: (s: NavSection) => void }) {
  const [items, setItems] = useState<Array<{ id: string; investigation_id: string; subject: string | null; evidence_type: string; sha256: string; filename: string; size_bytes: number; retention_expires_at: string; created_at: string }>>([]);

  const load = () => api.getEvidenceCenter().then((r) => setItems(r.evidence)).catch(() => {});
  useEffect(() => {
    load();
  }, []);

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
      <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Evidence Vault Inventory ({items.length})</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">Original submitted evidence and quarantined attachment hashes with UTC retention dates.</p>
        </div>
        <button onClick={load} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>
      {items.length === 0 ? (
        <p className="p-8 text-center text-xs text-slate-500">No evidence artifacts stored.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="py-2.5 px-4">Investigation</th>
                <th className="py-2.5 px-4">Type</th>
                <th className="py-2.5 px-4">Filename</th>
                <th className="py-2.5 px-4">SHA-256</th>
                <th className="py-2.5 px-4 text-right">Size</th>
                <th className="py-2.5 px-4">Retention Expires</th>
              </tr>
            </thead>
            <tbody>
              {items.map((ev) => (
                <tr key={ev.id} className="border-b border-slate-100 dark:border-slate-800/60">
                  <td
                    onClick={() => {
                      onSelectInvestigation(ev.investigation_id);
                      onNavigate('investigations');
                    }}
                    className="py-2.5 px-4 font-mono text-cyan-600 dark:text-cyan-400 cursor-pointer hover:underline whitespace-nowrap"
                  >
                    {ev.investigation_id}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 dark:text-slate-300">{ev.evidence_type}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 dark:text-slate-300 max-w-[180px] truncate">{ev.filename}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-500 max-w-[200px] truncate">{ev.sha256}</td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-600 dark:text-slate-400">
                    {ev.size_bytes.toLocaleString()} B
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">{formatUtcDate(ev.retention_expires_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function HistoryView({
  onSelectInvestigation,
  onNavigate,
  onChanged,
}: {
  onSelectInvestigation: (id: string) => void;
  onNavigate: (s: NavSection) => void;
  onChanged: () => void;
}) {
  const [list, setList] = useState<InvestigationSummary[]>([]);
  const [query, setQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<string>('ALL');

  const load = () => {
    api.listInvestigations(200).then((r) => setList(r.investigations)).catch(() => {});
  };
  useEffect(() => {
    load();
  }, []);

  const filtered = list.filter((i) => {
    const matchesQ =
      !query.trim() ||
      i.id.toLowerCase().includes(query.toLowerCase()) ||
      (i.subject || '').toLowerCase().includes(query.toLowerCase()) ||
      (i.sender_email || '').toLowerCase().includes(query.toLowerCase());
    const matchesRisk = riskFilter === 'ALL' || i.risk_level === riskFilter;
    return matchesQ && matchesRisk;
  });

  async function handleDelete(id: string) {
    await api.deleteInvestigation(id);
    load();
    onChanged();
  }

  async function handleRetry(id: string) {
    await api.retryInvestigation(id);
    setTimeout(() => {
      load();
      onChanged();
    }, 600);
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter by ID, subject, or sender..."
          className="w-72 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0D131F] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
        />
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((lvl) => (
            <button
              key={lvl}
              onClick={() => setRiskFilter(lvl)}
              className={`px-2.5 py-1 text-xs rounded ${riskFilter === lvl ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'}`}
            >
              {lvl}
            </button>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <th className="py-2.5 px-4">ID</th>
                <th className="py-2.5 px-4">Subject</th>
                <th className="py-2.5 px-4">Sender</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4">Risk</th>
                <th className="py-2.5 px-4 text-right">Score</th>
                <th className="py-2.5 px-4">Created (UTC)</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    No matching investigations found.
                  </td>
                </tr>
              ) : (
                filtered.map((inv) => (
                  <tr key={inv.id} className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td
                      onClick={() => {
                        onSelectInvestigation(inv.id);
                        onNavigate('investigations');
                      }}
                      className="py-2.5 px-4 font-mono text-cyan-600 dark:text-cyan-400 cursor-pointer hover:underline whitespace-nowrap"
                    >
                      {inv.id}
                    </td>
                    <td className="py-2.5 px-4 text-slate-900 dark:text-slate-100 max-w-[200px] truncate">{inv.subject || '(No Subject)'}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-400 max-w-[180px] truncate">{inv.sender_email || '—'}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300">{inv.status}</td>
                    <td className="py-2.5 px-4">
                      <RiskTag level={inv.risk_level} />
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-700 dark:text-slate-300">
                      {inv.risk_score !== null ? `${inv.risk_score}/100` : '—'}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">{formatUtcDate(inv.created_at)}</td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2">
                      <button
                        onClick={() => handleRetry(inv.id)}
                        title="Re-run investigation"
                        className="p-1.5 rounded hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-500 hover:text-cyan-500"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => handleDelete(inv.id)}
                        title="Delete investigation and evidence"
                        className="p-1.5 rounded hover:bg-red-500/10 text-slate-500 hover:text-red-500"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function ReportsView({ detail }: { detail: InvestigationDetail | null }) {
  const [htmlPreview, setHtmlPreview] = useState<string | null>(null);

  useEffect(() => {
    if (!detail) return;
    api.getReportHtml(detail.investigation.id).then((r) => setHtmlPreview(r.html_preview)).catch(() => {});
  }, [detail]);

  if (!detail) {
    return (
      <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-center text-xs text-slate-500">
        Select an investigation first to preview and export HTML/PDF reports.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Investigation Report — {detail.investigation.id}</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">Distinguishes confirmed technical evidence, AI hypotheses, limitations, and remediation.</p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href={`/api/reports/${encodeURIComponent(detail.investigation.id)}/download?format=html`}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" /> Download HTML
          </a>
          <a
            href={`/api/reports/${encodeURIComponent(detail.investigation.id)}/download?format=pdf`}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded bg-cyan-600 hover:bg-cyan-500 text-white whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" /> Download PDF
          </a>
        </div>
      </div>

      {htmlPreview && (
        <iframe
          title="Report Preview"
          sandbox=""
          srcDoc={htmlPreview}
          className="w-full h-[640px] rounded-lg border border-slate-200 dark:border-slate-800 bg-[#0B1120]"
        />
      )}
    </div>
  );
}

export function ToolsView() {
  const [tools, setTools] = useState<ToolItem[]>([]);
  const [checking, setChecking] = useState(false);

  const load = (health = false) => {
    setChecking(health);
    api
      .getTools(health)
      .then((r) => setTools(r.tools))
      .finally(() => setChecking(false));
  };
  useEffect(() => {
    load(false);
  }, []);

  async function toggle(toolId: string, enabled: boolean) {
    await api.toggleTool(toolId, enabled);
    load(false);
  }

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
      <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Modular Tool Registry ({tools.length})</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">Extensible forensic modules, dependencies, timeouts, and availability probes.</p>
        </div>
        <button
          onClick={() => load(true)}
          disabled={checking}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`} /> Run Live Health Probe
        </button>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <th className="py-2.5 px-4">Module</th>
              <th className="py-2.5 px-4">Category</th>
              <th className="py-2.5 px-4">Version</th>
              <th className="py-2.5 px-4">Health</th>
              <th className="py-2.5 px-4">Detail</th>
              <th className="py-2.5 px-4 text-right">Enabled</th>
            </tr>
          </thead>
          <tbody>
            {tools.map((t) => (
              <tr key={t.tool_id} className="border-b border-slate-100 dark:border-slate-800/60">
                <td className="py-3 px-4">
                  <p className="font-medium text-slate-900 dark:text-slate-100">{t.name}</p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 max-w-md">{t.description}</p>
                </td>
                <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">{t.category}</td>
                <td className="py-3 px-4 font-mono tabular-nums text-slate-500">v{t.version}</td>
                <td className="py-3 px-4">
                  <RiskTag level={t.health_status} />
                </td>
                <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400">{t.health_detail}</td>
                <td className="py-3 px-4 text-right">
                  <button
                    onClick={() => toggle(t.tool_id, !t.enabled)}
                    className={`px-3 py-1 rounded text-xs font-mono border ${
                      t.enabled
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
                        : 'border-slate-300 dark:border-slate-700 text-slate-500'
                    }`}
                  >
                    {t.enabled ? 'ENABLED' : 'DISABLED'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SettingsView({ theme, onToggleTheme }: { theme: 'dark' | 'light'; onToggleTheme: () => void }) {
  const [provider, setProvider] = useState('gemini');
  const [model, setModel] = useState('gemini-4-hydrogen');
  const [ollamaUrl, setOllamaUrl] = useState('http://localhost:11434');
  const [openaiUrl, setOpenaiUrl] = useState('');
  const [retentionDays, setRetentionDays] = useState(30);
  const [defaultExtConsent, setDefaultExtConsent] = useState(false);
  const [defaultAiConsent, setDefaultAiConsent] = useState(false);
  const [secretsStatus, setSecretsStatus] = useState<Record<string, boolean>>({});
  const [testResult, setTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    api.getSettings().then((s) => {
      setProvider(s.ai_config.provider);
      setModel(s.ai_config.model);
      setOllamaUrl(s.ai_config.ollamaBaseUrl);
      setOpenaiUrl(s.ai_config.openaiBaseUrl);
      setRetentionDays(s.retention_days);
      setDefaultExtConsent(s.default_external_consent);
      setDefaultAiConsent(s.default_ai_consent);
      setSecretsStatus(s.secrets_status);
    });
  }, []);

  async function save() {
    setSavedNotice(false);
    await api.saveSettings({
      ai_config: { provider, model, ollamaBaseUrl: ollamaUrl, openaiBaseUrl: openaiUrl },
      retention_days: retentionDays,
      default_external_consent: defaultExtConsent,
      default_ai_consent: defaultAiConsent,
    });
    setSavedNotice(true);
  }

  async function testConn() {
    setTestResult(null);
    const res = await api.testAiConnection({ provider, model, ollamaBaseUrl: ollamaUrl, openaiBaseUrl: openaiUrl });
    setTestResult(res);
  }

  return (
    <div className="max-w-4xl space-y-6">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">AI Provider Configuration</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="block text-slate-500 mb-1">Active AI Provider</label>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value)}
              className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 text-slate-900 dark:text-slate-100"
            >
              <option value="gemini">Gemini (Server-side SDK)</option>
              <option value="ollama">Ollama (Local Workstation)</option>
              <option value="openai_compatible">OpenAI-Compatible Endpoint</option>
              <option value="none">Deterministic Only (Disable AI)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-500 mb-1">Model Identifier</label>
            <input
              type="text"
              value={model}
              onChange={(e) => setModel(e.target.value)}
              className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono text-slate-900 dark:text-slate-100"
            />
          </div>
          {provider === 'ollama' && (
            <div className="md:col-span-2">
              <label className="block text-slate-500 mb-1">Ollama Base URL</label>
              <input
                type="text"
                value={ollamaUrl}
                onChange={(e) => setOllamaUrl(e.target.value)}
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
          )}
          {provider === 'openai_compatible' && (
            <div className="md:col-span-2">
              <label className="block text-slate-500 mb-1">OpenAI-Compatible Base URL</label>
              <input
                type="text"
                value={openaiUrl}
                onChange={(e) => setOpenaiUrl(e.target.value)}
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 pt-2">
          <button onClick={testConn} className="px-4 py-2 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
            Test AI Connection
          </button>
          {testResult && (
            <span className={`text-xs font-mono ${testResult.ok ? 'text-emerald-500' : 'text-amber-500'}`}>
              {testResult.detail}
            </span>
          )}
        </div>
      </div>

      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4 text-xs">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Privacy Defaults, Evidence Retention & Theme</h3>
        <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
          <input type="checkbox" checked={defaultExtConsent} onChange={(e) => setDefaultExtConsent(e.target.checked)} />
          Default to enabling external DNS & threat-intel lookups on new investigations
        </label>
        <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
          <input type="checkbox" checked={defaultAiConsent} onChange={(e) => setDefaultAiConsent(e.target.checked)} />
          Default to enabling AI threat reasoning consent on new investigations
        </label>
        <div className="flex items-center gap-4">
          <label className="text-slate-500">Evidence Retention (days):</label>
          <input
            type="number"
            min={1}
            max={3650}
            value={retentionDays}
            onChange={(e) => setRetentionDays(Number(e.target.value))}
            className="w-24 rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5 font-mono text-slate-900 dark:text-slate-100"
          />
        </div>
        <div className="flex items-center gap-4">
          <span className="text-slate-500">Interface Theme:</span>
          <button onClick={onToggleTheme} className="px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 font-mono">
            {theme === 'dark' ? 'Dark SOC Mode' : 'Light Analyst Mode'}
          </button>
        </div>
        <div className="pt-2 flex items-center gap-3">
          <button onClick={save} className="px-5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
            Save Settings
          </button>
          {savedNotice && <span className="text-emerald-500 font-mono">Settings saved to SQLite.</span>}
        </div>
      </div>

      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-2 text-xs">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Server Environment Secret Status (Read-Only)</h3>
        <p className="text-slate-500">Secrets are managed exclusively via server environment variables and never exposed to the browser.</p>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 pt-2 font-mono">
          {Object.entries(secretsStatus).map(([k, v]) => (
            <div key={k} className="px-3 py-2 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 flex justify-between">
              <span className="text-slate-500">{k}</span>
              <span className={v ? 'text-emerald-500' : 'text-slate-400'}>{v ? 'CONFIGURED' : 'NOT SET'}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function SystemHealthView() {
  const [health, setHealth] = useState<{
    status: string;
    timestamp_utc: string;
    database: { connected: boolean; path: string };
    python_forensics: { available: boolean; command: string | null; version: string | null };
    memory_mb: number;
    node_version: string;
  } | null>(null);

  const load = () => api.getHealth().then(setHealth).catch(() => {});
  useEffect(() => {
    load();
  }, []);

  if (!health) return <div className="p-6 text-xs text-slate-500">Probing system health...</div>;

  return (
    <div className="max-w-4xl space-y-4">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">InboxSec Runtime Diagnostics</h3>
          <div className="flex items-center gap-2">
            <RiskTag level={health.status} />
            <button onClick={load} className="p-1.5 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <dl className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
          <div className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
            <dt className="text-slate-500">SQLite Database</dt>
            <dd className="mt-1 text-slate-900 dark:text-slate-100">{health.database.connected ? 'CONNECTED' : 'ERROR'}</dd>
            <dd className="mt-0.5 text-[11px] text-slate-500 break-all">{health.database.path}</dd>
          </div>
          <div className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
            <dt className="text-slate-500">Python Forensics Worker</dt>
            <dd className="mt-1 text-slate-900 dark:text-slate-100">
              {health.python_forensics.available ? `${health.python_forensics.version} (${health.python_forensics.command})` : 'UNAVAILABLE'}
            </dd>
          </div>
          <div className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
            <dt className="text-slate-500">Node.js Runtime & RSS Memory</dt>
            <dd className="mt-1 text-slate-900 dark:text-slate-100">
              {health.node_version} · {health.memory_mb} MB RSS
            </dd>
          </div>
          <div className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
            <dt className="text-slate-500">Server UTC Clock</dt>
            <dd className="mt-1 text-slate-900 dark:text-slate-100">{formatUtcDate(health.timestamp_utc)}</dd>
          </div>
        </dl>
      </div>
    </div>
  );
}

export function EvaluationDashboardView() {
  const [report, setReport] = useState<EvaluationReport | null>(null);
  const [running, setRunning] = useState(false);

  const run = async () => {
    setRunning(true);
    try {
      const r = await api.runEvaluation();
      setReport(r);
    } finally {
      setRunning(false);
    }
  };

  useEffect(() => {
    api.getEvaluation().then(setReport).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-cyan-500" />
            Labeled Phishing Detection Evaluation Dashboard
          </h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Evaluates the deterministic pipeline on an isolated 10-case labeled synthetic benchmark — strictly separated from live operational metrics.
          </p>
        </div>
        <button
          onClick={run}
          disabled={running}
          className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${running ? 'animate-spin' : ''}`} />
          {running ? 'Evaluating...' : 'Re-Run Benchmark Suite'}
        </button>
      </div>

      {report && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            {[
              { label: 'Precision', val: report.metrics.precision.toFixed(3) },
              { label: 'Recall', val: report.metrics.recall.toFixed(3) },
              { label: 'F1 Score', val: report.metrics.f1.toFixed(3) },
              { label: 'False Positive Rate', val: report.metrics.fpr.toFixed(3) },
              { label: 'False Negative Rate', val: report.metrics.fnr.toFixed(3) },
            ].map((m) => (
              <div key={m.label} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
                <p className="text-xs text-slate-500">{m.label}</p>
                <p className="mt-1.5 text-2xl font-mono tabular-nums font-bold text-cyan-600 dark:text-cyan-400">{m.val}</p>
              </div>
            ))}
          </div>

          <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <h4 className="font-semibold text-slate-900 dark:text-slate-100">
                Confusion Matrix ({report.total_cases} Synthetic Cases)
              </h4>
              <div className="flex items-center gap-4 font-mono text-slate-600 dark:text-slate-300">
                <span>TP: {report.confusion_matrix.tp}</span>
                <span>FP: {report.confusion_matrix.fp}</span>
                <span>TN: {report.confusion_matrix.tn}</span>
                <span>FN: {report.confusion_matrix.fn}</span>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <th className="py-2 px-3">Case ID</th>
                    <th className="py-2 px-3">Category</th>
                    <th className="py-2 px-3">Ground Truth</th>
                    <th className="py-2 px-3">Predicted</th>
                    <th className="py-2 px-3">Risk Level</th>
                    <th className="py-2 px-3 text-right">Score</th>
                  </tr>
                </thead>
                <tbody>
                  {report.cases.map((c) => (
                    <tr key={c.id} className="border-b border-slate-100 dark:border-slate-800/60">
                      <td className="py-2 px-3 font-mono text-cyan-600 dark:text-cyan-400">{c.id}</td>
                      <td className="py-2 px-3 text-slate-800 dark:text-slate-200">{c.category}</td>
                      <td className="py-2 px-3 font-mono">{c.ground_truth}</td>
                      <td className={`py-2 px-3 font-mono ${c.correct ? 'text-emerald-500' : 'text-red-500'}`}>{c.predicted}</td>
                      <td className="py-2 px-3">
                        <RiskTag level={c.risk_level} />
                      </td>
                      <td className="py-2 px-3 font-mono tabular-nums text-right">{c.risk_score ?? '—'}/100</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export function ReportsAndEvaluationView({
  detail,
  onSelectInvestigation,
  onNavigate,
}: {
  detail: InvestigationDetail | null;
  onSelectInvestigation: (id: string) => void;
  onNavigate: (s: NavSection) => void;
}) {
  const [tab, setTab] = useState<'reports' | 'evidence' | 'evaluation'>('reports');
  return (
    <div className="space-y-5">
      <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 w-fit">
        {[
          ['reports', 'Investigation Reports (HTML / PDF)'],
          ['evidence', 'Evidence Vault Inventory'],
          ['evaluation', 'Labeled Benchmark Evaluation'],
        ].map(([id, label]) => (
          <button
            key={id}
            onClick={() => setTab(id as 'reports' | 'evidence' | 'evaluation')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md ${
              tab === id ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'reports' && <ReportsView detail={detail?.is_demo ? null : detail} />}
      {tab === 'evidence' && <EvidenceCenterView onSelectInvestigation={onSelectInvestigation} onNavigate={onNavigate} />}
      {tab === 'evaluation' && <EvaluationDashboardView />}
    </div>
  );
}

export function GeneralSettingsPanel({ theme, onToggleTheme }: { theme: 'dark' | 'light'; onToggleTheme: () => void }) {
  const [retentionDays, setRetentionDays] = useState(30);
  const [defaultExtConsent, setDefaultExtConsent] = useState(false);
  const [defaultAiConsent, setDefaultAiConsent] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    api.getSettings().then((s) => {
      setRetentionDays(s.retention_days);
      setDefaultExtConsent(s.default_external_consent);
      setDefaultAiConsent(s.default_ai_consent);
    }).catch(() => {});
  }, []);

  async function save() {
    setSavedNotice(false);
    await api.saveSettings({
      retention_days: retentionDays,
      default_external_consent: defaultExtConsent,
      default_ai_consent: defaultAiConsent,
    });
    setSavedNotice(true);
  }

  return (
    <div className="max-w-4xl p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4 text-xs">
      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">General Platform Defaults</h3>
      <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
        <input type="checkbox" checked={defaultExtConsent} onChange={(e) => setDefaultExtConsent(e.target.checked)} />
        Default to enabling external DNS & threat-intel lookups on new investigations
      </label>
      <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
        <input type="checkbox" checked={defaultAiConsent} onChange={(e) => setDefaultAiConsent(e.target.checked)} />
        Default to enabling external AI reasoning consent on new investigations
      </label>
      <div className="flex items-center gap-4">
        <label className="text-slate-500">Evidence Retention (days):</label>
        <input
          type="number"
          min={1}
          max={3650}
          value={retentionDays}
          onChange={(e) => setRetentionDays(Number(e.target.value))}
          className="w-24 rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5 font-mono text-slate-900 dark:text-slate-100"
        />
      </div>
      <div className="flex items-center gap-4">
        <span className="text-slate-500">Interface Theme:</span>
        <button type="button" onClick={onToggleTheme} className="px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 font-mono">
          {theme === 'dark' ? 'Dark SOC Mode' : 'Light Analyst Mode'}
        </button>
      </div>
      <div className="pt-2 flex items-center gap-3">
        <button type="button" onClick={save} className="inline-flex items-center gap-1.5 px-5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
          <Check className="w-3.5 h-3.5" /> Save General Settings
        </button>
        {savedNotice && <span className="text-emerald-500 font-mono">Settings saved to SQLite.</span>}
      </div>
    </div>
  );
}

export function AnalysisConfigurationPanel() {
  const [cfg, setCfg] = useState({
    url_lookups_enabled: true,
    attachment_static_enabled: true,
    redirect_probe_default: false,
    max_findings_display: 50,
  });
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api.getSettings().then((s) => {
      if (s.analysis_config) setCfg(s.analysis_config);
    }).catch(() => {});
  }, []);

  async function save() {
    setSaved(false);
    await api.saveSettings({ analysis_config: cfg });
    setSaved(true);
  }

  return (
    <div className="max-w-4xl p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4 text-xs">
      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Forensic Pipeline Analysis Configuration</h3>
      <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={cfg.url_lookups_enabled}
          onChange={(e) => setCfg({ ...cfg, url_lookups_enabled: e.target.checked })}
        />
        Enable URL extraction, lookalike checks, and optional reputation enrichment
      </label>
      <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={cfg.attachment_static_enabled}
          onChange={(e) => setCfg({ ...cfg, attachment_static_enabled: e.target.checked })}
        />
        Enable static attachment inspection (magic bytes, SHA-256, macro & archive checks — execution always disabled)
      </label>
      <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={cfg.redirect_probe_default}
          onChange={(e) => setCfg({ ...cfg, redirect_probe_default: e.target.checked })}
        />
        Default opt-in for SSRF-safe HEAD redirect inspection in URL Lab
      </label>
      <div className="flex items-center gap-4">
        <label className="text-slate-500">Maximum Findings Passed to AI Context:</label>
        <input
          type="number"
          min={10}
          max={200}
          value={cfg.max_findings_display}
          onChange={(e) => setCfg({ ...cfg, max_findings_display: Number(e.target.value) })}
          className="w-24 rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5 font-mono"
        />
      </div>
      <div className="flex items-center gap-3 pt-1">
        <button type="button" onClick={save} className="px-5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
          Save Analysis Configuration
        </button>
        {saved && <span className="text-emerald-500 font-mono">Saved to SQLite.</span>}
      </div>
    </div>
  );
}

export function ThreatIntelSettingsPanel() {
  const [providers, setProviders] = useState<Array<{ provider: string; configured: boolean; requiresKey: boolean; description: string; supportedTypes: string[] }>>([]);
  useEffect(() => {
    api.getThreatIntelProviders().then((r) => setProviders(r.providers)).catch(() => {});
  }, []);

  return (
    <div className="max-w-4xl p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4 text-xs">
      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Threat Intelligence Feeds & Reputation Adapters</h3>
      <p className="text-slate-500">
        External threat-intel lookups run only when explicitly consented on an investigation. Unavailable feeds report NOT_CHECKED honestly.
      </p>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {providers.map((p) => (
          <div key={p.provider} className="p-3.5 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-900 dark:text-slate-100">{p.provider}</span>
              <span className={`font-mono text-[11px] ${p.configured ? 'text-emerald-500' : 'text-amber-500'}`}>
                {p.configured ? 'READY' : 'KEY NOT SET'}
              </span>
            </div>
            <p className="text-slate-600 dark:text-slate-400">{p.description}</p>
            <p className="font-mono text-[11px] text-slate-500">IOCs: {p.supportedTypes.join(', ')}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

export function PrivacyAndDataPanel() {
  const [localOnly, setLocalOnly] = useState(false);
  const [defaultExtConsent, setDefaultExtConsent] = useState(false);
  const [defaultAiConsent, setDefaultAiConsent] = useState(false);
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.getAiPreferences(), api.getSettings()])
      .then(([p, s]) => {
        setLocalOnly(p.preferences.local_only_mode);
        setDefaultExtConsent(s.default_external_consent);
        setDefaultAiConsent(s.default_ai_consent);
      })
      .catch(() => {});
  }, []);

  async function savePrivacy() {
    setNotice(null);
    await Promise.all([
      api.updateAiPreferences({ local_only_mode: localOnly }),
      api.saveSettings({ default_external_consent: defaultExtConsent, default_ai_consent: defaultAiConsent }),
    ]);
    setNotice('Privacy & local-only controls updated.');
  }

  async function clearChats() {
    await api.clearConversations();
    setNotice('All AI Copilot conversation histories cleared from SQLite.');
  }

  async function clearUsage() {
    await api.clearAiUsage();
    setNotice('All AI usage telemetry logs cleared from SQLite.');
  }

  async function clearInvestigations() {
    const r = await api.clearAllInvestigations();
    setConfirmClearAll(false);
    setNotice(`Deleted ${r.deleted_count} persisted investigation(s) and evidence files.`);
  }

  return (
    <div className="max-w-4xl space-y-5 text-xs">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
          <Shield className="w-4 h-4 text-cyan-500" />
          Privacy Controls & Data Transmission Boundary
        </h3>
        <div className="p-3.5 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-1 text-slate-600 dark:text-slate-400">
          <p className="font-semibold text-slate-800 dark:text-slate-200">What Leaves Your Machine vs Stays Local:</p>
          <p>• Stays local: Raw .eml uploads, quarantine artifacts, SHA-256 hashes, SQLite database, encrypted provider secrets, and deterministic parser/URL/header checks.</p>
          <p>• Leaves only with explicit consent: Sanitized subject/body snippet, defanged URLs, headers, and indicator summaries transmitted to your selected cloud AI provider or opted-in threat-intel feed.</p>
        </div>

        <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
          <input type="checkbox" checked={localOnly} onChange={(e) => setLocalOnly(e.target.checked)} />
          <strong>Local-Only Mode:</strong> Strictly block all cloud AI API calls (only local Ollama & deterministic forensics allowed)
        </label>
        <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
          <input type="checkbox" checked={defaultAiConsent} onChange={(e) => setDefaultAiConsent(e.target.checked)} />
          Default to consenting to external AI analysis on new investigations
        </label>
        <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
          <input type="checkbox" checked={defaultExtConsent} onChange={(e) => setDefaultExtConsent(e.target.checked)} />
          Default to consenting to external DNS & Threat-Intel lookups on new investigations
        </label>

        <button type="button" onClick={savePrivacy} className="px-5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
          Save Privacy Controls
        </button>
      </div>

      <div className="p-5 rounded-lg border border-red-500/30 bg-white dark:bg-[#0D131F] space-y-3">
        <h4 className="text-sm font-semibold text-red-600 dark:text-red-400">Data Cleanup & Purge Controls</h4>
        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            onClick={clearChats}
            className="px-4 py-2 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
          >
            Clear AI Copilot Conversations
          </button>
          <button
            type="button"
            onClick={clearUsage}
            className="px-4 py-2 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
          >
            Clear AI Usage Logs
          </button>
          {!confirmClearAll ? (
            <button
              type="button"
              onClick={() => setConfirmClearAll(true)}
              className="px-4 py-2 rounded border border-red-500/40 text-red-600 dark:text-red-300 hover:bg-red-500/10 font-medium"
            >
              Delete All Stored Investigations
            </button>
          ) : (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={clearInvestigations}
                className="px-4 py-2 rounded bg-red-600 hover:bg-red-500 text-white font-semibold"
              >
                Confirm Delete All Investigations
              </button>
              <button
                type="button"
                onClick={() => setConfirmClearAll(false)}
                className="px-3 py-2 rounded border border-slate-300 dark:border-slate-700"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
        {notice && <p className="font-mono text-emerald-500 pt-1">{notice}</p>}
      </div>
    </div>
  );
}

export function ApiAndIntegrationsPanel() {
  const [secretsStatus, setSecretsStatus] = useState<Record<string, boolean>>({});
  useEffect(() => {
    api.getSettings().then((s) => setSecretsStatus(s.secrets_status)).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div className="max-w-4xl p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-2 text-xs">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Server Environment Secret Status (Read-Only)</h3>
        <p className="text-slate-500">Environment secrets are resolved strictly on the Node.js server and never transmitted to the browser.</p>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 pt-2 font-mono">
          {Object.entries(secretsStatus).map(([k, v]) => (
            <div key={k} className="px-3 py-2 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 flex justify-between">
              <span className="text-slate-500 truncate mr-2">{k}</span>
              <span className={v ? 'text-emerald-500' : 'text-slate-400'}>{v ? 'CONFIGURED' : 'NOT SET'}</span>
            </div>
          ))}
        </div>
      </div>
      <ToolsView />
    </div>
  );
}

export function SettingsAndSystemView({
  theme,
  onToggleTheme,
}: {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}) {
  const [tab, setTab] = useState<
    | 'ai-providers'
    | 'ai-models'
    | 'ai-usage'
    | 'general'
    | 'analysis'
    | 'threat-intel'
    | 'privacy'
    | 'integrations'
    | 'health'
  >('ai-providers');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        {[
          ['general', 'General'],
          ['ai-providers', 'AI Providers'],
          ['ai-models', 'AI Model Preferences'],
          ['ai-usage', 'AI Usage'],
          ['analysis', 'Analysis Configuration'],
          ['threat-intel', 'Threat Intelligence'],
          ['privacy', 'Privacy & Data'],
          ['integrations', 'API & Integrations'],
          ['health', 'System Health'],
        ].map(([id, label]) => (
          <button
            key={id}
            onClick={() => setTab(id as typeof tab)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
              tab === id ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300 shadow-sm' : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'general' && <GeneralSettingsPanel theme={theme} onToggleTheme={onToggleTheme} />}
      {tab === 'ai-providers' && <AiProvidersView />}
      {tab === 'ai-models' && <AiModelPreferencesView />}
      {tab === 'ai-usage' && <AiUsageView />}
      {tab === 'analysis' && <AnalysisConfigurationPanel />}
      {tab === 'threat-intel' && <ThreatIntelSettingsPanel />}
      {tab === 'privacy' && <PrivacyAndDataPanel />}
      {tab === 'integrations' && <ApiAndIntegrationsPanel />}
      {tab === 'health' && <SystemHealthView />}
    </div>
  );
}


