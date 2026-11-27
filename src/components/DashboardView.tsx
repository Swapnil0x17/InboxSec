import { ArrowRight, FileUp, PlusCircle, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../lib/api.ts';
import type { DashboardResponse, NavSection } from '../types.ts';
import { formatUtcDate, RiskTag } from './StatusTag.tsx';

interface DashboardViewProps {
  data: DashboardResponse | null;
  loading: boolean;
  error: string | null;
  onNavigate: (section: NavSection) => void;
  onStartInvestigation: () => void;
  onSelectInvestigation: (id: string) => void;
  onPreviewDemo: () => void;
  onQuickUploadEml: (file: File) => void;
  onRefresh: () => void;
}

export function DashboardView({
  data,
  loading,
  error,
  onNavigate,
  onStartInvestigation,
  onSelectInvestigation,
  onPreviewDemo,
  onQuickUploadEml,
  onRefresh,
}: DashboardViewProps) {
  const [health, setHealth] = useState<{ status: string; database: { connected: boolean }; python_forensics: { available: boolean }; memory_mb: number } | null>(null);

  useEffect(() => {
    api.getHealth().then(setHealth).catch(() => {});
  }, []);

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {Array.from({ length: 8 }).map((_, i) => (
            <div key={i} className="h-24 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] animate-pulse" />
          ))}
        </div>
        <div className="h-64 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] animate-pulse" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 rounded-lg border border-red-500/30 bg-red-500/5 text-sm">
        <p className="font-semibold text-red-600 dark:text-red-400">Failed to load overview telemetry</p>
        <p className="mt-1 text-slate-600 dark:text-slate-400">{error}</p>
        <button
          onClick={onRefresh}
          className="mt-4 px-4 py-2 text-xs font-medium rounded-md bg-slate-900 dark:bg-slate-800 text-white hover:bg-slate-800 dark:hover:bg-slate-700 transition-colors"
        >
          Retry
        </button>
      </div>
    );
  }

  const m = data?.metrics;
  const hasInvestigations = (m?.totalEmails || 0) > 0;

  return (
    <div className="space-y-6">
      {/* Welcome / Quick Intake Banner */}
      <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-600 dark:text-cyan-400">
            <ShieldCheck className="w-4 h-4" />
            <span>InboxSec — Intelligent Email Security & Phishing Investigation Platform</span>
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Understand the Threat Behind Every Email.
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 max-w-2xl">
            Deterministic email forensics, SPF/DKIM/DMARC inspection, defanged URL intelligence, static attachment analysis, and evidence-verified AI reasoning.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <label className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap">
            <FileUp className="w-3.5 h-3.5 text-cyan-500" />
            Quick Upload .EML
            <input
              type="file"
              accept=".eml,.msg,.txt"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) onQuickUploadEml(file);
              }}
            />
          </label>
          <button
            onClick={onStartInvestigation}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 hover:bg-cyan-500 text-white transition-colors whitespace-nowrap"
          >
            <PlusCircle className="w-3.5 h-3.5" />
            Start Investigation
          </button>
        </div>
      </div>

      {!hasInvestigations ? (
        <div className="space-y-6">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              { label: 'Total Emails Analyzed', val: 0 },
              { label: 'High / Critical Risk', val: 0 },
              { label: 'Suspicious URLs', val: 0 },
              { label: 'Suspicious Attachments', val: 0 },
            ].map((k) => (
              <div key={k.label} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
                <p className="text-xs text-slate-500 dark:text-slate-400">{k.label}</p>
                <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">{k.val}</p>
              </div>
            ))}
          </div>

          <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-center space-y-4">
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">No Investigations Stored Yet</h2>
            <p className="max-w-xl mx-auto text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Operational telemetry is strictly computed from real SQLite investigation records and never fabricated. Start a new investigation with an EML file, raw email, headers, or URL—or inspect an isolated synthetic sample labeled <span className="font-mono">DEMO DATA</span>.
            </p>
            <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
              <button
                onClick={onStartInvestigation}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-md bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
              >
                <PlusCircle className="w-4 h-4" />
                Start First Investigation
              </button>
              <button
                onClick={onPreviewDemo}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium rounded-md border border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-300 hover:bg-blue-500/20 transition-colors"
              >
                Explore Sample Workspace (DEMO DATA)
              </button>
            </div>
          </div>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { label: 'Total Emails Analyzed', value: m!.totalEmails, accent: 'text-slate-900 dark:text-slate-100' },
              { label: 'High / Critical Risk', value: m!.highRisk, accent: m!.highRisk > 0 ? 'text-red-600 dark:text-red-400' : 'text-slate-900 dark:text-slate-100' },
              { label: 'Medium Risk', value: m!.mediumRisk, accent: m!.mediumRisk > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-slate-900 dark:text-slate-100' },
              { label: 'Low / Info Risk', value: m!.lowRisk, accent: 'text-emerald-600 dark:text-emerald-400' },
              { label: 'Suspicious URLs', value: m!.suspiciousUrls, accent: 'text-cyan-600 dark:text-cyan-400' },
              { label: 'Suspicious Attachments', value: m!.suspiciousAttachments, accent: 'text-cyan-600 dark:text-cyan-400' },
              { label: 'Active Investigations', value: m!.activeInvestigations, accent: 'text-blue-600 dark:text-blue-400' },
              { label: 'Completed Investigations', value: m!.completedInvestigations, accent: 'text-slate-900 dark:text-slate-100' },
            ].map((k) => (
              <div key={k.label} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
                <p className="text-xs text-slate-500 dark:text-slate-400">{k.label}</p>
                <p className={`mt-2 text-2xl font-semibold font-mono tabular-nums ${k.accent}`}>{k.value}</p>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Common Phishing Tactics */}
            <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Common Phishing Tactics</h3>
                <span className="text-[11px] text-slate-500 font-mono">Observed Categories</span>
              </div>
              {(data?.categoryDistribution || []).length === 0 ? (
                <p className="text-xs text-slate-500 py-8 text-center">No categorized findings yet.</p>
              ) : (
                <div className="space-y-3">
                  {data!.categoryDistribution.map((cat) => {
                    const maxCat = Math.max(1, ...data!.categoryDistribution.map((c) => c.count));
                    const pct = Math.round((cat.count / maxCat) * 100);
                    return (
                      <div key={cat.category} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="text-slate-700 dark:text-slate-300 truncate pr-2">{cat.category}</span>
                          <span className="font-mono tabular-nums text-slate-500">{cat.count}</span>
                        </div>
                        <div className="h-1.5 w-full rounded bg-slate-100 dark:bg-slate-800 overflow-hidden">
                          <div className="h-full bg-cyan-500 rounded" style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Most Frequent Suspicious Domains */}
            <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Frequent Suspicious Domains</h3>
                <span className="text-[11px] text-slate-500 font-mono">Observed URLs</span>
              </div>
              {(data?.topSuspiciousDomains || []).length === 0 ? (
                <p className="text-xs text-slate-500 py-8 text-center">No suspicious domains flagged yet.</p>
              ) : (
                <div className="space-y-2.5">
                  {data!.topSuspiciousDomains.map((d) => (
                    <div key={d.domain} className="flex items-center justify-between gap-2 text-xs p-2 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
                      <span className="font-mono text-slate-800 dark:text-slate-200 truncate">{d.domain}</span>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="font-mono tabular-nums text-slate-500">{d.count}x</span>
                        <RiskTag level={d.max_risk} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Activity Timeline */}
            <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Daily Investigation Volume</h3>
                <span className="text-[11px] text-slate-500 font-mono">UTC</span>
              </div>
              {(data?.activityTimeline || []).length === 0 ? (
                <p className="text-xs text-slate-500 py-8 text-center">No daily entries yet.</p>
              ) : (
                <div className="flex items-end gap-2 h-40 pt-4">
                  {data!.activityTimeline.map((day) => {
                    const maxT = Math.max(1, ...data!.activityTimeline.map((t) => t.total));
                    const totalH = Math.max(14, Math.round((day.total / maxT) * 100));
                    const highH = day.total > 0 ? Math.round((day.high_risk / day.total) * totalH) : 0;
                    return (
                      <div key={day.day} className="flex-1 flex flex-col items-center gap-1.5 min-w-0">
                        <span className="text-[11px] font-mono tabular-nums text-slate-500">{day.total}</span>
                        <div className="w-full max-w-[32px] flex flex-col justify-end h-24 bg-slate-100 dark:bg-slate-800/60 rounded overflow-hidden">
                          <div className="w-full bg-cyan-500/80" style={{ height: `${Math.max(0, totalH - highH)}%` }} />
                          {highH > 0 && <div className="w-full bg-red-500/85" style={{ height: `${highH}%` }} />}
                        </div>
                        <span className="text-[10px] font-mono tabular-nums text-slate-500 truncate w-full text-center">
                          {day.day.slice(5)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            {/* Recent High-Risk Cases / Investigations */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Recent Investigations & High-Risk Cases
                </h3>
                <button
                  onClick={() => onNavigate('investigations')}
                  className="inline-flex items-center gap-1 text-xs text-cyan-600 dark:text-cyan-400 hover:underline whitespace-nowrap"
                >
                  Open Workspace <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                      <th className="py-2.5 px-4 font-medium">ID</th>
                      <th className="py-2.5 px-4 font-medium">Subject</th>
                      <th className="py-2.5 px-4 font-medium">Risk</th>
                      <th className="py-2.5 px-4 font-medium text-right">Score</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data?.recentInvestigations || []).map((inv) => (
                      <tr
                        key={inv.id}
                        onClick={() => {
                          onSelectInvestigation(inv.id);
                          onNavigate('investigations');
                        }}
                        className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                      >
                        <td className="py-2.5 px-4 font-mono tabular-nums text-cyan-600 dark:text-cyan-400 whitespace-nowrap">{inv.id}</td>
                        <td className="py-2.5 px-4 text-slate-800 dark:text-slate-200 max-w-[220px] truncate">{inv.subject || '(No Subject)'}</td>
                        <td className="py-2.5 px-4">
                          <RiskTag level={inv.risk_level} />
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-700 dark:text-slate-300">
                          {inv.risk_score !== null ? `${inv.risk_score}/100` : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Recent Findings */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Recent Forensic Indicators</h3>
                <span className="text-xs text-slate-500 font-mono">Latest 10</span>
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800/60">
                {(data?.recentFindings || []).length === 0 ? (
                  <p className="p-6 text-xs text-slate-500 text-center">No findings recorded.</p>
                ) : (
                  data!.recentFindings.map((f) => (
                    <div
                      key={f.id}
                      onClick={() => {
                        onSelectInvestigation(f.investigation_id);
                        onNavigate('investigations');
                      }}
                      className="px-5 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors flex items-start justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">{f.title}</p>
                        <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500 font-mono">
                          <span>{f.investigation_id}</span>
                          <span>·</span>
                          <span>{f.module}</span>
                          <span>·</span>
                          <span>{formatUtcDate(f.created_at)}</span>
                        </div>
                      </div>
                      <RiskTag level={f.severity} />
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </>
      )}

      {/* Compact Runtime Health Summary */}
      {health && health.status && health.database && health.python_forensics && (
        <div className="px-5 py-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
          <div className="flex flex-wrap items-center gap-4 text-slate-600 dark:text-slate-400">
            <span>
              Runtime: <strong className="text-slate-900 dark:text-slate-100">{String(health.status).toUpperCase()}</strong>
            </span>
            <span>·</span>
            <span>SQLite: {health.database.connected ? 'CONNECTED' : 'ERROR'}</span>
            <span>·</span>
            <span>Python Forensics: {health.python_forensics.available ? 'READY' : 'UNAVAILABLE'}</span>
            <span>·</span>
            <span>RSS: {health.memory_mb} MB</span>
          </div>
          <button
            onClick={() => onNavigate('settings')}
            className="text-cyan-600 dark:text-cyan-400 hover:underline font-sans font-medium"
          >
            Manage Tools & Health →
          </button>
        </div>
      )}
    </div>
  );
}
