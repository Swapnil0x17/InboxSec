import { FileUp, Search, ShieldAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../lib/api.ts';
import type { AttachmentItem, InvestigationDetail, UrlItem } from '../types.ts';
import { EmptyInvestigationPrompt } from './ForensicsViews.tsx';
import { formatUtcDate, RiskTag } from './StatusTag.tsx';

export function UrlIntelligenceView({ detail, onGoNew }: { detail: InvestigationDetail | null; onGoNew: () => void }) {
  const [adhocUrl, setAdhocUrl] = useState('');
  const [adhocConsent, setAdhocConsent] = useState(false);
  const [adhocUrls, setAdhocUrls] = useState<UrlItem[] | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function runAdhocUrl() {
    setErr(null);
    try {
      const res = await api.analyzeAdhocUrl(adhocUrl, adhocConsent);
      setAdhocUrls(res.urls as UrlItem[]);
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  const urlsToShow = adhocUrls || detail?.urls || [];

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Standalone URL Intelligence Probe</h3>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          URLs are normalized, defanged, and inspected statically without opening them in your browser.
        </p>
        <div className="flex flex-wrap gap-3 items-center">
          <input
            type="text"
            value={adhocUrl}
            onChange={(e) => setAdhocUrl(e.target.value)}
            placeholder="https://paypa1-verify-account.example/login"
            className="flex-1 min-w-[260px] rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
          />
          <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input type="checkbox" checked={adhocConsent} onChange={(e) => setAdhocConsent(e.target.checked)} />
            External reputation lookup
          </label>
          <button
            onClick={runAdhocUrl}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded bg-cyan-600 hover:bg-cyan-500 text-white whitespace-nowrap"
          >
            <Search className="w-3.5 h-3.5" /> Inspect URL
          </button>
          {adhocUrls && (
            <button
              onClick={() => setAdhocUrls(null)}
              className="px-3 py-2 text-xs rounded border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300"
            >
              Show Active Investigation URLs
            </button>
          )}
        </div>
        {err && <p className="text-xs text-red-500">{err}</p>}
      </div>

      {!adhocUrls && !detail ? (
        <EmptyInvestigationPrompt onGoNew={onGoNew} />
      ) : (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Extracted URLs ({urlsToShow.length}) — Safely Defanged
            </h3>
            <span className="text-xs font-mono text-slate-500">Non-clickable forensic view</span>
          </div>
          {urlsToShow.length === 0 ? (
            <p className="p-6 text-xs text-slate-500 text-center">No URLs extracted from this evidence.</p>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {urlsToShow.map((u) => (
                <div key={u.id} className="p-5 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400 break-all select-all">{u.defanged_url}</p>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        <span>Domain: {u.domain}</span>
                        <span>·</span>
                        <span>HTTPS: {u.uses_https ? 'Yes' : 'No'}</span>
                        {u.display_text && (
                          <>
                            <span>·</span>
                            <span>Display Text: "{u.display_text}"</span>
                          </>
                        )}
                        {u.lookalike_target && (
                          <>
                            <span>·</span>
                            <span className="text-red-500">Lookalike Target: {u.lookalike_target}</span>
                          </>
                        )}
                      </div>
                    </div>
                    <RiskTag level={u.risk_level} />
                  </div>

                  {u.evidence.length > 0 && (
                    <ul className="list-disc pl-5 text-xs text-slate-700 dark:text-slate-300 space-y-1">
                      {u.evidence.map((ev, idx) => (
                        <li key={idx}>{ev}</li>
                      ))}
                    </ul>
                  )}

                  {u.reputation.length > 0 && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      {u.reputation.map((r, i) => (
                        <div key={i} className="px-3 py-2 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 text-[11px] font-mono flex justify-between gap-2">
                          <span className="text-slate-700 dark:text-slate-300">{r.provider}</span>
                          <span className="text-slate-500 dark:text-slate-400 truncate">{r.verdict}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  <p className="text-[11px] text-slate-500 dark:text-slate-400">{u.limitations.join(' ')}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function AttachmentLabView({ detail, onGoNew }: { detail: InvestigationDetail | null; onGoNew: () => void }) {
  const [adhocAtt, setAdhocAtt] = useState<AttachmentItem | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function handleAdhocUpload(file: File | undefined) {
    if (!file) return;
    setErr(null);
    try {
      const res = await api.analyzeAdhocAttachment(file);
      const item = res.analysis as AttachmentItem;
      item.id = 'adhoc';
      item.scanner_status = 'Static inspection complete (execution disabled)';
      item.risk_level = (item.macro_indicators?.length || 0) > 0 || (item.static_indicators?.length || 0) > 0 ? 'HIGH' : 'INFORMATIONAL';
      setAdhocAtt(item);
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  const items = adhocAtt ? [adhocAtt] : detail?.attachments || [];

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Attachment Static Inspection Lab</h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Executes zero code/macros. Inspects magic bytes, SHA-256, PDF triggers, OOXML macro streams, and traversal-safe ZIP entries.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <label className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded bg-cyan-600 hover:bg-cyan-500 text-white cursor-pointer whitespace-nowrap">
            <FileUp className="w-3.5 h-3.5" /> Inspect Sample File
            <input type="file" className="hidden" onChange={(e) => handleAdhocUpload(e.target.files?.[0])} />
          </label>
          {adhocAtt && (
            <button
              onClick={() => setAdhocAtt(null)}
              className="px-3 py-2 text-xs rounded border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {err && <p className="text-xs text-red-500">{err}</p>}

      {!adhocAtt && !detail ? (
        <EmptyInvestigationPrompt onGoNew={onGoNew} />
      ) : items.length === 0 ? (
        <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-center text-xs text-slate-500">
          No attachments were present in this email.
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((a) => (
            <div key={a.id} className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h4 className="text-sm font-mono font-semibold text-slate-900 dark:text-slate-100">{a.safe_filename}</h4>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
                    <span>Detected: {a.detected_type}</span>
                    <span>·</span>
                    <span>Declared MIME: {a.declared_mime}</span>
                    <span>·</span>
                    <span>{a.size_bytes.toLocaleString()} B</span>
                  </div>
                </div>
                <RiskTag level={a.risk_level} />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono bg-slate-50 dark:bg-[#070B12] p-3 rounded border border-slate-200 dark:border-slate-800">
                <div className="break-all">
                  <span className="text-slate-500">SHA-256: </span>
                  <span className="text-slate-800 dark:text-slate-200">{a.sha256}</span>
                </div>
                <div className="break-all">
                  <span className="text-slate-500">Magic Hex: </span>
                  <span className="text-slate-800 dark:text-slate-200">{a.magic_bytes_hex || '—'}</span>
                </div>
                <div className="md:col-span-2">
                  <span className="text-slate-500">Scanner Status: </span>
                  <span className="text-slate-700 dark:text-slate-300">{a.scanner_status}</span>
                </div>
              </div>

              {(a.macro_indicators.length > 0 || a.static_indicators.length > 0) && (
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-amber-600 dark:text-amber-300">Static Indicators</p>
                  <ul className="list-disc pl-5 text-xs text-slate-700 dark:text-slate-300 space-y-1">
                    {[...a.macro_indicators, ...a.static_indicators].map((ind, idx) => (
                      <li key={idx}>{ind}</li>
                    ))}
                  </ul>
                </div>
              )}

              {a.archive_entries.length > 0 && (
                <div>
                  <p className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2">
                    Archive Inventory ({a.archive_entries.length} entries)
                  </p>
                  <div className="max-h-44 overflow-y-auto rounded border border-slate-200 dark:border-slate-800 text-xs font-mono">
                    {a.archive_entries.map((entry, idx) => (
                      <div key={idx} className="px-3 py-1.5 border-b border-slate-100 dark:border-slate-800/60 flex justify-between gap-2">
                        <span className={entry.suspicious_extension ? 'text-red-500' : 'text-slate-700 dark:text-slate-300'}>
                          {entry.name}
                        </span>
                        <span className="text-slate-500 tabular-nums">{entry.size} B</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <p className="text-[11px] text-slate-500 dark:text-slate-400">{a.limitations.join(' ')}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function AiThreatAnalysisView({ detail, onGoNew }: { detail: InvestigationDetail | null; onGoNew: () => void }) {
  if (!detail) return <EmptyInvestigationPrompt onGoNew={onGoNew} />;
  const { aiAnalysis, findings } = detail;

  if (!aiAnalysis) {
    return (
      <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-center text-xs text-slate-500">
        AI analysis has not completed for this investigation yet.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {aiAnalysis.prompt_injection_detected && (
        <div className="p-4 rounded-lg border border-red-500/40 bg-red-500/10 flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 text-red-500 shrink-0 mt-0.5" />
          <div className="text-xs space-y-1">
            <p className="font-semibold text-red-600 dark:text-red-300">Prompt Injection Attempt Detected in Untrusted Email</p>
            <p className="text-slate-700 dark:text-slate-300">{aiAnalysis.prompt_injection_evidence.join(' | ')}</p>
          </div>
        </div>
      )}

      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
              Provider: {aiAnalysis.provider} · Model: {aiAnalysis.model} · Status: {aiAnalysis.status}
            </p>
            <h3 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
              AI Classification Hypothesis: {aiAnalysis.classification}
            </h3>
          </div>
          <RiskTag level={aiAnalysis.status === 'COMPLETED' ? 'INFORMATIONAL' : aiAnalysis.status} />
        </div>

        <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">{aiAnalysis.contextual_explanation}</p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
          <div className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
            <p className="font-semibold text-slate-900 dark:text-slate-100">
              Social Engineering Indicators ({aiAnalysis.social_engineering.tactics_detected.length})
            </p>
            <p className="text-slate-500">Urgency Level: {aiAnalysis.social_engineering.urgency_level}</p>
            {aiAnalysis.social_engineering.tactics_detected.length === 0 ? (
              <p className="text-slate-500">No social engineering tactics flagged.</p>
            ) : (
              <ul className="list-disc pl-4 space-y-1 text-slate-700 dark:text-slate-300">
                {aiAnalysis.social_engineering.tactics_detected.map((t, i) => (
                  <li key={i}>{t}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
            <p className="font-semibold text-slate-900 dark:text-slate-100">Brand Impersonation Assessment</p>
            <p className="text-slate-700 dark:text-slate-300">
              Suspected Brand: {aiAnalysis.brand_impersonation.suspected_brand || 'None confirmed'}
            </p>
            <p className="text-slate-500">
              Verified by Evidence: {aiAnalysis.brand_impersonation.confirmed ? 'Yes' : 'No'}
            </p>
            {aiAnalysis.brand_impersonation.supporting_evidence.length > 0 && (
              <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-400">
                {aiAnalysis.brand_impersonation.supporting_evidence.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Verification Agent Audit</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Cross-checks AI claims against deterministic SPF/DKIM/DMARC, URL, and header evidence.
          </p>
          <div className="space-y-2 text-xs">
            {aiAnalysis.verified_claims.map((c, i) => (
              <div key={i} className="p-2.5 rounded border border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300">
                Verified Hypothesis: {c}
              </div>
            ))}
            {aiAnalysis.rejected_claims.map((rc, i) => (
              <div key={i} className="p-2.5 rounded border border-amber-500/30 bg-amber-500/5 text-amber-700 dark:text-amber-300">
                <p className="font-semibold">Rejected / Downgraded: {rc.claim}</p>
                <p className="mt-0.5 text-[11px]">{rc.reason}</p>
              </div>
            ))}
            {aiAnalysis.verified_claims.length === 0 && aiAnalysis.rejected_claims.length === 0 && (
              <p className="text-slate-500">No separate AI claims required verification adjustment.</p>
            )}
          </div>
        </div>

        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Evidence Gaps & Next Analyst Steps</h3>
          <div className="space-y-3 text-xs">
            <div>
              <p className="font-medium text-slate-700 dark:text-slate-300 mb-1">Missing Evidence ({findings.length} total findings)</p>
              <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-400">
                {(aiAnalysis.missing_evidence.length > 0 ? aiAnalysis.missing_evidence : ['None flagged']).map((m, i) => (
                  <li key={i}>{m}</li>
                ))}
              </ul>
            </div>
            <div>
              <p className="font-medium text-slate-700 dark:text-slate-300 mb-1">Recommended Checks</p>
              <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-400">
                {(aiAnalysis.recommended_checks.length > 0 ? aiAnalysis.recommended_checks : ['Review deterministic header and URL evidence']).map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ThreatIntelView({
  detail,
  onSelectInvestigation,
  onNavigate,
}: {
  detail: InvestigationDetail | null;
  onSelectInvestigation?: (id: string) => void;
  onNavigate?: (s: 'overview' | 'investigations' | 'threat-intel' | 'reports' | 'settings') => void;
}) {
  const [providers, setProviders] = useState<Array<{ provider: string; configured: boolean; requiresKey: boolean; description: string; supportedTypes: string[] }>>([]);
  const [memoryItems, setMemoryItems] = useState<
    Array<{ indicator: string; indicator_type: string; observation_count: number; first_observed: string; last_observed: string; related_investigation_ids: string[] }>
  >([]);

  useEffect(() => {
    api.getThreatIntelProviders().then((r) => setProviders(r.providers)).catch(() => {});
    api.getGlobalIndicatorMemory(50).then((r) => setMemoryItems(r.indicators)).catch(() => {});
  }, [detail]);

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">Threat Intelligence Connectors</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {providers.map((p) => (
            <div key={p.provider} className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">{p.provider}</span>
                <RiskTag level={p.configured ? 'HEALTHY' : 'UNCONFIGURED'} />
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400">{p.description}</p>
              <p className="text-[11px] font-mono text-slate-500">Indicators: {p.supportedTypes.join(', ')}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Global Investigation Memory */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Investigation Memory — Observed Domains, Senders, IPs & File Hashes ({memoryItems.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Tracks indicator recurrence across stored SQLite investigations without fabricating external reputation.
            </p>
          </div>
        </div>
        {memoryItems.length === 0 ? (
          <p className="p-6 text-xs text-slate-500 text-center">No indicators stored in Investigation Memory yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2.5 px-4">Indicator</th>
                  <th className="py-2.5 px-4">Type</th>
                  <th className="py-2.5 px-4 text-right">Cases Observed</th>
                  <th className="py-2.5 px-4">Last Observed (UTC)</th>
                  <th className="py-2.5 px-4">Related Investigations</th>
                </tr>
              </thead>
              <tbody>
                {memoryItems.map((m) => (
                  <tr key={`${m.indicator_type}-${m.indicator}`} className="border-b border-slate-100 dark:border-slate-800/60">
                    <td className="py-2.5 px-4 font-mono text-slate-900 dark:text-slate-100 max-w-[260px] truncate">{m.indicator}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-500">{m.indicator_type}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right font-semibold text-cyan-600 dark:text-cyan-400">
                      {m.observation_count}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">{formatUtcDate(m.last_observed)}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] space-x-2">
                      {m.related_investigation_ids.map((id) => (
                        <button
                          key={id}
                          onClick={() => {
                            onSelectInvestigation?.(id);
                            onNavigate?.('investigations');
                          }}
                          className="text-cyan-600 dark:text-cyan-400 hover:underline"
                        >
                          {id}
                        </button>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Active Investigation Threat Intelligence Lookups {detail ? `(${detail.investigation.id})` : ''}
          </h3>
        </div>
        {!detail || detail.threatIntel.length === 0 ? (
          <p className="p-6 text-xs text-slate-500 text-center">
            No threat intelligence lookups recorded for the active investigation.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2.5 px-4">Provider</th>
                  <th className="py-2.5 px-4">Indicator</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Summary</th>
                  <th className="py-2.5 px-4">Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {detail.threatIntel.map((ti) => (
                  <tr key={ti.id} className="border-b border-slate-100 dark:border-slate-800/60">
                    <td className="py-2.5 px-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">{ti.provider}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 dark:text-slate-300 max-w-[220px] truncate">{ti.indicator}</td>
                    <td className="py-2.5 px-4">
                      <RiskTag level={ti.verdict === 'MALICIOUS' ? 'MALICIOUS' : ti.status} />
                    </td>
                    <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400">{ti.summary}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">{formatUtcDate(ti.checked_at)}</td>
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
