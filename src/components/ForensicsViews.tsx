import { useState } from 'react';
import { api } from '../lib/api.ts';
import type { InvestigationDetail } from '../types.ts';
import { RiskTag } from './StatusTag.tsx';

export function EmptyInvestigationPrompt({ onGoNew }: { onGoNew: () => void }) {
  return (
    <div className="p-10 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-center">
      <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">No Active Investigation Selected</p>
      <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
        Select an investigation from Investigation History or submit new email evidence.
      </p>
      <button
        onClick={onGoNew}
        className="mt-4 px-4 py-2 text-xs font-medium rounded bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
      >
        New Investigation
      </button>
    </div>
  );
}

export function EmailForensicsView({ detail, onGoNew }: { detail: InvestigationDetail | null; onGoNew: () => void }) {
  const [bodyTab, setBodyTab] = useState<'plain' | 'html_safe' | 'mime'>('plain');
  if (!detail) return <EmptyInvestigationPrompt onGoNew={onGoNew} />;
  const { investigation, email, riskAssessment } = detail;

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
              <span>{investigation.id}</span>
              <span>·</span>
              <span>{investigation.source_type}</span>
              <span>·</span>
              <span>SHA-256: {investigation.evidence_sha256.slice(0, 16)}...</span>
            </div>
            <h2 className="mt-1.5 text-lg font-semibold text-slate-900 dark:text-slate-100">
              {investigation.subject || '(No Subject)'}
            </h2>
          </div>
          <div className="flex items-center gap-3">
            <RiskTag level={investigation.risk_level} />
            <span className="text-sm font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-200">
              {investigation.risk_score !== null ? `${investigation.risk_score}/100` : 'N/A'}
            </span>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              Confidence: {investigation.confidence}
            </span>
          </div>
        </div>

        {riskAssessment && (
          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300 space-y-2">
            <p>{riskAssessment.rationale}</p>
            {riskAssessment.score_breakdown.length > 0 && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1">
                {riskAssessment.score_breakdown.map((b, idx) => (
                  <div key={idx} className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800">
                    <span className="truncate pr-2">{b.factor}</span>
                    <span className="font-mono tabular-nums text-cyan-600 dark:text-cyan-400 shrink-0">
                      {b.deduplicated ? '0 (dedup)' : `+${b.points}`}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">Envelope & Addressing</h3>
          <dl className="space-y-2 text-xs">
            {[
              ['From', email?.from_addr],
              ['Reply-To', email?.reply_to],
              ['Return-Path', email?.return_path],
              ['To', email?.to_addrs?.join(', ')],
              ['CC', email?.cc_addrs?.join(', ')],
              ['Date', email?.date_header],
              ['Message-ID', email?.message_id],
              ['X-Originating-IP', email?.x_originating_ip],
            ].map(([k, v]) => (
              <div key={String(k)} className="flex flex-col sm:flex-row sm:justify-between gap-1 border-b border-slate-100 dark:border-slate-800/60 pb-1.5">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">{k}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 break-all sm:text-right">{v || '—'}</dd>
              </div>
            ))}
          </dl>
        </div>

        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">Inline Images, Nested Emails & Warnings</h3>
          <div className="space-y-3 text-xs">
            <div>
              <p className="text-slate-500 dark:text-slate-400 mb-1">Parse Warnings ({email?.parse_warnings?.length || 0})</p>
              {(email?.parse_warnings || []).length === 0 ? (
                <p className="text-slate-400">No MIME or HTML structure warnings.</p>
              ) : (
                <ul className="list-disc pl-4 space-y-1 text-amber-600 dark:text-amber-300">
                  {email!.parse_warnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <p className="text-slate-500 dark:text-slate-400 mb-1">Inline Images ({email?.inline_images?.length || 0})</p>
              {(email?.inline_images || []).map((img, i) => (
                <p key={i} className="font-mono text-slate-700 dark:text-slate-300">
                  {img.filename} · {img.mime_type} · {img.size_bytes} B
                </p>
              ))}
            </div>
            <div>
              <p className="text-slate-500 dark:text-slate-400 mb-1">Nested Emails ({email?.nested_emails?.length || 0})</p>
              {(email?.nested_emails || []).map((n, i) => (
                <p key={i} className="font-mono text-slate-700 dark:text-slate-300">
                  {n.subject || '(No Subject)'} · {n.from_addr || 'unknown'}
                </p>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Extracted Content & MIME Structure</h3>
          <div className="flex items-center gap-1 p-1 rounded bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            {[
              ['plain', 'Plain Text'],
              ['html_safe', 'Sanitized HTML Source'],
              ['mime', 'MIME Tree'],
            ].map(([id, label]) => (
              <button
                key={id}
                onClick={() => setBodyTab(id as 'plain' | 'html_safe' | 'mime')}
                className={`px-2.5 py-1 text-xs rounded transition-colors whitespace-nowrap ${
                  bodyTab === id ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <pre className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-800 dark:text-slate-200 overflow-x-auto max-h-96 whitespace-pre-wrap break-words">
          {bodyTab === 'plain' && (email?.body_text || '(No plain-text body extracted)')}
          {bodyTab === 'html_safe' && (email?.body_html_sanitized || '(No HTML body present)')}
          {bodyTab === 'mime' && JSON.stringify(email?.mime_structure || {}, null, 2)}
        </pre>
      </div>
    </div>
  );
}

export function HeaderAnalysisView({ detail, onGoNew }: { detail: InvestigationDetail | null; onGoNew: () => void }) {
  const [viewMode, setViewMode] = useState<'structured' | 'raw' | 'adhoc'>('structured');
  const [adhocInput, setAdhocInput] = useState('');
  const [adhocResult, setAdhocResult] = useState<{ parsed_headers: Array<{ name: string; value: string }>; findings: Array<{ title: string; severity: string; description: string }> } | null>(null);
  const [adhocErr, setAdhocErr] = useState<string | null>(null);

  async function runAdhoc() {
    setAdhocErr(null);
    try {
      const res = await api.analyzeAdhocHeaders(adhocInput);
      setAdhocResult(res as typeof adhocResult);
    } catch (e) {
      setAdhocErr((e as Error).message);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          {[
            ['structured', 'Structured Discrepancies & Hops'],
            ['raw', 'Raw Header Viewer'],
            ['adhoc', 'Ad-Hoc Header Inspector'],
          ].map(([id, label]) => (
            <button
              key={id}
              onClick={() => setViewMode(id as 'structured' | 'raw' | 'adhoc')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                viewMode === id ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {viewMode === 'adhoc' ? (
        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Quick Standalone Header Check</h3>
          <textarea
            rows={8}
            value={adhocInput}
            onChange={(e) => setAdhocInput(e.target.value)}
            placeholder="Paste raw email headers here for immediate deterministic check..."
            className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] p-3 text-xs font-mono text-slate-900 dark:text-slate-100"
          />
          {adhocErr && <p className="text-xs text-red-500">{adhocErr}</p>}
          <button
            onClick={runAdhoc}
            className="px-4 py-2 text-xs font-medium rounded bg-cyan-600 hover:bg-cyan-500 text-white"
          >
            Analyze Headers
          </button>
          {adhocResult && (
            <div className="space-y-3 pt-2">
              <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Findings ({adhocResult.findings.length}) · Parsed Headers ({adhocResult.parsed_headers.length})
              </p>
              {adhocResult.findings.map((f, i) => (
                <div key={i} className="p-3 rounded border border-slate-200 dark:border-slate-800 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">{f.title}</span>
                    <RiskTag level={f.severity} />
                  </div>
                  <p className="text-slate-600 dark:text-slate-400">{f.description}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : !detail ? (
        <EmptyInvestigationPrompt onGoNew={onGoNew} />
      ) : viewMode === 'raw' ? (
        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">Raw Email Headers</h3>
          <pre className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap">
            {detail.email?.raw_headers || '(No raw headers present)'}
          </pre>
        </div>
      ) : (
        <div className="space-y-6">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Header Forensics Findings</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <th className="py-2.5 px-4">Indicator</th>
                    <th className="py-2.5 px-4">Observed</th>
                    <th className="py-2.5 px-4">Expected / Comparison</th>
                    <th className="py-2.5 px-4">Severity</th>
                    <th className="py-2.5 px-4">Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.findings.filter((f) => f.module === 'header_forensics').length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500">
                        No header mismatches or routing anomalies detected.
                      </td>
                    </tr>
                  ) : (
                    detail.findings
                      .filter((f) => f.module === 'header_forensics')
                      .map((f) => (
                        <tr key={f.id} className="border-b border-slate-100 dark:border-slate-800/60">
                          <td className="py-3 px-4">
                            <p className="font-medium text-slate-900 dark:text-slate-100">{f.title}</p>
                            <p className="mt-1 text-slate-500 dark:text-slate-400 max-w-md">{f.description}</p>
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300 max-w-[200px] break-all">
                            {f.observed_value || '—'}
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-500 dark:text-slate-400 max-w-[200px] break-all">
                            {f.expected_value || '—'}
                          </td>
                          <td className="py-3 px-4">
                            <RiskTag level={f.severity} />
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300">{f.confidence}</td>
                        </tr>
                      ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F]">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
              Received Routing Chain ({detail.email?.received_headers?.length || 0} hops)
            </h3>
            {(detail.email?.received_headers || []).length === 0 ? (
              <p className="text-xs text-slate-500">No Received headers present.</p>
            ) : (
              <div className="space-y-2">
                {detail.email!.received_headers.map((hop, idx) => (
                  <div key={idx} className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 text-xs font-mono">
                    <span className="text-cyan-600 dark:text-cyan-400 mr-2">Hop #{idx + 1}</span>
                    <span className="text-slate-700 dark:text-slate-300 break-all">{hop}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function AuthenticationView({ detail, onGoNew }: { detail: InvestigationDetail | null; onGoNew: () => void }) {
  if (!detail) return <EmptyInvestigationPrompt onGoNew={onGoNew} />;
  const { authResults } = detail;

  return (
    <div className="space-y-6">
      <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-xs text-slate-600 dark:text-slate-300">
        InboxSec strictly separates receiving server <span className="font-mono">Authentication-Results</span> from DNS policy records. Missing header results are recorded as <span className="font-mono">NOT_AVAILABLE</span> and never converted into <span className="font-mono">FAIL</span>.
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {authResults.map((ar) => (
          <div key={ar.id} className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">{ar.protocol}</h3>
                <RiskTag level={ar.header_status} />
              </div>

              <dl className="space-y-1.5 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Alignment</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200">{ar.alignment_status}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">DNS Lookup</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200">{ar.dns_lookup_status}</dd>
                </div>
                {ar.signing_domain && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Domain</dt>
                    <dd className="font-mono text-slate-800 dark:text-slate-200 truncate">{ar.signing_domain}</dd>
                  </div>
                )}
                {ar.selector && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Selector</dt>
                    <dd className="font-mono text-slate-800 dark:text-slate-200">{ar.selector}</dd>
                  </div>
                )}
                {ar.policy_mode && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Policy</dt>
                    <dd className="font-mono text-cyan-600 dark:text-cyan-400">{ar.policy_mode}</dd>
                  </div>
                )}
              </dl>

              <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">{ar.explanation}</p>

              {ar.dns_record && (
                <div className="p-2.5 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-400 break-all">
                  {ar.dns_record}
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-slate-100 dark:border-slate-800/80 text-[11px] text-slate-500 dark:text-slate-400 space-y-1">
              {ar.limitations.map((lim, i) => (
                <p key={i}>Note: {lim}</p>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
