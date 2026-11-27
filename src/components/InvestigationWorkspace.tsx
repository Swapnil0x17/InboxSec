import {
  Bot,
  ExternalLink,
  GraduationCap,
  MessageSquare,
  PlusCircle,
  RefreshCw,
  SlidersHorizontal,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../lib/api.ts';
import type {
  CopilotCitationItem,
  InvestigationDetail,
  NavSection,
  RiskAssessmentSummary,
  WhatIfDecision,
  WorkspaceTab,
} from '../types.ts';
import { AiCopilotPanel } from './AiCopilotPanel.tsx';
import { AuthenticationView, EmailForensicsView, HeaderAnalysisView } from './ForensicsViews.tsx';
import { AttachmentLabView, UrlIntelligenceView } from './IntelligenceViews.tsx';
import { NewInvestigationView } from './NewInvestigationView.tsx';
import { HistoryView, InvestigationGraphView, ReportsView } from './OperationsViews.tsx';
import { formatUtcDate, RiskTag } from './StatusTag.tsx';

interface InvestigationWorkspaceProps {
  detail: InvestigationDetail | null;
  subMode: 'workspace' | 'new' | 'history';
  onChangeSubMode: (mode: 'workspace' | 'new' | 'history') => void;
  onSelectInvestigation: (id: string) => void;
  onInvestigationCreated: (id: string) => void;
  onChanged: () => void;
  onNavigate: (section: NavSection) => void;
}

const WORKSPACE_TABS: Array<{ id: WorkspaceTab; label: string }> = [
  { id: 'summary', label: 'Summary & Threat Story' },
  { id: 'ask-ai', label: 'AI Copilot' },
  { id: 'forensics', label: 'Forensics & Auth' },
  { id: 'urls-attachments', label: 'URL & Attachment Lab' },
  { id: 'verification-awareness', label: 'Verification & Awareness' },
  { id: 'graph', label: 'Evidence Graph' },
  { id: 'what-if-feedback', label: 'What-If & Feedback' },
  { id: 'report', label: 'Report' },
];

const AWARENESS_CARDS: Array<{
  tactic: string;
  whyItWorks: string;
  redFlags: string[];
  syntheticExample: string;
  action: string;
}> = [
  {
    tactic: 'Urgency & Fear / Threats',
    whyItWorks: 'Countdown deadlines and threats of account lock trigger panic so victims skip normal verification.',
    redFlags: ['"Within 2 hours" or "Final Notice" deadlines', 'Threats of suspension or legal penalty', 'Generic greetings ("Dear Customer")'],
    syntheticExample: 'SYNTHETIC EXAMPLE: "Your mailbox expires in 45 minutes — re-verify credentials immediately."',
    action: 'Never act under artificial email urgency. Open a separate bookmark or official app to check account status.',
  },
  {
    tactic: 'Credential Requests & Deceptive Links',
    whyItWorks: 'Attackers disguise lookalike domains (e.g. paypa1.com) or raw IPs behind trusted brand names in hyperlink text.',
    redFlags: ['Anchor text shows one domain while href goes elsewhere', 'Homoglyph substitutions (1 vs l, 0 vs o, rn vs m)', 'Direct IP URLs or unencrypted http:// login links'],
    syntheticExample: 'SYNTHETIC EXAMPLE: Visible text "https://www.paypal.com/signin" pointing to "hxxp://198[.]51[.]100[.]77/login".',
    action: 'Hover or inspect defanged URLs carefully before visiting; never enter passwords or OTPs from email links.',
  },
  {
    tactic: 'Authority Impersonation / Business Email Compromise (BEC)',
    whyItWorks: 'Impersonating a CEO, CFO, or vendor exploits workplace hierarchy and requests secrecy.',
    redFlags: ['Free webmail or mismatched Reply-To address', '"Confidential board meeting / do not call"', 'Last-minute wire transfer or ACH bank detail updates'],
    syntheticExample: 'SYNTHETIC EXAMPLE: "Are you at your desk? Process an urgent wire for Invoice #8841 today."',
    action: 'Verify any financial or bank-detail change verbally using an independently known phone number.',
  },
];

export function InvestigationWorkspace({
  detail,
  subMode,
  onChangeSubMode,
  onSelectInvestigation,
  onInvestigationCreated,
  onChanged,
  onNavigate,
}: InvestigationWorkspaceProps) {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('summary');
  const [awarenessMode, setAwarenessMode] = useState(true);
  const [highlightedFindingId, setHighlightedFindingId] = useState<string | null>(null);

  // Safe Redirect Inspector state
  const [redirectConsent, setRedirectConsent] = useState(false);
  const [redirectResults, setRedirectResults] = useState<Record<string, { status: string; hops: Array<{ url: string; status: number }>; note: string }>>({});
  const [redirectBusyId, setRedirectBusyId] = useState<string | null>(null);

  // What-If Simulator state
  const [whatIfMap, setWhatIfMap] = useState<Record<string, 'ACCEPTED' | 'REJECTED' | 'UNCERTAIN'>>({});
  const [simulatedRisk, setSimulatedRisk] = useState<RiskAssessmentSummary | null>(null);
  const [whatIfBusy, setWhatIfBusy] = useState(false);

  // Feedback & Notes state
  const [fbVerdict, setFbVerdict] = useState('Confirmed Phishing');
  const [fbFalsePos, setFbFalsePos] = useState(false);
  const [fbFalseNeg, setFbFalseNeg] = useState(false);
  const [fbOverride, setFbOverride] = useState<string>('');
  const [fbRationale, setFbRationale] = useState('');
  const [fbSaved, setFbSaved] = useState<string | null>(null);

  const [noteInput, setNoteInput] = useState('');
  const [noteSaved, setNoteSaved] = useState<string | null>(null);

  // Forensics sub-tab
  const [forensicSub, setForensicSub] = useState<'overview' | 'headers' | 'auth'>('overview');
  // URL / Att sub-tab
  const [labSub, setLabSub] = useState<'urls' | 'attachments'>('urls');

  useEffect(() => {
    setHighlightedFindingId(null);
    setRedirectResults({});
    setSimulatedRisk(null);
    setFbSaved(null);
    setNoteSaved(null);
    if (detail) {
      const init: Record<string, 'ACCEPTED' | 'REJECTED' | 'UNCERTAIN'> = {};
      for (const f of detail.findings) {
        init[f.id] = f.verification_status === 'REJECTED' ? 'REJECTED' : 'ACCEPTED';
      }
      for (const w of detail.whatIfDecisions || []) {
        init[w.finding_id] = w.state;
      }
      setWhatIfMap(init);
    }
  }, [detail]);

  function handleCitationClick(citation: CopilotCitationItem) {
    const cat = (citation.category || '').toLowerCase();
    const ref = (citation.evidence_ref || '').toLowerCase();
    if (cat.includes('url') || ref.includes('hxxp')) {
      setLabSub('urls');
      setActiveTab('urls-attachments');
      return;
    }
    if (cat.includes('attach') || cat.includes('file') || cat.includes('macro')) {
      setLabSub('attachments');
      setActiveTab('urls-attachments');
      return;
    }
    if (cat.includes('auth') || ref.includes('spf') || ref.includes('dkim') || ref.includes('dmarc')) {
      setForensicSub('auth');
      setActiveTab('forensics');
      return;
    }
    if (citation.finding_id) {
      setHighlightedFindingId(citation.finding_id);
      setActiveTab('summary');
      return;
    }
    setActiveTab('summary');
  }

  async function inspectRedirects(urlId: string, originalUrl: string) {
    if (!redirectConsent) return;
    setRedirectBusyId(urlId);
    try {
      const res = await api.inspectUrlRedirects(originalUrl, true);
      setRedirectResults((prev) => ({ ...prev, [urlId]: res }));
    } catch (e) {
      setRedirectResults((prev) => ({
        ...prev,
        [urlId]: { status: 'UNAVAILABLE', hops: [], note: (e as Error).message },
      }));
    } finally {
      setRedirectBusyId(null);
    }
  }

  async function runWhatIfSimulation() {
    if (!detail || detail.is_demo) return;
    setWhatIfBusy(true);
    try {
      const decisions: WhatIfDecision[] = detail.findings.map((f) => ({
        finding_id: f.id,
        state: whatIfMap[f.id] || 'ACCEPTED',
      }));
      const res = await api.simulateWhatIf(detail.investigation.id, decisions);
      setSimulatedRisk(res.simulated);
    } finally {
      setWhatIfBusy(false);
    }
  }

  async function saveFeedback(e: React.FormEvent) {
    e.preventDefault();
    if (!detail || detail.is_demo) return;
    setFbSaved(null);
    await api.submitFeedback(detail.investigation.id, {
      verdict: fbVerdict,
      false_positive: fbFalsePos,
      false_negative: fbFalseNeg,
      override_risk_level: fbOverride || null,
      rationale: fbRationale,
    });
    setFbSaved('Feedback recorded in SQLite audit trail.');
    onSelectInvestigation(detail.investigation.id);
  }

  async function saveNote(e: React.FormEvent) {
    e.preventDefault();
    if (!detail || detail.is_demo || !noteInput.trim()) return;
    setNoteSaved(null);
    await api.addNote(detail.investigation.id, noteInput.trim());
    setNoteInput('');
    setNoteSaved('Analyst note saved.');
    onSelectInvestigation(detail.investigation.id);
  }

  return (
    <div className="space-y-5">
      {/* Top Workspace Mode Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <button
            onClick={() => onChangeSubMode('workspace')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              subMode === 'workspace' ? 'bg-white dark:bg-slate-800 text-cyan-700 dark:text-cyan-300 shadow-sm' : 'text-slate-500'
            }`}
          >
            Investigation Workspace
          </button>
          <button
            onClick={() => onChangeSubMode('history')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              subMode === 'history' ? 'bg-white dark:bg-slate-800 text-cyan-700 dark:text-cyan-300 shadow-sm' : 'text-slate-500'
            }`}
          >
            Investigation History
          </button>
          <button
            onClick={() => onChangeSubMode('new')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              subMode === 'new' ? 'bg-white dark:bg-slate-800 text-cyan-700 dark:text-cyan-300 shadow-sm' : 'text-slate-500'
            }`}
          >
            <PlusCircle className="w-3.5 h-3.5" />
            New Investigation
          </button>
        </div>

        {detail && subMode === 'workspace' && (
          <div className="flex flex-wrap items-center gap-2.5 text-xs font-mono">
            {detail.is_demo && <RiskTag level="DEMO DATA" />}
            <span className="text-cyan-600 dark:text-cyan-400 font-semibold">{detail.investigation.id}</span>
            <span className="text-slate-400">·</span>
            <RiskTag level={detail.investigation.risk_level} />
            <span className="tabular-nums text-slate-700 dark:text-slate-200 font-semibold">
              {detail.investigation.risk_score !== null ? `${detail.investigation.risk_score}/100` : 'N/A'}
            </span>
            <span className="text-slate-400">·</span>
            <span className="text-slate-500">Confidence: {detail.investigation.confidence}</span>
          </div>
        )}
      </div>

      {subMode === 'new' && (
        <NewInvestigationView
          onInvestigationCreated={(id) => {
            onInvestigationCreated(id);
          }}
          onNavigate={() => onChangeSubMode('workspace')}
        />
      )}

      {subMode === 'history' && (
        <HistoryView
          onSelectInvestigation={(id) => {
            onSelectInvestigation(id);
            onChangeSubMode('workspace');
          }}
          onNavigate={onNavigate}
          onChanged={onChanged}
        />
      )}

      {subMode === 'workspace' && !detail && (
        <div className="p-10 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-center space-y-3">
          <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">No Investigation Selected</p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Submit new email evidence or choose an investigation from Investigation History.
          </p>
          <div className="flex justify-center gap-2 pt-2">
            <button
              onClick={() => onChangeSubMode('new')}
              className="px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 text-white"
            >
              Submit Evidence
            </button>
            <button
              onClick={() => onChangeSubMode('history')}
              className="px-4 py-2 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300"
            >
              View History
            </button>
          </div>
        </div>
      )}

      {subMode === 'workspace' && detail && (
        <div className="space-y-5">
          {detail.is_demo && (
            <div className="px-4 py-2.5 rounded-lg border border-blue-500/40 bg-blue-500/10 text-xs text-blue-700 dark:text-blue-300 flex flex-wrap items-center justify-between gap-2">
              <span>
                <strong>DEMO DATA</strong> — You are viewing an isolated synthetic sample for exploration. It is excluded from SQLite operational metrics.
              </span>
              <button
                onClick={() => onChangeSubMode('new')}
                className="px-3 py-1 rounded bg-blue-600 hover:bg-blue-500 text-white font-medium"
              >
                Analyze Real Email →
              </button>
            </div>
          )}

          {/* Investigation Tabs */}
          <div className="flex flex-wrap gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            {WORKSPACE_TABS.map((t) => (
              <button
                key={t.id}
                onClick={() => setActiveTab(t.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  activeTab === t.id
                    ? 'bg-white dark:bg-slate-800 text-cyan-700 dark:text-cyan-300 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {/* TAB 1: SUMMARY & THREAT STORY */}
          {activeTab === 'summary' && (
            <div className="space-y-5">
              {/* Investigation Memory Alert */}
              {detail.indicatorMemory && detail.indicatorMemory.some((m) => m.observation_count > 1) && (
                <div className="p-4 rounded-lg border border-amber-500/40 bg-amber-500/10 space-y-2">
                  <p className="text-xs font-semibold text-amber-700 dark:text-amber-300">
                    Investigation Memory Match — Recurring Indicators Observed Across Multiple Investigations
                  </p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                    {detail.indicatorMemory
                      .filter((m) => m.observation_count > 1)
                      .map((m) => (
                        <div key={`${m.indicator_type}-${m.indicator}`} className="px-3 py-2 rounded bg-white/60 dark:bg-[#070B12] border border-amber-500/30 font-mono flex justify-between gap-2">
                          <span className="truncate">{m.indicator} ({m.indicator_type})</span>
                          <span className="text-amber-700 dark:text-amber-300 shrink-0">
                            Observed {m.observation_count}x
                          </span>
                        </div>
                      ))}
                  </div>
                </div>
              )}

              {/* Threat Story Card */}
              <div className="p-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500">
                      <span>{detail.investigation.source_type}</span>
                      <span>·</span>
                      <span>From: {detail.email?.from_addr || detail.investigation.sender_email || 'Unknown'}</span>
                      <span>·</span>
                      <span>{formatUtcDate(detail.investigation.created_at)}</span>
                    </div>
                    <h2 className="mt-1.5 text-lg font-semibold text-slate-900 dark:text-slate-100">
                      {detail.investigation.subject || '(No Subject)'}
                    </h2>
                  </div>
                  <div className="text-right space-y-1">
                    <div className="flex items-center justify-end gap-2">
                      <RiskTag level={detail.investigation.risk_level} />
                      <span className="text-xl font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                        {detail.investigation.risk_score ?? 'N/A'}/100
                      </span>
                    </div>
                    <p className="text-[11px] font-mono text-slate-500">
                      Evidence Confidence: {detail.investigation.confidence}
                    </p>
                  </div>
                </div>

                {detail.aiAnalysis && (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold text-cyan-600 dark:text-cyan-400">
                        Explainable Threat Story ({detail.aiAnalysis.classification})
                      </h3>
                      <span className="text-[11px] font-mono text-slate-500">
                        {detail.aiAnalysis.provider} · {detail.aiAnalysis.status}
                      </span>
                    </div>
                    <p className="text-sm text-slate-800 dark:text-slate-200 leading-relaxed">
                      {detail.aiAnalysis.summary || detail.aiAnalysis.contextual_explanation}
                    </p>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs pt-1">
                      <div className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
                        <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">Suspected Intent</p>
                        <p className="text-slate-600 dark:text-slate-400">
                          {(detail.aiAnalysis.intent || []).join(', ') || 'No malicious intent confirmed'}
                        </p>
                      </div>
                      <div className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
                        <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">Social-Engineering Tactics</p>
                        <p className="text-slate-600 dark:text-slate-400">
                          {(detail.aiAnalysis.social_engineering_tactics || detail.aiAnalysis.social_engineering?.tactics_detected || []).join(', ') || 'None detected'}
                        </p>
                      </div>
                      <div className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
                        <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">Recommended Next Action</p>
                        <p className="text-slate-600 dark:text-slate-400">
                          {(detail.aiAnalysis.recommended_actions || detail.aiAnalysis.recommended_checks || [])[0] || 'Verify sender independently.'}
                        </p>
                      </div>
                    </div>
                  </div>
                )}

                {detail.riskAssessment && (
                  <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                    <p className="font-semibold text-slate-900 dark:text-slate-100">Explainable Risk Score Breakdown</p>
                    <p className="text-slate-600 dark:text-slate-400">{detail.riskAssessment.rationale}</p>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      {detail.riskAssessment.score_breakdown.map((b, i) => (
                        <div key={i} className="px-3 py-2 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                          <span className="truncate text-slate-700 dark:text-slate-300">{b.factor}</span>
                          <span className="font-mono tabular-nums text-cyan-600 dark:text-cyan-400 shrink-0">
                            {b.deduplicated ? '0 (dedup)' : `+${b.points}`}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Confirmed vs AI Findings List */}
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Correlated Indicators & Evidence References ({detail.findings.length})
                  </h3>
                  <span className="text-xs font-mono text-slate-500">Confirmed Facts vs AI Hypotheses</span>
                </div>
                <div className="divide-y divide-slate-100 dark:divide-slate-800/60">
                  {detail.findings.length === 0 ? (
                    <p className="p-6 text-xs text-slate-500 text-center">No suspicious indicators detected across the analyzed evidence.</p>
                  ) : (
                    detail.findings.map((f) => (
                      <div
                        key={f.id}
                        className={`p-4 flex flex-col md:flex-row md:items-start justify-between gap-3 text-xs ${
                          highlightedFindingId === f.id ? 'bg-cyan-500/10 ring-1 ring-inset ring-cyan-500/50' : ''
                        }`}
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-semibold text-slate-900 dark:text-slate-100">{f.title}</span>
                            <span className="font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                              {f.is_ai_generated ? 'AI Hypothesis' : 'Deterministic'}
                            </span>
                            <span className="font-mono text-[11px] text-slate-500">· {f.verification_status}</span>
                          </div>
                          <p className="text-slate-600 dark:text-slate-400">{f.description}</p>
                          <p className="font-mono text-[11px] text-slate-500">Evidence Ref: {f.evidence_ref}</p>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="font-mono tabular-nums text-slate-500">+{f.score_impact}</span>
                          <RiskTag level={f.severity} />
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: INBOXSEC AI COPILOT */}
          {activeTab === 'ask-ai' && (
            <AiCopilotPanel detail={detail} onCiteClick={handleCitationClick} />
          )}

          {/* TAB 3: FORENSICS & AUTH */}
          {activeTab === 'forensics' && (
            <div className="space-y-4">
              <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 w-fit">
                {[
                  ['overview', 'MIME, Body & Addressing'],
                  ['headers', 'Header Forensics & Routing Hops'],
                  ['auth', 'SPF / DKIM / DMARC'],
                ].map(([id, label]) => (
                  <button
                    key={id}
                    onClick={() => setForensicSub(id as 'overview' | 'headers' | 'auth')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md ${
                      forensicSub === id ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              {forensicSub === 'overview' && <EmailForensicsView detail={detail} onGoNew={() => onChangeSubMode('new')} />}
              {forensicSub === 'headers' && <HeaderAnalysisView detail={detail} onGoNew={() => onChangeSubMode('new')} />}
              {forensicSub === 'auth' && <AuthenticationView detail={detail} onGoNew={() => onChangeSubMode('new')} />}
            </div>
          )}

          {/* TAB 4: URL & ATTACHMENT LAB */}
          {activeTab === 'urls-attachments' && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                  <button
                    onClick={() => setLabSub('urls')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md ${
                      labSub === 'urls' ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'
                    }`}
                  >
                    URL Intelligence ({detail.urls.length})
                  </button>
                  <button
                    onClick={() => setLabSub('attachments')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md ${
                      labSub === 'attachments' ? 'bg-white dark:bg-slate-800 text-cyan-600 dark:text-cyan-300' : 'text-slate-500'
                    }`}
                  >
                    Attachment Lab ({detail.attachments.length})
                  </button>
                </div>

                {labSub === 'urls' && detail.urls.length > 0 && (
                  <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                    <input type="checkbox" checked={redirectConsent} onChange={(e) => setRedirectConsent(e.target.checked)} />
                    Enable SSRF-safe HEAD redirect inspection (no scripts/cookies, private IPs blocked)
                  </label>
                )}
              </div>

              {labSub === 'urls' && (
                <>
                  {detail.urls.length > 0 && (
                    <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3">
                      <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        Isolated Redirect Chain Inspector (Opt-In Only)
                      </h4>
                      <div className="space-y-2">
                        {detail.urls.map((u) => {
                          const res = redirectResults[u.id];
                          return (
                            <div key={u.id} className="p-3 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono text-cyan-600 dark:text-cyan-400 break-all">{u.defanged_url}</span>
                                <button
                                  type="button"
                                  disabled={!redirectConsent || redirectBusyId === u.id}
                                  onClick={() => inspectRedirects(u.id, u.original_url)}
                                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-200 dark:hover:bg-slate-800 disabled:opacity-40 whitespace-nowrap"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  {redirectBusyId === u.id ? 'Probing...' : 'Inspect Redirects Safely'}
                                </button>
                              </div>
                              {res && (
                                <div className="font-mono text-[11px] text-slate-600 dark:text-slate-400 space-y-1">
                                  <div>Status: {res.status} — {res.note}</div>
                                  {res.hops.map((h, i) => (
                                    <div key={i}>Hop #{i + 1}: [{h.status}] {h.url}</div>
                                  ))}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                  <UrlIntelligenceView detail={detail} onGoNew={() => onChangeSubMode('new')} />
                </>
              )}

              {labSub === 'attachments' && <AttachmentLabView detail={detail} onGoNew={() => onChangeSubMode('new')} />}
            </div>
          )}

          {/* TAB 5: AI VERIFICATION & SECURITY AWARENESS */}
          {activeTab === 'verification-awareness' && (
            <div className="space-y-6">
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      AI Verification Agent Audit
                    </h3>
                    <p className="text-xs text-slate-500">
                      Every AI conclusion is cross-checked against deterministic evidence: VERIFIED, PARTIALLY_SUPPORTED, UNSUPPORTED, or REQUIRES_HUMAN_REVIEW.
                    </p>
                  </div>
                </div>
                {(detail.aiAnalysis?.verifications || []).length === 0 ? (
                  <p className="p-6 text-xs text-slate-500 text-center">No separate AI verification records logged.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                          <th className="py-2.5 px-4">Claim</th>
                          <th className="py-2.5 px-4">Verdict</th>
                          <th className="py-2.5 px-4">Verification Rationale</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.aiAnalysis!.verifications!.map((v) => (
                          <tr key={v.id} className="border-b border-slate-100 dark:border-slate-800/60">
                            <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100">{v.claim}</td>
                            <td className="py-3 px-4">
                              <RiskTag level={v.verdict} />
                            </td>
                            <td className="py-3 px-4 text-slate-600 dark:text-slate-400">
                              <p>{v.reason}</p>
                              {v.supporting_refs.length > 0 && (
                                <p className="mt-1 font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                                  Refs: {v.supporting_refs.join(', ')}
                                </p>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Security Awareness Mode */}
              <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
                  <div className="flex items-center gap-2">
                    <GraduationCap className="w-4 h-4 text-cyan-500" />
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        Security Awareness Mode (Beginner Training)
                      </h3>
                      <p className="text-xs text-slate-500">
                        Explains why phishing tactics work, red flags observed in this category, and safe synthetic examples.
                      </p>
                    </div>
                  </div>
                  <button
                    onClick={() => setAwarenessMode((v) => !v)}
                    className="px-3 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 font-mono"
                  >
                    {awarenessMode ? 'Hide Training Cards' : 'Show Training Cards'}
                  </button>
                </div>

                {awarenessMode && (
                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                    {AWARENESS_CARDS.map((card) => (
                      <div key={card.tactic} className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
                        <p className="font-semibold text-cyan-600 dark:text-cyan-400">{card.tactic}</p>
                        <p className="text-slate-700 dark:text-slate-300">{card.whyItWorks}</p>
                        <div>
                          <p className="font-medium text-slate-900 dark:text-slate-100 mb-1">Red Flags to Spot:</p>
                          <ul className="list-disc pl-4 space-y-0.5 text-slate-600 dark:text-slate-400">
                            {card.redFlags.map((rf) => (
                              <li key={rf}>{rf}</li>
                            ))}
                          </ul>
                        </div>
                        <p className="p-2 rounded bg-white dark:bg-[#0D131F] border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-amber-600 dark:text-amber-300">
                          {card.syntheticExample}
                        </p>
                        <p className="text-emerald-700 dark:text-emerald-300 font-medium">
                          Safe Action: {card.action}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 6: EVIDENCE GRAPH */}
          {activeTab === 'graph' && <InvestigationGraphView detail={detail} />}

          {/* TAB 7: WHAT-IF SIMULATOR & ANALYST FEEDBACK */}
          {activeTab === 'what-if-feedback' && (
            <div className="space-y-6">
              {/* What-If Simulator */}
              <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
                  <div className="flex items-center gap-2">
                    <SlidersHorizontal className="w-4 h-4 text-cyan-500" />
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        What-If Analyst Simulator
                      </h3>
                      <p className="text-xs text-slate-500">
                        Mark individual findings as Accepted, Rejected, or Uncertain to preview simulated score impact without altering the original investigation score.
                      </p>
                    </div>
                  </div>
                  {!detail.is_demo && (
                    <button
                      onClick={runWhatIfSimulation}
                      disabled={whatIfBusy}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      {whatIfBusy ? 'Simulating...' : 'Compute Simulated Score'}
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  <div className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800 flex items-center justify-between">
                    <div>
                      <p className="text-slate-500">Original Pipeline Score</p>
                      <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                        {detail.riskAssessment?.risk_score ?? 'N/A'}/100
                      </p>
                    </div>
                    <RiskTag level={detail.riskAssessment?.risk_level || detail.investigation.risk_level} />
                  </div>
                  <div className="p-4 rounded bg-slate-50 dark:bg-[#070B12] border border-cyan-500/30 flex items-center justify-between">
                    <div>
                      <p className="text-cyan-600 dark:text-cyan-400">Simulated What-If Score</p>
                      <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                        {simulatedRisk ? `${simulatedRisk.risk_score ?? 'N/A'}/100` : 'Run simulation'}
                      </p>
                    </div>
                    {simulatedRisk && <RiskTag level={simulatedRisk.risk_level} />}
                  </div>
                </div>

                {detail.findings.length > 0 && (
                  <div className="divide-y divide-slate-100 dark:divide-slate-800/60 border border-slate-200 dark:border-slate-800 rounded">
                    {detail.findings.map((f) => {
                      const state = whatIfMap[f.id] || 'ACCEPTED';
                      return (
                        <div key={f.id} className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                          <div className="min-w-0">
                            <p className="font-medium text-slate-900 dark:text-slate-100">{f.title}</p>
                            <p className="font-mono text-[11px] text-slate-500">Impact: +{f.score_impact} · {f.module}</p>
                          </div>
                          <div className="flex items-center gap-1">
                            {(['ACCEPTED', 'UNCERTAIN', 'REJECTED'] as const).map((st) => (
                              <button
                                key={st}
                                type="button"
                                onClick={() => setWhatIfMap((prev) => ({ ...prev, [f.id]: st }))}
                                className={`px-2.5 py-1 rounded font-mono text-[11px] border ${
                                  state === st
                                    ? st === 'ACCEPTED'
                                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
                                      : st === 'UNCERTAIN'
                                      ? 'border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-300'
                                      : 'border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-300'
                                    : 'border-slate-300 dark:border-slate-700 text-slate-500'
                                }`}
                              >
                                {st}
                              </button>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Analyst Feedback + Notes */}
              {!detail.is_demo && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <form onSubmit={saveFeedback} className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3 text-xs">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Analyst Verdict & Override</h3>
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label className="block text-slate-500 mb-1">Confirmed Verdict</label>
                        <select
                          value={fbVerdict}
                          onChange={(e) => setFbVerdict(e.target.value)}
                          className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5"
                        >
                          <option value="Confirmed Phishing">Confirmed Phishing</option>
                          <option value="Confirmed BEC / Fraud">Confirmed BEC / Fraud</option>
                          <option value="Spam / Unwanted">Spam / Unwanted</option>
                          <option value="Legitimate / Benign">Legitimate / Benign</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-slate-500 mb-1">Risk Level Override</label>
                        <select
                          value={fbOverride}
                          onChange={(e) => setFbOverride(e.target.value)}
                          className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] px-2.5 py-1.5"
                        >
                          <option value="">Keep Pipeline Risk Level</option>
                          <option value="CRITICAL">CRITICAL</option>
                          <option value="HIGH">HIGH</option>
                          <option value="MEDIUM">MEDIUM</option>
                          <option value="LOW">LOW</option>
                          <option value="INFORMATIONAL">INFORMATIONAL</option>
                        </select>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-4">
                      <label className="flex items-center gap-1.5">
                        <input type="checkbox" checked={fbFalsePos} onChange={(e) => setFbFalsePos(e.target.checked)} />
                        Mark False Positive
                      </label>
                      <label className="flex items-center gap-1.5">
                        <input type="checkbox" checked={fbFalseNeg} onChange={(e) => setFbFalseNeg(e.target.checked)} />
                        Mark False Negative
                      </label>
                    </div>
                    <textarea
                      rows={3}
                      value={fbRationale}
                      onChange={(e) => setFbRationale(e.target.value)}
                      placeholder="Analyst rationale for verdict or risk override..."
                      className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] p-2.5"
                    />
                    <div className="flex items-center justify-between">
                      <button type="submit" className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
                        Save Feedback
                      </button>
                      {fbSaved && <span className="text-emerald-500 font-mono">{fbSaved}</span>}
                    </div>
                    {detail.feedback.length > 0 && (
                      <div className="pt-2 space-y-1 border-t border-slate-200 dark:border-slate-800">
                        {detail.feedback.map((fb) => (
                          <div key={fb.id} className="text-[11px] font-mono text-slate-500">
                            [{formatUtcDate(fb.created_at)}] {fb.verdict} {fb.override_risk_level ? `→ ${fb.override_risk_level}` : ''} — {fb.rationale}
                          </div>
                        ))}
                      </div>
                    )}
                  </form>

                  <form onSubmit={saveNote} className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] space-y-3 text-xs">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Investigation Analyst Notes</h3>
                    <textarea
                      rows={4}
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Record triage notes, escalation ticket IDs, or containment actions..."
                      className="w-full rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#070B12] p-2.5"
                    />
                    <div className="flex items-center justify-between">
                      <button type="submit" className="px-4 py-2 rounded bg-slate-900 dark:bg-slate-800 hover:bg-slate-700 text-white font-semibold">
                        Add Note
                      </button>
                      {noteSaved && <span className="text-emerald-500 font-mono">{noteSaved}</span>}
                    </div>
                    <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800 max-h-48 overflow-y-auto">
                      {detail.notes.length === 0 ? (
                        <p className="text-slate-500">No notes added yet.</p>
                      ) : (
                        detail.notes.map((n) => (
                          <div key={n.id} className="p-2.5 rounded bg-slate-50 dark:bg-[#070B12] border border-slate-200 dark:border-slate-800">
                            <p className="text-[11px] font-mono text-slate-500">{n.author} · {formatUtcDate(n.created_at)}</p>
                            <p className="mt-1 text-slate-800 dark:text-slate-200">{n.note}</p>
                          </div>
                        ))
                      )}
                    </div>
                  </form>
                </div>
              )}
            </div>
          )}

          {/* TAB 8: REPORT */}
          {activeTab === 'report' && (
            detail.is_demo ? (
              <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] text-center text-xs text-slate-500">
                HTML/PDF report generation runs on persisted SQLite investigations. Submit a real email to export HTML and PDF reports.
              </div>
            ) : (
              <ReportsView detail={detail} />
            )
          )}
        </div>
      )}
    </div>
  );
}
