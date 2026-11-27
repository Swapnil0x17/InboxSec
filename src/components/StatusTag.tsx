import { AlertOctagon, AlertTriangle, CheckCircle2, HelpCircle, Info, ShieldAlert } from 'lucide-react';

export function RiskTag({ level }: { level: string }) {
  const upper = (level || 'UNKNOWN').toUpperCase();
  if (upper === 'CRITICAL' || upper === 'UNSUPPORTED' || upper === 'INVALID_API_KEY') {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-medium rounded border border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300 whitespace-nowrap shrink-0">
        <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
        {upper}
      </span>
    );
  }
  if (
    upper === 'HIGH' ||
    upper === 'FAIL' ||
    upper === 'FAILED' ||
    upper === 'MISALIGNED' ||
    upper === 'MALICIOUS' ||
    upper === 'CONNECTION_FAILED'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-medium rounded border border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400 whitespace-nowrap shrink-0">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        {upper}
      </span>
    );
  }
  if (
    upper === 'MEDIUM' ||
    upper === 'PARTIALLY_SUPPORTED' ||
    upper === 'REQUIRES_HUMAN_REVIEW' ||
    upper === 'SOFTFAIL' ||
    upper === 'MODEL_UNAVAILABLE' ||
    upper === 'NOT_CONFIGURED'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-medium rounded border border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300 whitespace-nowrap shrink-0">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        {upper}
      </span>
    );
  }
  if (
    upper === 'LOW' ||
    upper === 'PASS' ||
    upper === 'ALIGNED' ||
    upper === 'COMPLETED' ||
    upper === 'HEALTHY' ||
    upper === 'VERIFIED' ||
    upper === 'INSPECTED' ||
    upper === 'CONNECTED'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-medium rounded border border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 whitespace-nowrap shrink-0">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        {upper}
      </span>
    );
  }
  if (upper === 'INFORMATIONAL') {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-medium rounded border border-cyan-500/35 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 whitespace-nowrap shrink-0">
        <Info className="w-3.5 h-3.5 shrink-0" />
        INFO
      </span>
    );
  }
  if (upper === 'DEMO DATA') {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-medium rounded border border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-300 whitespace-nowrap shrink-0">
        <Info className="w-3.5 h-3.5 shrink-0" />
        DEMO DATA
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-mono font-medium rounded border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800/60 text-slate-600 dark:text-slate-300 whitespace-nowrap shrink-0">
      <HelpCircle className="w-3.5 h-3.5 shrink-0" />
      {upper}
    </span>
  );
}

export function formatUtcDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}
