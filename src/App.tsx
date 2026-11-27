import {
  Bell,
  FileSearch,
  FileText,
  Globe,
  LayoutDashboard,
  Menu,
  Moon,
  PlusCircle,
  Settings,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { DashboardView } from './components/DashboardView.tsx';
import { ThreatIntelView } from './components/IntelligenceViews.tsx';
import { InvestigationWorkspace } from './components/InvestigationWorkspace.tsx';
import { ReportsAndEvaluationView, SettingsAndSystemView } from './components/OperationsViews.tsx';
import { formatUtcDate, RiskTag } from './components/StatusTag.tsx';
import { DEMO_INVESTIGATION_PHISHING } from './data/demoData.ts';
import { api } from './lib/api.ts';
import type { DashboardResponse, InvestigationDetail, NavSection } from './types.ts';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'investigations', label: 'Investigations', icon: FileSearch },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: Globe },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const SECTION_LABELS: Record<NavSection, string> = {
  overview: 'Overview',
  investigations: 'Investigations',
  'threat-intel': 'Threat Intelligence',
  reports: 'Reports',
  settings: 'Settings',
};

export default function App() {
  const [section, setSection] = useState<NavSection>('overview');
  const [invSubMode, setInvSubMode] = useState<'workspace' | 'new' | 'history'>('workspace');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [dashboard, setDashboard] = useState<DashboardResponse | null>(null);
  const [dashLoading, setDashLoading] = useState(true);
  const [dashError, setDashError] = useState<string | null>(null);

  const [activeInvestigationId, setActiveInvestigationId] = useState<string | null>(null);
  const [activeDetail, setActiveDetail] = useState<InvestigationDetail | null>(null);

  const [notifOpen, setNotifOpen] = useState(false);
  const [notifications, setNotifications] = useState<
    Array<{ id: string; investigation_id: string; stage: string; status: string; message: string; created_at: string }>
  >([]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }, [theme]);

  const loadDashboard = useCallback(async () => {
    setDashLoading(true);
    setDashError(null);
    try {
      const d = await api.getDashboard();
      setDashboard(d);
      if (!activeInvestigationId && d.recentInvestigations.length > 0) {
        setActiveInvestigationId(d.recentInvestigations[0].id);
      }
    } catch (e) {
      setDashError((e as Error).message);
    } finally {
      setDashLoading(false);
    }
  }, [activeInvestigationId]);

  const loadActiveDetail = useCallback(async (id: string | null) => {
    if (!id) {
      setActiveDetail(null);
      return;
    }
    if (id === DEMO_INVESTIGATION_PHISHING.investigation.id) {
      setActiveDetail(DEMO_INVESTIGATION_PHISHING);
      return;
    }
    try {
      const detail = await api.getInvestigation(id);
      setActiveDetail(detail);
    } catch {
      setActiveDetail(null);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    void loadActiveDetail(activeInvestigationId);
  }, [activeInvestigationId, loadActiveDetail]);

  const handleInvestigationCreated = useCallback(
    (id: string) => {
      setActiveInvestigationId(id);
      setInvSubMode('workspace');
      setSection('investigations');
      void loadDashboard();
      void loadActiveDetail(id);
    },
    [loadDashboard, loadActiveDetail]
  );

  async function handleQuickUploadEml(file: File) {
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('source_type', 'eml_file');
      fd.append('ai_consent', 'false');
      fd.append('external_lookup_consent', 'false');
      const res = await api.submitFileInvestigation(fd);
      setActiveInvestigationId(res.id);
      setInvSubMode('workspace');
      setSection('investigations');
      setTimeout(() => {
        void loadDashboard();
        void loadActiveDetail(res.id);
      }, 400);
    } catch (e) {
      setDashError((e as Error).message);
    }
  }

  async function toggleNotifications() {
    const next = !notifOpen;
    setNotifOpen(next);
    if (next) {
      try {
        const res = await api.getNotifications();
        setNotifications(res.events);
      } catch {
        setNotifications([]);
      }
    }
  }

  function selectNav(id: NavSection) {
    setSection(id);
    setMobileMenuOpen(false);
    if (id === 'overview') {
      void loadDashboard();
    }
  }

  function openNewInvestigation() {
    setInvSubMode('new');
    setSection('investigations');
    setMobileMenuOpen(false);
  }

  function openDemoPreview() {
    setActiveInvestigationId(DEMO_INVESTIGATION_PHISHING.investigation.id);
    setActiveDetail(DEMO_INVESTIGATION_PHISHING);
    setInvSubMode('workspace');
    setSection('investigations');
  }

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#070B12] text-slate-900 dark:text-slate-100">
      {/* Persistent 5-Section Left Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-60 border-r border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0B101B] flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800/90 shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded bg-cyan-600/15 border border-cyan-500/40 flex items-center justify-center">
              <Shield className="w-4 h-4 text-cyan-500" />
            </div>
            <span className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              InboxSec
            </span>
          </div>
          <button
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
            aria-label="Close sidebar"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                onClick={() => selectNav(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/50 hover:text-slate-900 dark:hover:text-slate-100 border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800/80 text-[11px] text-slate-500 dark:text-slate-400">
          <p className="font-medium text-slate-700 dark:text-slate-300">InboxSec Platform</p>
          <p className="mt-0.5">Understand the Threat Behind Every Email.</p>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-14 px-4 lg:px-6 border-b border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0B101B] flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">{SECTION_LABELS[section]}</span>
              {activeInvestigationId && (
                <>
                  <span className="text-slate-400">/</span>
                  <span className="font-mono text-xs text-cyan-600 dark:text-cyan-400 truncate max-w-[180px]">
                    {activeInvestigationId}
                  </span>
                  {activeDetail?.is_demo && <RiskTag level="DEMO DATA" />}
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0 relative">
            <button
              onClick={toggleNotifications}
              className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="Investigation activity notifications"
            >
              <Bell className="w-4 h-4" />
            </button>

            <button
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="Toggle color theme"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              onClick={openNewInvestigation}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-cyan-600 hover:bg-cyan-500 text-white transition-colors whitespace-nowrap shrink-0"
            >
              <PlusCircle className="w-3.5 h-3.5" />
              New Investigation
            </button>

            {notifOpen && (
              <div className="absolute right-0 top-12 w-96 max-w-[90vw] rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D131F] shadow-xl z-50 overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                  <span className="text-xs font-semibold">Recent Investigation Events</span>
                  <button onClick={() => setNotifOpen(false)} className="text-xs text-slate-500 hover:text-slate-800">
                    Close
                  </button>
                </div>
                <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/60">
                  {notifications.length === 0 ? (
                    <p className="p-4 text-xs text-slate-500 text-center">No pipeline events recorded yet.</p>
                  ) : (
                    notifications.map((n) => (
                      <div
                        key={n.id}
                        onClick={() => {
                          setActiveInvestigationId(n.investigation_id);
                          setNotifOpen(false);
                          setInvSubMode('workspace');
                          setSection('investigations');
                        }}
                        className="px-4 py-2.5 text-xs hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                      >
                        <div className="flex justify-between font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                          <span>{n.investigation_id}</span>
                          <span className="text-slate-400">{formatUtcDate(n.created_at).slice(11, 19)}Z</span>
                        </div>
                        <p className="mt-0.5 text-slate-700 dark:text-slate-300">{n.message}</p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 p-4 lg:p-6 overflow-y-auto">
          {section === 'overview' && (
            <DashboardView
              data={dashboard}
              loading={dashLoading}
              error={dashError}
              onNavigate={selectNav}
              onStartInvestigation={openNewInvestigation}
              onSelectInvestigation={(id) => {
                setActiveInvestigationId(id);
                setInvSubMode('workspace');
              }}
              onPreviewDemo={openDemoPreview}
              onQuickUploadEml={handleQuickUploadEml}
              onRefresh={loadDashboard}
            />
          )}

          {section === 'investigations' && (
            <InvestigationWorkspace
              detail={activeDetail}
              subMode={invSubMode}
              onChangeSubMode={setInvSubMode}
              onSelectInvestigation={(id) => setActiveInvestigationId(id)}
              onInvestigationCreated={handleInvestigationCreated}
              onChanged={loadDashboard}
              onNavigate={selectNav}
            />
          )}

          {section === 'threat-intel' && (
            <ThreatIntelView
              detail={activeDetail}
              onSelectInvestigation={(id) => {
                setActiveInvestigationId(id);
                setInvSubMode('workspace');
              }}
              onNavigate={selectNav}
            />
          )}

          {section === 'reports' && (
            <ReportsAndEvaluationView
              detail={activeDetail}
              onSelectInvestigation={(id) => {
                setActiveInvestigationId(id);
                setInvSubMode('workspace');
              }}
              onNavigate={selectNav}
            />
          )}

          {section === 'settings' && (
            <SettingsAndSystemView theme={theme} onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))} />
          )}
        </main>
      </div>
    </div>
  );
}
