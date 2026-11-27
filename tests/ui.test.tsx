// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AiCopilotPanel } from '../src/components/AiCopilotPanel.tsx';
import { DashboardView } from '../src/components/DashboardView.tsx';
import { SettingsAndSystemView } from '../src/components/OperationsViews.tsx';
import { RiskTag } from '../src/components/StatusTag.tsx';
import App from '../src/App.tsx';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('InboxSec Frontend UI Tests', () => {
  it('renders semantic risk, authentication, verification, and DEMO DATA tags', () => {
    render(
      <div>
        <RiskTag level="CRITICAL" />
        <RiskTag level="PASS" />
        <RiskTag level="NOT_AVAILABLE" />
        <RiskTag level="PARTIALLY_SUPPORTED" />
        <RiskTag level="DEMO DATA" />
        <RiskTag level="CONNECTED" />
        <RiskTag level="INVALID_API_KEY" />
      </div>
    );
    expect(screen.getByText('CRITICAL')).toBeTruthy();
    expect(screen.getByText('PASS')).toBeTruthy();
    expect(screen.getByText('NOT_AVAILABLE')).toBeTruthy();
    expect(screen.getByText('PARTIALLY_SUPPORTED')).toBeTruthy();
    expect(screen.getByText('DEMO DATA')).toBeTruthy();
    expect(screen.getByText('CONNECTED')).toBeTruthy();
    expect(screen.getByText('INVALID_API_KEY')).toBeTruthy();
  });

  it('renders honest empty state on Overview with isolated DEMO DATA preview option', () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () =>
          JSON.stringify({
            status: 'healthy',
            database: { connected: true, path: 'data/inboxsec.db' },
            python_forensics: { available: true, command: 'python3', version: '3.11.2' },
            memory_mb: 50,
            node_version: 'v22.23.5',
          }),
      })
    );

    render(
      <DashboardView
        data={{
          metrics: {
            totalEmails: 0,
            highRisk: 0,
            mediumRisk: 0,
            lowRisk: 0,
            suspiciousUrls: 0,
            suspiciousAttachments: 0,
            activeInvestigations: 0,
            completedInvestigations: 0,
          },
          recentInvestigations: [],
          highRiskCases: [],
          recentFindings: [],
          categoryDistribution: [],
          topSuspiciousDomains: [],
          activityTimeline: [],
        }}
        loading={false}
        error={null}
        onNavigate={vi.fn()}
        onStartInvestigation={vi.fn()}
        onSelectInvestigation={vi.fn()}
        onPreviewDemo={vi.fn()}
        onQuickUploadEml={vi.fn()}
        onRefresh={vi.fn()}
      />
    );
    expect(screen.getByText('No Investigations Stored Yet')).toBeTruthy();
    expect(screen.getByText('Start First Investigation')).toBeTruthy();
    expect(screen.getAllByText(/DEMO DATA/).length).toBeGreaterThan(0);
  });

  it('renders clean 5-section navigation in App sidebar', () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => {
        if (String(url).includes('/api/health')) {
          return {
            ok: true,
            text: async () =>
              JSON.stringify({
                status: 'healthy',
                database: { connected: true, path: 'data/inboxsec.db' },
                python_forensics: { available: true, command: 'python3', version: '3.11.2' },
                memory_mb: 50,
                node_version: 'v22.23.5',
              }),
          };
        }
        return {
          ok: true,
          text: async () =>
            JSON.stringify({
              metrics: {
                totalEmails: 0,
                highRisk: 0,
                mediumRisk: 0,
                lowRisk: 0,
                suspiciousUrls: 0,
                suspiciousAttachments: 0,
                activeInvestigations: 0,
                completedInvestigations: 0,
              },
              recentInvestigations: [],
              highRiskCases: [],
              recentFindings: [],
              categoryDistribution: [],
              topSuspiciousDomains: [],
              activityTimeline: [],
            }),
        };
      })
    );

    render(<App />);
    expect(screen.getAllByText('Overview').length).toBeGreaterThan(0);
    expect(screen.getByText('Investigations')).toBeTruthy();
    expect(screen.getByText('Threat Intelligence')).toBeTruthy();
    expect(screen.getByText('Reports')).toBeTruthy();
    expect(screen.getByText('Settings')).toBeTruthy();
  });

  it('renders full Settings navigation sections including AI Providers, AI Model Preferences, AI Usage, and Privacy & Data', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => {
        if (String(url).includes('/api/ai/providers')) {
          return {
            ok: true,
            text: async () =>
              JSON.stringify({
                encryption_configured: false,
                providers: [
                  {
                    id: 'gemini',
                    provider_type: 'gemini',
                    name: 'Google Gemini',
                    enabled: true,
                    is_default: true,
                    base_url: null,
                    organization: null,
                    project: null,
                    default_model: 'gemini-4-hydrogen',
                    temperature: 0.2,
                    max_output_tokens: 2048,
                    timeout_ms: 30000,
                    retry_count: 1,
                    allow_local_endpoint: false,
                    last_status: 'NOT_CONFIGURED',
                    last_tested_at: null,
                    last_latency_ms: null,
                    last_error: null,
                    has_saved_secret: false,
                    has_env_secret: false,
                    masked_key: null,
                    is_builtin: true,
                    created_at: '2026-11-24T00:00:00Z',
                    updated_at: '2026-11-24T00:00:00Z',
                  },
                ],
                templates: [],
              }),
          };
        }
        return {
          ok: true,
          text: async () => JSON.stringify({ models: [], preferences: { mode: 'simple' } }),
        };
      })
    );

    render(<SettingsAndSystemView theme="dark" onToggleTheme={vi.fn()} />);
    expect(screen.getByText('General')).toBeTruthy();
    expect(screen.getByText('AI Providers')).toBeTruthy();
    expect(screen.getByText('AI Model Preferences')).toBeTruthy();
    expect(screen.getByText('AI Usage')).toBeTruthy();
    expect(screen.getByText('Analysis Configuration')).toBeTruthy();
    expect(screen.getByText('Threat Intelligence')).toBeTruthy();
    expect(screen.getByText('Privacy & Data')).toBeTruthy();
    expect(screen.getByText('API & Integrations')).toBeTruthy();
    expect(screen.getByText('System Health')).toBeTruthy();
    expect(await screen.findByText('Google Gemini')).toBeTruthy();
  });

  it('renders InboxSec AI Copilot workspace with Beginner/Analyst toggle and suggested prompts', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => {
        if (String(url).includes('/api/ai/providers')) {
          return { ok: true, text: async () => JSON.stringify({ providers: [] }) };
        }
        if (String(url).includes('/api/ai/preferences')) {
          return {
            ok: true,
            text: async () =>
              JSON.stringify({
                preferences: { local_only_mode: false, mode: 'simple', default_provider_id: 'gemini' },
              }),
          };
        }
        return {
          ok: true,
          text: async () => JSON.stringify({ conversations: [] }),
        };
      })
    );

    render(
      <AiCopilotPanel
        detail={{
          investigation: {
            id: 'INV-TEST-1',
            created_at: '2026-11-24T00:00:00Z',
            updated_at: '2026-11-24T00:00:00Z',
            completed_at: '2026-11-24T00:00:01Z',
            status: 'COMPLETED',
            current_stage: 'COMPLETED',
            source_type: 'raw_email',
            source_filename: 'sample.eml',
            subject: 'Verify Account',
            sender_email: 'alert@paypa1.example',
            sender_domain: 'paypa1.example',
            risk_score: 78,
            risk_level: 'HIGH',
            confidence: 'HIGH',
            ai_consent: false,
            external_lookup_consent: false,
            evidence_sha256: 'abc123',
            duplicate_of_id: null,
            failed_stages: [],
            completed_stages: [],
            error_message: null,
          },
          email: null,
          authResults: [],
          urls: [],
          attachments: [],
          threatIntel: [],
          findings: [],
          aiAnalysis: null,
          riskAssessment: null,
          events: [],
          evidence: [],
          graph: { nodes: [], edges: [] },
          feedback: [],
          notes: [],
          whatIfDecisions: [],
          indicatorMemory: [],
        }}
        onCiteClick={vi.fn()}
      />
    );

    expect(screen.getByText('InboxSec AI Copilot')).toBeTruthy();
    expect(screen.getByText('Beginner Mode')).toBeTruthy();
    expect(screen.getByText('Analyst Mode')).toBeTruthy();
    expect(screen.getByText('Why was this email flagged?')).toBeTruthy();
    expect(screen.getByText('Explain SPF, DKIM and DMARC for this email in simple terms.')).toBeTruthy();
  });
});

