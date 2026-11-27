# InboxSec Architecture

## System Overview

InboxSec uses a modular, layered local-first architecture designed to run on standard Windows or Linux workstations with zero cloud or GPU requirements.

```
React + TypeScript + Tailwind v4 UI (src/) — 5 Sections + 8-Tab Investigation Workspace
        │  REST (/api/*) + SSE (/api/investigations/:id/stream)
        ▼
Express Server & API Layer (server.ts, backend/routes/api.ts)
        │
        ├──► SQLite Database (node:sqlite DatabaseSync -> data/inboxsec.db, Schema v2)
        ├──► Evidence Vault (data/evidence/<INBOX-ID>/)
        ├──► Python Forensics Worker (backend/python/email_forensics.py via spawn)
        ├──► Deterministic Engines (headerForensics, authAnalysis, urlIntelligence, attachmentLab, correlation, riskScoring)
        ├──► Threat Intel Adapters (URLhaus, VirusTotal, Google Safe Browsing, AbuseIPDB — consent-gated)
        ├──► SSRF-Guarded Redirect Inspector (manual opt-in HTTP hop tracer)
        ├──► AI Threat Story, Ask InboxSec Q&A & Verification Agent (Gemini / Ollama / OpenAI-compatible — consent-gated)
        ├──► Evaluation Engine (labeled phishing/BEC/benign precision-recall benchmark)
        └──► Report Generator (HTML + PDFKit)
```

## Database Schema (`data/inboxsec.db`)

Versioned via `schema_migrations` (Migrations `v1` and `v2`) using parameterized SQLite queries:
- **Core Pipeline (`v1`)**:
  - `investigations`: Investigation lifecycle state, risk score, confidence, consent flags, evidence SHA-256, duplicate links.
  - `email_records`: Raw headers and parsed MIME/body metadata.
  - `findings`: Normalized deterministic and AI findings with verification status (`CONFIRMED`, `SUSPICIOUS_INDICATOR`, `AI_HYPOTHESIS`, `DOWNGRADED`, `REJECTED`).
  - `urls`, `attachments`, `auth_results`, `threat_intel_results`, `ai_analyses`, `risk_assessments`.
  - `graph_edges`: Entity relationships for investigation and campaign correlation.
  - `investigation_events`, `evidence_items`, `tool_configs`, `settings`, `audit_logs`.
- **Verification, Collaboration & Memory (`v2`)**:
  - `ai_verifications`: Per-claim AI verification verdicts (`VERIFIED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, `REQUIRES_HUMAN_REVIEW`) with evidence citations and adjustments.
  - `analyst_feedback`: Analyst ground-truth verdicts, false-positive/negative flags, risk level overrides, and rationale.
  - `analyst_notes`: Timestamped analyst notes attached to an investigation.
  - `what_if_overrides`: Saved per-finding `ACCEPTED` / `REJECTED` / `UNCERTAIN` simulation states.
  - `related_indicators`: Cross-case shared indicator memory (domains, URLs, sender domains, attachment hashes, IPs).
