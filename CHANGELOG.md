# Changelog

## [1.2.0] - 2026-11-24
- Added SQLite Schema Migration `v3` (`ai_providers`, `encrypted_provider_secrets`, `ai_models`, `ai_preferences`, `ai_conversations`, `ai_messages`, `ai_usage`).
- Built modular multi-provider AI architecture supporting Google Gemini (`@google/genai`), OpenAI (`openai`), Anthropic Claude (`@anthropic-ai/sdk`), Groq (`GROQ_API_KEY` / `https://api.groq.com/openai/v1`), local Ollama discovery/streaming/RAM guidance, SSRF-validated OpenAI-compatible endpoints, plus DeepSeek, Mistral, and xAI templates.
- Implemented server-side AES-256-GCM key encryption (`INBOXSEC_SECRETS_KEY`), strict secret masking (`sk-••••••••1234`), error log scrubbing, Simple & Advanced per-task model routing with fallback, live connection diagnostics, and AI usage telemetry (`ai_usage` with honest null cost when pricing is unknown).
- Built **InboxSec AI Copilot** in the Investigation Workspace (`AI Copilot` tab) featuring per-investigation conversation isolation, SSE token streaming (`POST /api/ai/chat/stream`), Beginner & Analyst explanation modes, 10 suggested forensic prompts, `<UNTRUSTED_EMAIL_DATA>` prompt-injection boundary, hallucinated-reference stripping (`responseValidator.ts`), clickable evidence citations, consent/local-only enforcement, and deterministic fallback.
- Expanded `Settings` into a 9-section configuration hub (`General`, `AI Providers`, `AI Model Preferences`, `AI Usage`, `Analysis Configuration`, `Threat Intelligence`, `Privacy & Data`, `API & Integrations`, `System Health`).

## [1.1.0] - 2026-11-24
- Redesigned UX into 5 top-level sections (`Overview`, `Investigations`, `Threat Intelligence`, `Reports`, `Settings`) with an 8-tab Investigation Workspace.
- Added SQLite Schema Migration `v2` (`ai_verifications`, `analyst_feedback`, `analyst_notes`, `what_if_overrides`, `related_indicators`).
- Added Structured Explainable Threat Story, AI Claim Verification Audit (`VERIFIED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, `REQUIRES_HUMAN_REVIEW`), and grounded `Ask InboxSec AI` Q&A endpoint (`POST /api/ai/chat`).
- Added consent-gated, SSRF-guarded manual redirect chain inspector (`POST /api/urls/inspect-redirects`).
- Added Security Awareness Mode cards, interactive What-If analyst risk simulator, analyst feedback/notes persistence, Cross-Case Indicator Memory (`GET /api/memory/indicators`), and Labeled Phishing Evaluation Benchmark (`GET/POST /api/evaluation`).
- Isolated opt-in `DEMO DATA` walkthrough sample from SQLite operational metrics.
- Added `API_DOCUMENTATION.md` and expanded automated tests to 13 Vitest specs across forensics, SSRF blocking, AI verification, evaluation, and React UI.

## [1.0.0] - 2026-11-24
- Initial complete build of **InboxSec**:
  - Express + Node 22 `node:sqlite` backend with schema versioning and SSE live pipeline streaming.
  - Python 3.11 `email_forensics.py` worker for MIME parsing, HTML link extraction, PDF static token inspection, and traversal-safe ZIP/OOXML archive inspection.
  - Header forensics, SPF/DKIM/DMARC analyzer, URL intelligence, Attachment Lab, Threat Intel connectors, AI Threat Analysis + Verification Agent, Correlation Graph, Explainable Risk Engine, HTML/PDF reports, PowerShell scripts, and Vitest suite.
