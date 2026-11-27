# InboxSec API Documentation

Base URL: `http://127.0.0.1:3000/api`  
Rate limiting: 240 requests/minute per IP sliding window (`429 Too Many Requests` when exceeded).

---

## System & Operational Endpoints

### `GET /api/health`
Returns database connectivity, Python forensics worker availability, Node.js version, and process RSS memory.
- **Response (`200`)**: `{ status: "healthy" | "degraded", timestamp_utc, database, python_forensics, memory_mb, node_version }`

### `GET /api/dashboard`
Returns aggregate operational metrics computed strictly from SQLite (`investigations`, `findings`, `urls`, `ai_analyses`).
- **Response (`200`)**: `{ totalEmails, highRiskCount, suspiciousCount, lowRiskCount, phishingTactics, topSuspiciousDomains, timeline, recentInvestigations }`

### `GET /api/notifications`
Returns the 20 most recent `investigation_events` records.

---

## Investigations & Pipeline Execution

### `POST /api/investigations`
Creates a new investigation and launches the asynchronous forensic pipeline.
- **Multipart (`multipart/form-data`)**: `file` (`.eml`, `.msg`, `.txt`, or attachment sample; max `15 MB` default), optional `source_type`, `ai_consent`, `external_lookup_consent`.
- **JSON (`application/json`)**: `{ source_type: "eml_file" | "raw_email" | "raw_headers" | "body_text" | "url_only" | "attachment_only", content: string, filename?: string, ai_consent?: boolean, external_lookup_consent?: boolean }`
- **Response (`201`)**: `{ id, status: "QUEUED", duplicate_of_id }`

### `GET /api/investigations?limit=100`
Lists stored investigations ordered newest-first (`limit` clamped between `1` and `200`).

### `GET /api/investigations/:id`
Returns the complete `InvestigationDetail` bundle: `investigation`, `email`, `authResults`, `urls`, `attachments`, `threatIntel`, `findings`, `aiAnalysis`, `riskAssessment`, `events`, `evidence`, `graph`, `feedback`, `notes`, `whatIfOverrides`, `relatedIndicators`.

### `DELETE /api/investigations/:id`
Deletes the investigation, cascading DB records, and removes confined evidence artifacts from `data/evidence/<id>`.

### `POST /api/investigations/:id/analyze` | `POST /api/investigations/:id/retry`
Re-queues and runs the investigation pipeline for an existing investigation.

### `POST /api/investigations/:id/cancel`
Signals cooperative cancellation for an active pipeline run.

### `GET /api/investigations/:id/status`
Returns current status, stage progress, and timeline events.

### `GET /api/investigations/:id/stream`
**Server-Sent Events (SSE)** stream emitting real-time pipeline stage transitions (`snapshot`, `stage_start`, `stage_complete`, `stage_error`, `complete`, `cancelled`).

### `GET /api/investigations/:id/findings` | `/evidence` | `/graph`
Returns scoped findings, evidence items, or entity-relationship graph nodes/edges for an investigation.

---

## Analyst Collaboration, AI Q&A & What-If Simulator

### `POST /api/investigations/:id/feedback`
Records an analyst verdict override and false-positive / false-negative review into `analyst_feedback` and `audit_logs`.
- **Body**: `{ verdict: string, false_positive?: boolean, false_negative?: boolean, override_risk_level?: RiskLevel | null, rationale?: string }`

### `POST /api/investigations/:id/notes`
Appends an investigation note into `analyst_notes`.
- **Body**: `{ note: string, author?: string }`

### `POST /api/investigations/:id/what-if`
Persists per-finding overrides (`ACCEPTED` | `REJECTED` | `UNCERTAIN`) and computes a live simulated risk score & confidence delta without mutating original forensic findings.
- **Body**: `{ decisions: Array<{ finding_id: string, state: "ACCEPTED" | "REJECTED" | "UNCERTAIN" }> }`
- **Response (`200`)**: `{ original, simulated, decisions }`

### `POST /api/ai/chat`
Interactive **InboxSec AI Copilot** endpoint strictly scoped to a single investigation and grounded in stored findings, headers, auth state, URLs, attachments, and summary data.
- **Body**: `{ investigation_id: string, conversation_id?: string, question: string, explanation_mode?: "beginner" | "analyst", ai_consent?: boolean }`
- **Response (`200`)**: `{ conversation, user_message, assistant_message, answer, cited_refs, citations, mode }`

### `POST /api/ai/chat/stream`
**Server-Sent Events (SSE)** streaming variant of InboxSec AI Copilot.
- **Body**: Same JSON payload as `POST /api/ai/chat`.
- **Stream Events**: `{ type: "chunk", delta }` followed by `{ type: "done", conversation, user_message, assistant_message }` or `{ type: "error", error }`.

### `GET /api/ai/copilot/suggestions`
Returns the 10 curated forensic quick-prompt suggestions.

### `GET /api/ai/conversations?investigation_id=<id>` | `POST /api/ai/conversations`
Lists persisted Copilot sessions scoped strictly to `investigation_id`, or creates a new conversation (`{ investigation_id, title?, explanation_mode? }`).

### `GET /api/ai/conversations/:id` | `DELETE /api/ai/conversations/:id`
Loads full message transcript + citations for a session, or deletes the session.

---

## AI Provider Management, Models, Usage & Privacy

### `GET /api/ai/providers` | `POST /api/ai/providers`
Lists configured AI providers (returning masked key hints only, never plaintext secrets), provider templates, and `encryption_configured` status; or creates a custom provider with SSRF endpoint validation.

### `PUT /api/ai/providers/:providerId` | `DELETE /api/ai/providers/:providerId`
Updates provider settings, encrypts updated API keys via AES-256-GCM (`INBOXSEC_SECRETS_KEY`), or deletes custom provider / clears stored secret.

### `POST /api/ai/providers/:providerId/test` | `GET /api/ai/providers/:providerId/models`
Runs a live provider health check updating `last_status` (`CONNECTED`, `NOT_CONFIGURED`, `INVALID_API_KEY`, `MODEL_UNAVAILABLE`, `CONNECTION_FAILED`), latency, and `ai_usage`; or refreshes provider models.

### `GET /api/ai/models?refresh=true|false`
Lists maintained and API-discovered models across configured providers (`context_window` is `null` when unknown).

### `GET /api/ai/preferences` | `PUT /api/ai/preferences`
Reads or updates Simple/Advanced model routing (`default`, `fallback`, `investigation`, `chatbot`, `verification`, `report`), inference parameters, custom system instructions, and `local_only_mode`.

### `GET /api/ai/usage?limit=100` | `DELETE /api/ai/usage`
Returns aggregate AI token/latency/error telemetry and per-request logs (`estimated_cost_usd` is `null` when public token pricing is unavailable), or clears usage telemetry.

### `DELETE /api/privacy/conversations` | `DELETE /api/privacy/investigations`
Purges Copilot chat history (optionally scoped by `?investigation_id=`) or permanently deletes all stored investigations and evidence artifacts.

---

## Standalone Utilities & SSRF-Safe Inspection

### `POST /api/email/parse`
Parses raw RFC 5322 email text via the Python worker (`{ raw_email }`).

### `POST /api/headers/analyze`
Parses and runs header anomaly analysis on `{ raw_headers }`.

### `POST /api/urls/analyze`
Runs deterministic URL risk checks and optional consented threat intel on `{ url, external_lookup_consent }`.

### `POST /api/urls/inspect-redirects`
Opt-in, consent-gated manual redirect chain inspector with SSRF protection (blocks `localhost`, loopback, RFC1918 private ranges, link-local metadata `169.254.169.254`, non-HTTP(S) schemes, and DNS-resolved private IPs; validates every hop; max 5 redirects; `HEAD`-first fallback).
- **Body**: `{ url: string, consent: true }`
- **Response (`200`)**: `{ status: "INSPECTED" | "BLOCKED_SSRF" | "FAILED", hops, final_url, error }`

### `POST /api/attachments/analyze`
Accepts single `multipart/form-data` `file` upload and returns SHA-256 + Python static structure metadata.

---

## Reports, Memory, Evaluation & Settings

### `GET /api/reports/:id`
Returns JSON with rendered HTML preview (`html_preview`).

### `GET /api/reports/:id/download?format=html|pdf`
Downloads standalone forensic report in HTML or PDF (`pdfkit`) format, including Explainable Threat Story, AI Verification Audit table, Investigation Memory, Analyst Feedback, Overrides, and Notes.

### `GET /api/graph` | `GET /api/evidence`
Returns cross-investigation entity graph or global Evidence Vault entries.

### `GET /api/memory/indicators?limit=50`
Returns recurring indicator memory (`domains`, `urls`, `sender_domains`, `hashes`, `ips`) correlated across cases (`related_indicators`).

### `GET /api/evaluation` | `POST /api/evaluation/run`
Runs the labeled benchmark suite across phishing, BEC, spoofing, credential-harvesting, and benign email cases, returning precision, recall, F1, false-positive/negative counts, and per-case results.

### `GET /api/tools` | `GET /api/tools/health` | `POST /api/tools/:toolId/toggle`
Lists modular analysis tools, runs active health probes, and enables/disables non-core tools.

### `GET /api/threat-intel/providers`
Lists threat intelligence connectors (`URLhaus`, `VirusTotal`, `Google Safe Browsing`, `AbuseIPDB`) and configuration state without exposing secrets.

### `GET /api/settings` | `PUT /api/settings` | `POST /api/settings/test-ai`
Reads/updates non-secret settings (`ai_config`, `ai_preferences`, `analysis_config`, `retention_days`, default consent toggles), exposes boolean `secrets_status` + `encryption_configured`, and tests active/specified AI provider reachability.
