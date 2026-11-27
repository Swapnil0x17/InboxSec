# InboxSec

**Intelligent Email Security & Phishing Investigation Platform**  
*Understand the Threat Behind Every Email.*

InboxSec is a locally runnable cybersecurity workstation combining deterministic email forensics, SPF/DKIM/DMARC interpretation, URL intelligence, safe static attachment inspection, entity-relationship correlation, cross-case indicator memory, explainable risk scoring, and optional AI-assisted threat reasoning with automated claim verification.

## Key Capabilities

- **5-Section Investigation Experience**: Clean top-level navigation (`Overview`, `Investigations`, `Threat Intelligence`, `Reports`, `Settings`) with deep forensics nested inside the 8-tab **Investigation Workspace** (`Summary & Threat Story`, `Ask InboxSec AI`, `Forensics & Auth`, `URL & Attachment Lab`, `Verification & Awareness`, `Evidence Graph`, `What-If & Feedback`, `Report`).
- **Multi-Source Ingestion**: `.eml` file upload, full raw email paste, raw headers, email body text, standalone suspicious URLs, and attachment samples (`INBOX-YYYY-NNNNNN` IDs, SHA-256 deduplication, file-size and magic-byte validation).
- **Python Email & Archive Forensics**: Uses Python 3.11+ standard-library `email.parser`, `zipfile`, `hashlib`, and `html.parser` inside a sandboxed subprocess (`backend/python/email_forensics.py`) to inspect MIME trees, nested `message/rfc822` attachments, HTML link mismatches, PDF static tokens, OOXML macro binaries (`vbaProject.bin`), and path-traversal-guarded ZIP archives.
- **Header & Authentication Forensics**: Compares `From`, `Reply-To`, `Return-Path`, `Message-ID`, `Received` hops, and timestamp ordering; interprets SPF, DKIM, and DMARC headers with optional consented DNS TXT lookups (`NOT_AVAILABLE` is never misrepresented as `FAIL`).
- **URL Intelligence & SSRF-Safe Redirect Inspection**: Defangs URLs (`hxxps://`, `[.]`), detects lookalike/typosquatting domains, punycode, shorteners, IP hosts, and anchor text mismatches, with optional consented Threat Intel (`URLhaus`, `VirusTotal`, `Google Safe Browsing`, `AbuseIPDB`) and an opt-in SSRF-guarded manual redirect chain inspector.
- **AI Threat Story, Verification Audit & Ask InboxSec AI**: Provider-independent interface supporting Gemini (`@google/genai`), local Ollama, and OpenAI-compatible APIs. Produces a structured **Explainable Threat Story**, runs a **Verification Agent** labeling claims as `VERIFIED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, or `REQUIRES_HUMAN_REVIEW`, and powers grounded Q&A (`Ask InboxSec AI`) with deterministic offline fallback.
- **Security Awareness, What-If Simulator & Labeled Evaluation**: Beginner-friendly **Security Awareness Mode**, interactive per-finding **What-If Risk Simulator**, analyst verdict feedback & notes, cross-investigation **Indicator Memory**, labeled precision/recall/F1 **Evaluation Dashboard**, and downloadable HTML & PDF reports.
- **Isolated Demo Data Preview**: When no real investigations exist, an explicitly labeled `DEMO DATA` walkthrough case can be inspected without polluting SQLite operational telemetry.

## Local Windows Setup (PowerShell)

1. Ensure **Node.js 22+** and **Python 3.10+** are installed and on `PATH`.
2. Run setup:
   ```powershell
   .\setup.ps1
   ```
3. Start InboxSec:
   ```powershell
   .\start.ps1
   ```
4. Verify health:
   ```powershell
   .\health-check.ps1
   ```
5. Stop InboxSec:
   ```powershell
   .\stop.ps1
   ```

Open `http://127.0.0.1:3000` in your browser. All core deterministic forensics run without any paid API keys.

## Manual Commands

```bash
npm install
npm run dev      # Development server on port 3000
npm run build    # Build production frontend bundle
npm start        # Run production server (node server.ts)
npm run lint     # TypeScript typecheck
npm run test     # Run Vitest automated test suite
```
