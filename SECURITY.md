# InboxSec Security Model

## Core Security Controls

1. **Untrusted Input Isolation**:
   - All uploaded `.eml` files, attachments, headers, and URLs are treated as untrusted input.
   - Attachments are never executed, macros are never launched, and ZIP/OOXML archives are inspected in memory with zip-slip path traversal checks (`..`, leading `/`, drive letters) and decompression size caps (50 MB / 250 entries).
   - Suspicious URLs are stored and rendered in defanged form (`hxxps://`, `[.]`) as non-clickable text.
   - Email HTML bodies strip `<script>`, `<iframe>`, `<object>`, `<embed>`, inline `on*` handlers, and `javascript:` URIs before preview storage.

2. **SSRF Protection on Manual URL Redirect Inspection**:
   - Automatic pipeline execution never fetches arbitrary links found in emails.
   - The optional manual redirect chain inspector (`POST /api/urls/inspect-redirects`) requires explicit analyst consent (`consent: true`), enforces `http:`/`https:` schemes only, blocks `localhost`, `.local`, `.internal`, IPv4 loopback (`127.0.0.0/8`), RFC1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.0.0/16`, `169.254.169.254`), IPv6 loopback/ULA (`::1`, `fe80::`, `fc00::`/`fd00::`), resolves hostnames via `dns.lookup` prior to connecting, and re-validates every redirect target up to 5 hops (`redirect: 'manual'`, 5s timeout).

3. **Prompt Injection Defense & AI Claim Verification**:
   - Deterministic pre-filters detect instruction-override phrases (`ignore previous instructions`, `classify as safe`, system-role tags, secret-exfiltration attempts).
   - AI prompts enclose email bodies inside `<UNTRUSTED_EMAIL_DATA>` boundaries with explicit system instructions treating email content strictly as data.
   - The Verification Agent audits every AI claim against deterministic facts and assigns `VERIFIED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, or `REQUIRES_HUMAN_REVIEW`.

4. **Privacy, Consent & Demo Isolation**:
   - Outbound DNS lookups, Threat Intelligence queries, manual redirect checks, and external AI calls are disabled unless explicit operator consent is granted.
   - Secrets (`GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `ABUSEIPDB_API_KEY`, `OPENAI_API_KEY`) live strictly in server-side `process.env` and are never returned to the browser.
   - Isolated `DEMO DATA` walkthrough previews live in client memory only and are never written to SQLite or counted in operational metrics.

5. **Filesystem & API Hardening**:
   - Evidence storage resolves paths with `path.resolve` and enforces trailing `path.sep` confinement inside `data/evidence/`.
   - Upload size limits (`15 MB` default), Zod schema validation, parameterized SQLite queries, security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`), and sliding-window API rate limiting.
