# InboxSec Testing Documentation

## Automated Test Suite

Tests are implemented with Vitest and React Testing Library (`tests/forensics.test.ts` and `tests/ui.test.tsx`).

### Verified Test Coverage

1. Legitimate email parsing, `PASS` authentication interpretation, and `INFORMATIONAL` scoring.
2. `From` vs `Reply-To` mismatch detection.
3-5. `SPF`, `DKIM`, and `DMARC` failure parsing.
6. Missing authentication headers mapped strictly to `NOT_AVAILABLE` (never `FAIL`).
7-9. URL shorteners, lookalike/typosquatting domains (`paypa1.com` -> `paypal.com`), defanging (`hxxps://`), `<script>`/`<form>` HTML warnings, and anchor text mismatch.
10-12 & 20. Credential harvesting, fake invoice, CEO BEC language, and embedded prompt-injection detection.
13-14. Static PDF `/JavaScript` & `/OpenAction` inspection, plus ZIP archive path-traversal (`../../evil.ps1`) and nested archive detection.
15-16. Graceful handling of malformed binary input and empty emails.
17. SSRF-protected redirect inspection blocking `127.0.0.1`, `169.254.169.254`, `10.0.0.1`, `localhost`, and `file://` URLs.
18-19. End-to-end investigation pipeline, SHA-256 duplicate detection, cross-investigation campaign correlation, Indicator Memory tracking, AI Threat Story + Verification fallback, Ask InboxSec Q&A grounded citations, analyst feedback/notes/What-If simulation, HTML & binary PDF report generation, and evidence cleanup on deletion.
21. Labeled Phishing/BEC/Benign Evaluation Benchmark precision, recall, and F1 calculation.
UI Tests (`tests/ui.test.tsx`): Semantic `RiskTag` verdicts (`VERIFIED`, `DEMO DATA`), empty-state Dashboard with zero fabricated counts + `DEMO DATA` preview button, and 5-section `App` sidebar navigation.

### Verification Commands

- `npm run test` (`npx vitest run`): runs all 13 Vitest blocks across 2 test files.
- `npm run lint` (`tsc --noEmit`): verifies TypeScript type safety across frontend and backend.
- `npm run build` (`vite build`): builds the production bundle.
