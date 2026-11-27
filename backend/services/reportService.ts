import PDFDocument from 'pdfkit';
import type { getInvestigationDetail } from '../db/database.ts';

type InvestigationDetail = NonNullable<ReturnType<typeof getInvestigationDetail>>;

function escHtml(val: string | null | undefined): string {
  if (!val) return '';
  return val
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function buildHtmlReport(detail: InvestigationDetail): string {
  const {
    investigation,
    email,
    findings,
    urls,
    attachments,
    authResults,
    aiAnalysis,
    riskAssessment,
    indicatorMemory,
    feedback,
    notes,
  } = detail;

  const confirmedFacts = findings.filter((f) => !f.is_ai_generated && f.verification_status !== 'REJECTED');
  const aiHypotheses = findings.filter((f) => f.is_ai_generated && f.verification_status !== 'REJECTED');
  const rejectedClaims = findings.filter((f) => f.verification_status === 'REJECTED');
  const verifications = aiAnalysis?.verifications || [];

  const remediation: string[] = [];
  if (aiAnalysis?.recommended_actions && aiAnalysis.recommended_actions.length > 0) {
    remediation.push(...aiAnalysis.recommended_actions);
  } else if (investigation.risk_level === 'CRITICAL' || investigation.risk_level === 'HIGH') {
    remediation.push('Quarantine message across mail gateways and block sender domain/IP if unauthorized.');
    remediation.push('Do not click embedded links or open attachments outside an isolated malware sandbox.');
    if (urls.some((u) => u.risk_level === 'CRITICAL' || u.risk_level === 'HIGH')) {
      remediation.push('Check proxy/DNS logs for any user visits to the defanged URLs listed in Section 4.');
    }
    if (aiAnalysis?.social_engineering?.tactics_detected.some((t) => t.includes('Credential'))) {
      remediation.push('Reset credentials and revoke active sessions for any recipient who interacted with the email.');
    }
  } else {
    remediation.push('Review noted indicators and verify sender legitimacy out-of-band if unexpected.');
  }

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>InboxSec Investigation Report — ${escHtml(investigation.id)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0B1120; color: #E2E8F0; margin: 0; padding: 32px; line-height: 1.55; }
  .container { max-width: 980px; margin: 0 auto; background: #111827; border: 1px solid #1E293B; border-radius: 8px; padding: 36px; }
  h1, h2, h3 { color: #F8FAFC; margin-top: 28px; }
  h1 { margin-top: 0; font-size: 24px; border-bottom: 1px solid #1E293B; padding-bottom: 14px; }
  h2 { font-size: 16px; border-bottom: 1px solid #1E293B; padding-bottom: 6px; color: #38BDF8; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; background: #0F172A; padding: 16px; border: 1px solid #1E293B; border-radius: 6px; font-size: 13px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1E293B; vertical-align: top; }
  th { color: #94A3B8; font-weight: 600; background: #0F172A; }
  .risk-CRITICAL, .risk-HIGH, .verdict-UNSUPPORTED { color: #F87171; font-weight: 700; }
  .risk-MEDIUM, .verdict-PARTIALLY_SUPPORTED, .verdict-REQUIRES_HUMAN_REVIEW { color: #FBBF24; font-weight: 700; }
  .risk-LOW, .risk-INFORMATIONAL, .verdict-VERIFIED { color: #34D399; font-weight: 700; }
  .note { background: #0F172A; border: 1px solid #334155; padding: 12px; border-radius: 6px; font-size: 13px; color: #CBD5E1; }
  ul { padding-left: 20px; }
</style>
</head>
<body>
<div class="container">
  <h1>InboxSec — Email Threat Investigation Report</h1>
  <div class="meta-grid">
    <div><strong>Investigation ID:</strong> <span class="mono">${escHtml(investigation.id)}</span></div>
    <div><strong>Timestamp (UTC):</strong> <span class="mono">${escHtml(investigation.created_at)}</span></div>
    <div><strong>Risk Classification:</strong> <span class="risk-${escHtml(investigation.risk_level)}">${escHtml(investigation.risk_level)} (${investigation.risk_score ?? 'N/A'}/100)</span></div>
    <div><strong>Evidence Confidence:</strong> ${escHtml(investigation.confidence)}</div>
    <div><strong>Source Type:</strong> ${escHtml(investigation.source_type)}</div>
    <div><strong>Evidence SHA-256:</strong> <span class="mono">${escHtml(investigation.evidence_sha256)}</span></div>
  </div>

  <h2>1. Email Summary & Sender Analysis</h2>
  <table>
    <tr><th>Subject</th><td>${escHtml(investigation.subject || '(No Subject)')}</td></tr>
    <tr><th>From</th><td class="mono">${escHtml(email?.from_addr || investigation.sender_email || 'Not Present')}</td></tr>
    <tr><th>Reply-To</th><td class="mono">${escHtml(email?.reply_to || 'Not Present')}</td></tr>
    <tr><th>Return-Path</th><td class="mono">${escHtml(email?.return_path || 'Not Present')}</td></tr>
    <tr><th>Message-ID</th><td class="mono">${escHtml(email?.message_id || 'Not Present')}</td></tr>
    <tr><th>Date Header</th><td class="mono">${escHtml(email?.date_header || 'Not Present')}</td></tr>
  </table>

  <h2>2. SPF, DKIM & DMARC Authentication Evidence</h2>
  <table>
    <thead><tr><th>Protocol</th><th>MTA Header Status</th><th>Alignment</th><th>DNS Lookup</th><th>Explanation</th></tr></thead>
    <tbody>
      ${authResults
        .map(
          (a) =>
            `<tr><td><strong>${escHtml(a.protocol)}</strong></td><td class="mono">${escHtml(a.header_status)}</td><td>${escHtml(a.alignment_status)}</td><td>${escHtml(a.dns_lookup_status)}</td><td>${escHtml(a.explanation)}</td></tr>`
        )
        .join('')}
    </tbody>
  </table>

  <h2>3. Confirmed Deterministic & Header/Content Indicators</h2>
  ${
    confirmedFacts.length === 0
      ? '<p class="note">No suspicious deterministic indicators recorded.</p>'
      : `<table><thead><tr><th>Module</th><th>Finding</th><th>Severity</th><th>Evidence Reference</th></tr></thead><tbody>${confirmedFacts
          .map(
            (f) =>
              `<tr><td>${escHtml(f.module)}</td><td><strong>${escHtml(f.title)}</strong><br/>${escHtml(f.description)}</td><td class="risk-${escHtml(f.severity)}">${escHtml(f.severity)}</td><td class="mono">${escHtml(f.evidence_ref)}</td></tr>`
          )
          .join('')}</tbody></table>`
  }

  <h2>4. URL Intelligence (Safely Defanged)</h2>
  ${
    urls.length === 0
      ? '<p class="note">No URLs extracted.</p>'
      : `<table><thead><tr><th>Defanged URL</th><th>Domain</th><th>Risk</th><th>Evidence</th></tr></thead><tbody>${urls
          .map(
            (u) =>
              `<tr><td class="mono">${escHtml(u.defanged_url)}</td><td class="mono">${escHtml(u.domain)}</td><td class="risk-${escHtml(u.risk_level)}">${escHtml(u.risk_level)}</td><td>${escHtml(u.evidence.join(' ') || 'No heuristic flags')}</td></tr>`
          )
          .join('')}</tbody></table>`
  }

  <h2>5. Attachment Static Analysis Lab</h2>
  ${
    attachments.length === 0
      ? '<p class="note">No attachments found.</p>'
      : `<table><thead><tr><th>Filename</th><th>Detected Type</th><th>SHA-256</th><th>Risk</th><th>Indicators</th></tr></thead><tbody>${attachments
          .map(
            (a) =>
              `<tr><td class="mono">${escHtml(a.safe_filename)}</td><td>${escHtml(a.detected_type)}</td><td class="mono">${escHtml(a.sha256)}</td><td class="risk-${escHtml(a.risk_level)}">${escHtml(a.risk_level)}</td><td>${escHtml([...a.macro_indicators, ...a.static_indicators].join(' | ') || 'None')}</td></tr>`
          )
          .join('')}</tbody></table>`
  }

  <h2>6. Explainable Threat Story & AI Verification Audit</h2>
  <div class="note">
    <p><strong>Provider / Status:</strong> ${escHtml(aiAnalysis?.provider || 'N/A')} / ${escHtml(aiAnalysis?.status || 'N/A')}</p>
    <p><strong>AI Classification Hypothesis:</strong> ${escHtml(aiAnalysis?.classification || 'N/A')}</p>
    <p><strong>Threat Story Summary:</strong> ${escHtml(aiAnalysis?.summary || aiAnalysis?.contextual_explanation || 'Not run')}</p>
    ${(aiAnalysis?.intent || []).length > 0 ? `<p><strong>Suspected Intent:</strong> ${escHtml((aiAnalysis?.intent || []).join(', '))}</p>` : ''}
    ${(aiAnalysis?.suspicious_phrases || []).length > 0 ? `<p><strong>Suspicious Phrases:</strong> <span class="mono">${escHtml((aiAnalysis?.suspicious_phrases || []).join(' | '))}</span></p>` : ''}
    <p><strong>AI Hypotheses Active:</strong> ${aiHypotheses.length} | <strong>AI Claims Rejected by Verification Agent:</strong> ${rejectedClaims.length}</p>
  </div>
  ${
    verifications.length > 0
      ? `<table><thead><tr><th>AI Claim</th><th>Verification Verdict</th><th>Audit Reason</th></tr></thead><tbody>${verifications
          .map(
            (v) =>
              `<tr><td>${escHtml(v.claim)}</td><td class="verdict-${escHtml(v.verdict)}">${escHtml(v.verdict)}</td><td>${escHtml(v.reason)}</td></tr>`
          )
          .join('')}</tbody></table>`
      : ''
  }

  <h2>7. Investigation Memory & Indicator Recurrence</h2>
  ${
    indicatorMemory.length === 0
      ? '<p class="note">No recurring indicators observed across investigations.</p>'
      : `<table><thead><tr><th>Indicator</th><th>Type</th><th>Investigations Observed</th><th>Related Cases</th></tr></thead><tbody>${indicatorMemory
          .map(
            (im) =>
              `<tr><td class="mono">${escHtml(im.indicator)}</td><td class="mono">${escHtml(im.indicator_type)}</td><td>${im.observation_count}</td><td class="mono">${escHtml(im.related_investigation_ids.join(', ') || 'Current investigation only')}</td></tr>`
          )
          .join('')}</tbody></table>`
  }

  <h2>8. Risk Assessment Rationale, Limitations & Analyst Governance</h2>
  <div class="note">
    <p>${escHtml(riskAssessment?.rationale || '')}</p>
    ${(riskAssessment?.limitations || []).length > 0 ? `<p><strong>Limitations:</strong> ${escHtml((riskAssessment?.limitations || []).join(' '))}</p>` : ''}
  </div>
  ${
    feedback.length > 0
      ? `<h3>Analyst Feedback & Overrides</h3><table><thead><tr><th>Verdict</th><th>Override</th><th>Rationale</th><th>Timestamp</th></tr></thead><tbody>${feedback
          .map(
            (fb) =>
              `<tr><td>${escHtml(fb.verdict)}${fb.false_positive ? ' (FP)' : ''}${fb.false_negative ? ' (FN)' : ''}</td><td>${escHtml(fb.override_risk_level || 'None')}</td><td>${escHtml(fb.rationale)}</td><td class="mono">${escHtml(fb.created_at)}</td></tr>`
          )
          .join('')}</tbody></table>`
      : ''
  }
  ${
    notes.length > 0
      ? `<h3>Analyst Notes</h3><ul>${notes.map((n) => `<li><span class="mono">[${escHtml(n.created_at)}]</span> ${escHtml(n.note)}</li>`).join('')}</ul>`
      : ''
  }

  <h2>9. Recommended Remediation</h2>
  <ul>${remediation.map((r) => `<li>${escHtml(r)}</li>`).join('')}</ul>

  <h2>10. Technical Appendix — Raw Headers</h2>
  <pre class="mono" style="background:#070B12;padding:14px;border:1px solid #1E293B;border-radius:6px;white-space:pre-wrap;">${escHtml((email?.raw_headers || '').slice(0, 12000) || 'No raw headers recorded.')}</pre>
</div>
</body>
</html>`;
}

export async function buildPdfReport(detail: InvestigationDetail): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const doc = new PDFDocument({ margin: 45, size: 'A4' });
    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', (e: Error) => reject(e));

    const { investigation, email, findings, urls, attachments, authResults, aiAnalysis, riskAssessment, indicatorMemory, feedback, notes } = detail;

    doc.fontSize(18).fillColor('#0F172A').text('InboxSec — Email Threat Investigation Report');
    doc.moveDown(0.3);
    doc.fontSize(10).fillColor('#475569').text(`Investigation ID: ${investigation.id}   |   UTC Created: ${investigation.created_at}`);
    doc.text(`Risk Classification: ${investigation.risk_level} (${investigation.risk_score ?? 'N/A'}/100)   |   Confidence: ${investigation.confidence}`);
    doc.text(`Evidence SHA-256: ${investigation.evidence_sha256}`);
    doc.moveDown();

    doc.fontSize(13).fillColor('#0284C7').text('1. Email Summary & Sender Analysis');
    doc.fontSize(10).fillColor('#0F172A');
    doc.text(`Subject: ${investigation.subject || '(No Subject)'}`);
    doc.text(`From: ${email?.from_addr || investigation.sender_email || 'Not Present'}`);
    doc.text(`Reply-To: ${email?.reply_to || 'Not Present'}`);
    doc.text(`Return-Path: ${email?.return_path || 'Not Present'}`);
    doc.text(`Message-ID: ${email?.message_id || 'Not Present'}`);
    doc.moveDown();

    doc.fontSize(13).fillColor('#0284C7').text('2. Authentication Evidence (SPF / DKIM / DMARC)');
    doc.fontSize(10).fillColor('#0F172A');
    for (const a of authResults) {
      doc.text(`${a.protocol}: Header=${a.header_status} | Alignment=${a.alignment_status} | DNS=${a.dns_lookup_status}`);
      doc.fillColor('#475569').text(`  ${a.explanation}`);
      doc.fillColor('#0F172A');
    }
    doc.moveDown();

    doc.fontSize(13).fillColor('#0284C7').text('3. Key Forensic Findings');
    doc.fontSize(10).fillColor('#0F172A');
    const active = findings.filter((f) => f.verification_status !== 'REJECTED');
    if (active.length === 0) {
      doc.text('No suspicious findings recorded.');
    } else {
      for (const f of active.slice(0, 25)) {
        doc.text(`[${f.severity}] ${f.title} (${f.is_ai_generated ? 'AI Hypothesis' : 'Deterministic'})`);
        doc.fillColor('#475569').text(`  Evidence: ${f.evidence_ref}`);
        doc.fillColor('#0F172A');
      }
    }
    doc.moveDown();

    doc.fontSize(13).fillColor('#0284C7').text('4. URL Intelligence (Defanged)');
    doc.fontSize(10).fillColor('#0F172A');
    if (urls.length === 0) {
      doc.text('No URLs extracted.');
    } else {
      for (const u of urls.slice(0, 20)) {
        doc.text(`[${u.risk_level}] ${u.defanged_url}`);
      }
    }
    doc.moveDown();

    doc.fontSize(13).fillColor('#0284C7').text('5. Attachments');
    doc.fontSize(10).fillColor('#0F172A');
    if (attachments.length === 0) {
      doc.text('No attachments found.');
    } else {
      for (const a of attachments) {
        doc.text(`[${a.risk_level}] ${a.safe_filename} (${a.detected_type}) - SHA256: ${a.sha256}`);
      }
    }
    doc.moveDown();

    doc.fontSize(13).fillColor('#0284C7').text('6. Explainable Threat Story, Verification & Memory');
    doc.fontSize(10).fillColor('#0F172A');
    if (aiAnalysis) {
      doc.text(`AI Status: ${aiAnalysis.status} (${aiAnalysis.provider}/${aiAnalysis.model})`);
      doc.text(`Classification Hypothesis: ${aiAnalysis.classification}`);
      doc.text(`Threat Story: ${aiAnalysis.summary || aiAnalysis.contextual_explanation}`);
      for (const v of (aiAnalysis.verifications || []).slice(0, 10)) {
        doc.fillColor('#475569').text(`  [${v.verdict}] ${v.claim} — ${v.reason}`);
      }
      doc.fillColor('#0F172A');
    }
    if (indicatorMemory.length > 0) {
      doc.moveDown(0.3);
      doc.text(`Recurring Indicators (${indicatorMemory.length}): ${indicatorMemory.slice(0, 6).map((i) => `${i.indicator} (${i.observation_count}x)`).join(', ')}`);
    }
    if (riskAssessment) {
      doc.moveDown(0.5);
      doc.text(`Risk Engine Rationale: ${riskAssessment.rationale}`);
    }
    if (feedback.length > 0) {
      doc.moveDown(0.3);
      doc.text(`Analyst Feedback: ${feedback[0].verdict} (Override: ${feedback[0].override_risk_level || 'None'}) — ${feedback[0].rationale}`);
    }
    if (notes.length > 0) {
      doc.moveDown(0.3);
      doc.text(`Analyst Notes (${notes.length}): ${notes[0].note}`);
    }

    doc.end();
  });
}
