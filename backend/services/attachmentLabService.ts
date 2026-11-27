import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getDataDirs } from '../db/database.ts';
import type { AttachmentRecord, FindingRecord, ParsedAttachmentMeta, RiskLevel, ThreatIntelResultRecord } from '../types.ts';
import { lookupIndicator } from './threatIntelService.ts';

export async function checkBinaryScanner(cmd: 'clamscan' | 'yara'): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const child = spawn(cmd, ['--version'], { shell: false });
    child.on('error', () => resolve(false));
    child.on('close', (code) => resolve(code === 0));
  });
}

async function scanWithClamAVIfInstalled(filePath: string): Promise<{ available: boolean; status: string }> {
  const installed = await checkBinaryScanner('clamscan');
  if (!installed) {
    return { available: false, status: 'ClamAV not installed on host (static signature/archive inspection performed)' };
  }
  return new Promise((resolve) => {
    const child = spawn('clamscan', ['--no-summary', filePath], { shell: false });
    const out: Buffer[] = [];
    child.stdout.on('data', (d: Buffer) => out.push(d));
    child.on('error', () => resolve({ available: false, status: 'ClamAV execution failed' }));
    child.on('close', (code) => {
      const text = Buffer.concat(out).toString('utf8').trim();
      if (code === 0) resolve({ available: true, status: 'ClamAV: No signature match' });
      else if (code === 1) resolve({ available: true, status: `ClamAV DETECTED: ${text}` });
      else resolve({ available: true, status: `ClamAV warning (exit ${code}): ${text}` });
    });
  });
}

export async function analyzeAttachments(
  investigationId: string,
  parsedAttachments: ParsedAttachmentMeta[],
  externalLookupConsent: boolean
): Promise<{
  attachments: AttachmentRecord[];
  findings: FindingRecord[];
  threatIntel: ThreatIntelResultRecord[];
  evidenceSaved: Array<{ filename: string; sha256: string; size_bytes: number; storage_path: string }>;
}> {
  const attachments: AttachmentRecord[] = [];
  const findings: FindingRecord[] = [];
  const threatIntel: ThreatIntelResultRecord[] = [];
  const evidenceSaved: Array<{ filename: string; sha256: string; size_bytes: number; storage_path: string }> = [];
  const now = new Date().toISOString();

  const { EVIDENCE_DIR } = getDataDirs();
  const invDir = path.resolve(EVIDENCE_DIR, investigationId);
  if (!invDir.startsWith(EVIDENCE_DIR + path.sep)) {
    throw new Error('Unsafe evidence path resolution blocked.');
  }
  fs.mkdirSync(invDir, { recursive: true });

  for (const att of parsedAttachments) {
    let storedPath: string | null = null;
    if (att.content_base64) {
      const safeDiskName = `${att.sha256.slice(0, 12)}_${att.safe_filename}.quarantine`;
      const candidatePath = path.resolve(invDir, safeDiskName);
      if (!candidatePath.startsWith(invDir + path.sep)) {
        throw new Error('Path traversal blocked while storing attachment evidence.');
      }
      const buf = Buffer.from(att.content_base64, 'base64');
      fs.writeFileSync(candidatePath, buf);
      storedPath = candidatePath;
      evidenceSaved.push({
        filename: att.safe_filename,
        sha256: att.sha256,
        size_bytes: att.size_bytes,
        storage_path: candidatePath,
      });
    }

    const clam = storedPath
      ? await scanWithClamAVIfInstalled(storedPath)
      : { available: false, status: 'Static inspection only (no file buffer persisted)' };

    const limitations = [...(att.limitations || [])];
    if (!clam.available) {
      limitations.push('ClamAV / YARA local malware daemons were not detected; absence of detection does not confirm file is clean.');
    }

    // Optional hash reputation check
    const hashIntel = await lookupIndicator(investigationId, att.sha256, 'hash', externalLookupConsent);
    threatIntel.push(...hashIntel);

    const staticInd = att.static_indicators || [];
    const macroInd = att.macro_indicators || [];
    const hasClamHit = clam.status.startsWith('ClamAV DETECTED');
    const hasIntelHit = hashIntel.some((h) => h.verdict === 'MALICIOUS');

    let score = 0;
    if (hasClamHit || hasIntelHit) score += 60;
    if (macroInd.length > 0) score += 35;
    if (staticInd.some((s) => s.includes('Executable') || s.includes('Path traversal') || s.includes('/Launch') || s.includes('Disguised'))) {
      score += 40;
    } else if (staticInd.length > 0) {
      score += 20;
    }

    const riskLevel: RiskLevel =
      score >= 60 ? 'CRITICAL' : score >= 35 ? 'HIGH' : score >= 15 ? 'MEDIUM' : score > 0 ? 'LOW' : 'INFORMATIONAL';

    attachments.push({
      id: crypto.randomUUID(),
      investigation_id: investigationId,
      filename: att.filename,
      safe_filename: att.safe_filename,
      declared_mime: att.declared_mime,
      detected_type: att.detected_type,
      magic_bytes_hex: att.magic_bytes_hex,
      sha256: att.sha256,
      size_bytes: att.size_bytes,
      metadata: att.metadata || {},
      archive_entries: att.archive_entries || [],
      embedded_urls: att.embedded_urls || [],
      macro_indicators: macroInd,
      static_indicators: staticInd,
      scanner_status: clam.status,
      risk_level: riskLevel,
      limitations,
      stored_path: storedPath,
    });

    if (riskLevel === 'CRITICAL' || riskLevel === 'HIGH' || riskLevel === 'MEDIUM') {
      const combinedReasons = [...macroInd, ...staticInd];
      if (hasClamHit) combinedReasons.unshift(clam.status);
      if (hasIntelHit) combinedReasons.unshift('Hash matched external threat intelligence.');
      findings.push({
        id: crypto.randomUUID(),
        investigation_id: investigationId,
        module: 'attachment_lab',
        category: macroInd.length > 0 ? 'Macro-Enabled Attachment' : 'Suspicious Attachment',
        title: `Suspicious Attachment: ${att.safe_filename} (${att.detected_type})`,
        description: combinedReasons.join(' | '),
        observed_value: `SHA-256: ${att.sha256}`,
        expected_value: 'Safe non-executable document without active triggers',
        severity: riskLevel,
        confidence: 'HIGH',
        evidence_ref: `Attachment: ${att.safe_filename} (${att.sha256.slice(0, 16)}...)`,
        is_ai_generated: false,
        verification_status: 'SUSPICIOUS_INDICATOR',
        verification_note: 'Static magic-byte and structural inspection',
        score_impact: Math.min(38, Math.round(score * 0.7)),
        dedup_key: `att_${att.sha256}`,
        created_at: now,
      });
    }
  }

  return { attachments, findings, threatIntel, evidenceSaved };
}
