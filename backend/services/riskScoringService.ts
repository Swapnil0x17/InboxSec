import type { AuthResultRecord, ConfidenceLevel, FindingRecord, RiskAssessmentSummary, RiskLevel, SourceType } from '../types.ts';

export function calculateRiskAssessment(params: {
  sourceType: SourceType;
  findings: FindingRecord[];
  authResults: AuthResultRecord[];
  hasUrls: boolean;
  hasAttachments: boolean;
  hasBody: boolean;
}): RiskAssessmentSummary {
  const { sourceType, findings, authResults, hasUrls, hasAttachments, hasBody } = params;

  const activeFindings = findings.filter((f) => f.verification_status !== 'REJECTED');
  const seenDedupKeys = new Set<string>();
  const breakdown: RiskAssessmentSummary['score_breakdown'] = [];

  let rawScore = 0;

  for (const f of activeFindings) {
    if (f.score_impact <= 0) continue;
    if (f.dedup_key && seenDedupKeys.has(f.dedup_key)) {
      breakdown.push({
        factor: `${f.title} (deduplicated)`,
        points: 0,
        evidence_ref: f.evidence_ref,
        deduplicated: true,
      });
      continue;
    }
    if (f.dedup_key) seenDedupKeys.add(f.dedup_key);

    // Weight AI hypotheses conservatively compared to confirmed deterministic evidence
    const multiplier = f.is_ai_generated ? 0.5 : f.confidence === 'HIGH' ? 1.0 : f.confidence === 'MEDIUM' ? 0.85 : 0.65;
    const pts = Math.round(f.score_impact * multiplier);
    if (pts > 0) {
      rawScore += pts;
      breakdown.push({
        factor: f.title,
        points: pts,
        evidence_ref: f.evidence_ref,
        deduplicated: false,
      });
    }
  }

  // Prevent authentication failure alone from being labeled CRITICAL phishing without other indicators
  const nonAuthFindings = activeFindings.filter((f) => f.module !== 'auth_analysis' && f.score_impact >= 8);
  if (nonAuthFindings.length === 0 && rawScore > 45) {
    rawScore = 45;
  }

  const finalScore = Math.min(100, rawScore);

  // Assess evidence completeness -> Confidence
  let completenessChecks = 0;
  if (sourceType === 'eml_file' || sourceType === 'raw_email') completenessChecks += 2;
  else if (sourceType === 'raw_headers') completenessChecks += 1;

  const availableAuthCount = authResults.filter((a) => a.header_status !== 'NOT_AVAILABLE').length;
  if (availableAuthCount >= 2) completenessChecks += 1;
  if (hasBody) completenessChecks += 1;
  if (hasUrls || hasAttachments) completenessChecks += 1;

  const limitations: string[] = [];
  if (availableAuthCount === 0 && sourceType !== 'url_only' && sourceType !== 'attachment_only' && sourceType !== 'body_text') {
    limitations.push('Authentication-Results headers were absent; SPF/DKIM/DMARC runtime outcomes could not be verified from headers alone.');
  }
  if (!hasBody && sourceType === 'raw_headers') {
    limitations.push('Email body was not provided; social engineering and body URL checks did not run.');
  }

  const confidence: ConfidenceLevel =
    completenessChecks >= 4 ? 'HIGH' : completenessChecks >= 2 ? 'MEDIUM' : 'LOW';

  let riskLevel: RiskLevel;
  if (activeFindings.length === 0 && completenessChecks < 1) {
    riskLevel = 'UNKNOWN';
  } else if (finalScore >= 75) {
    riskLevel = 'CRITICAL';
  } else if (finalScore >= 50) {
    riskLevel = 'HIGH';
  } else if (finalScore >= 25) {
    riskLevel = 'MEDIUM';
  } else if (finalScore > 0) {
    riskLevel = 'LOW';
  } else {
    riskLevel = 'INFORMATIONAL';
  }

  const rationale =
    breakdown.length === 0
      ? 'No suspicious indicators were triggered across the available evidence.'
      : `Risk score ${finalScore}/100 (${riskLevel}) derived from ${breakdown.filter((b) => !b.deduplicated).length} deduplicated evidence factor(s). Confidence is ${confidence} based on evidence completeness.`;

  return {
    risk_level: riskLevel,
    risk_score: riskLevel === 'UNKNOWN' ? null : finalScore,
    confidence,
    score_breakdown: breakdown,
    limitations,
    rationale,
  };
}
