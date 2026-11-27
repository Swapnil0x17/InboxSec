import type { CopilotCitation } from '../types.ts';
import type { ControlledInvestigationContext } from './investigationContext.ts';
import { scrubSecretsFromError } from './secretManager.ts';

export function validateAndGroundCopilotResponse(
  rawText: string,
  ctx: ControlledInvestigationContext,
  activeSecret?: string | null
): {
  content: string;
  citations: CopilotCitation[];
  strippedInvalidRefs: string[];
} {
  let content = scrubSecretsFromError((rawText || '').trim(), activeSecret);

  const validShortIdMap = new Map(ctx.findings.map((f) => [f.short_id.toLowerCase(), f]));
  const validFullIdMap = new Map(ctx.findings.map((f) => [f.id.toLowerCase(), f]));

  const citations: CopilotCitation[] = [];
  const seenFindingIds = new Set<string>();
  const strippedInvalidRefs: string[] = [];

  // Check bracketed IDs such as [ab12cd34] or [finding:ab12cd34]
  content = content.replace(/\[(?:finding:)?([a-f0-9-]{6,36})\]/gi, (fullMatch, token: string) => {
    const key = token.toLowerCase();
    const matched = validShortIdMap.get(key) || validFullIdMap.get(key);
    if (!matched) {
      strippedInvalidRefs.push(fullMatch);
      return '[unverified-ref-removed]';
    }
    if (!seenFindingIds.has(matched.id)) {
      seenFindingIds.add(matched.id);
      citations.push({
        finding_id: matched.id,
        evidence_ref: matched.evidence_ref,
        label: `[${matched.short_id}] ${matched.title}`,
        category: matched.category,
      });
    }
    return `[${matched.short_id}]`;
  });

  // Also link citations if the response explicitly mentions evidence_ref strings or defanged URLs
  const lowerContent = content.toLowerCase();
  for (const f of ctx.findings) {
    if (seenFindingIds.has(f.id)) continue;
    if (f.evidence_ref && f.evidence_ref.length > 4 && lowerContent.includes(f.evidence_ref.toLowerCase())) {
      seenFindingIds.add(f.id);
      citations.push({
        finding_id: f.id,
        evidence_ref: f.evidence_ref,
        label: `[${f.short_id}] ${f.title}`,
        category: f.category,
      });
    }
  }

  for (const u of ctx.urls) {
    if (lowerContent.includes(u.domain.toLowerCase()) || lowerContent.includes(u.defanged_url.toLowerCase())) {
      if (!citations.some((c) => c.evidence_ref === u.defanged_url)) {
        citations.push({
          evidence_ref: u.defanged_url,
          label: `URL: ${u.defanged_url} (${u.risk_level})`,
          category: 'URL Intelligence',
        });
      }
    }
  }

  for (const a of ctx.attachments) {
    if (lowerContent.includes(a.safe_filename.toLowerCase()) || lowerContent.includes(a.sha256.slice(0, 12).toLowerCase())) {
      if (!citations.some((c) => c.evidence_ref === a.safe_filename)) {
        citations.push({
          evidence_ref: a.safe_filename,
          label: `Attachment: ${a.safe_filename} (${a.risk_level})`,
          category: 'Attachment Lab',
        });
      }
    }
  }

  return {
    content,
    citations: citations.slice(0, 10),
    strippedInvalidRefs,
  };
}
