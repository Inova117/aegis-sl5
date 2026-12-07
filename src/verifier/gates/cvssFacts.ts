import type { ResolvedEvidenceItem } from '../../shared/types.js';

export interface ParsedCvss31 {
  attackVector?: 'N' | 'A' | 'L' | 'P';
  attackComplexity?: 'L' | 'H';
  privilegesRequired?: 'N' | 'L' | 'H';
  userInteraction?: 'N' | 'R';
  scope?: 'U' | 'C';
  confidentiality?: 'N' | 'L' | 'H';
  integrity?: 'N' | 'L' | 'H';
  availability?: 'N' | 'L' | 'H';
}

export function parseCvss31Vector(vector?: string): ParsedCvss31 | null {
  if (!vector?.toUpperCase().startsWith('CVSS:3.')) return null;
  const parsed: ParsedCvss31 = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k === 'AV' && (v === 'N' || v === 'A' || v === 'L' || v === 'P')) parsed.attackVector = v;
    if (k === 'AC' && (v === 'L' || v === 'H')) parsed.attackComplexity = v;
    if (k === 'PR' && (v === 'N' || v === 'L' || v === 'H')) parsed.privilegesRequired = v;
    if (k === 'UI' && (v === 'N' || v === 'R')) parsed.userInteraction = v;
    if (k === 'S' && (v === 'U' || v === 'C')) parsed.scope = v;
    if (k === 'C' && (v === 'N' || v === 'L' || v === 'H')) parsed.confidentiality = v;
    if (k === 'I' && (v === 'N' || v === 'L' || v === 'H')) parsed.integrity = v;
    if (k === 'A' && (v === 'N' || v === 'L' || v === 'H')) parsed.availability = v;
  }
  return parsed;
}

/**
 * Generates exact, strictly factual CVSS 3.1 specification & CPE sentences
 * directly from live NIST NVD 2.0 / CISA KEV metadata (zero invented glosses).
 */
export function buildStructuredNvdFactSentences(ev: ResolvedEvidenceItem): string[] {
  if (ev.source !== 'ai-dc-cves' && ev.source !== 'cisa-kev') return [];
  const out: string[] = [];

  if (ev.nvdCpeProducts && ev.nvdCpeProducts.length > 0) {
    const readable = ev.nvdCpeProducts
      .slice(0, 4)
      .map((p) => p.replace(/:/g, ' ').replace(/_/g, ' '))
      .join(', ');
    out.push(`${ev.id} affects ${readable}.`);
  } else if (ev.vendor || ev.component) {
    const label = [ev.vendor, ev.component].filter(Boolean).join(' ').trim();
    if (label) out.push(`${ev.id} affects ${label}.`);
  }

  const cvss = parseCvss31Vector(ev.cvssVector);
  if (!cvss) return out;

  if (cvss.attackVector === 'L') {
    out.push(
      `${ev.id} has local attack vector (AV:L): it requires local access and is not remotely exploitable over the network or internet.`,
    );
  } else if (cvss.attackVector === 'N') {
    out.push(`${ev.id} has network attack vector (AV:N): it is remotely exploitable over the network.`);
  } else if (cvss.attackVector === 'A') {
    out.push(`${ev.id} has adjacent network attack vector (AV:A).`);
  } else if (cvss.attackVector === 'P') {
    out.push(`${ev.id} requires physical access (AV:P).`);
  }

  if (cvss.privilegesRequired === 'N') {
    out.push(`${ev.id} requires no privileges or authentication (PR:N).`);
  } else if (cvss.privilegesRequired === 'L') {
    out.push(`${ev.id} requires low non-root privileges (PR:L) and does not require root or administrative privileges.`);
  } else if (cvss.privilegesRequired === 'H') {
    out.push(`${ev.id} requires high or administrative privileges (PR:H).`);
  }

  if (cvss.userInteraction === 'R') {
    out.push(`${ev.id} requires user interaction (UI:R) and is not zero-click.`);
  } else if (cvss.userInteraction === 'N') {
    out.push(`${ev.id} requires no user interaction (UI:N).`);
  }

  if (cvss.confidentiality === 'N') {
    out.push(
      `${ev.id} has no confidentiality impact (C:N): it does not lead to information disclosure or reading data or weights from memory.`,
    );
  }
  if (cvss.integrity === 'N') {
    out.push(`${ev.id} has no integrity impact (I:N): it does not allow modifying kernel memory, files, or data.`);
  }
  if (cvss.availability === 'N') {
    out.push(`${ev.id} has no availability impact (A:N): it does not cause denial of service.`);
  }

  return out;
}

export interface BoundClause {
  text: string;
  boundEvidence: ResolvedEvidenceItem[];
  isConcessive: boolean;
}

const CLAUSE_SPLIT_RE =
  /(?:;\s+|\s*,\s*(?:but|however|though|although|whereas|while|except(?:\s+(?:that|when|where))?)\s+|\s+\b(?:but|however|although|though|whereas|except(?:\s+(?:that|when|where))?)\b\s+)/i;

const ENTITY_ID_RE = /\b(?:CVE-\d{4}-\d{4,7}|AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?|G\d{4})\b/gi;

/**
 * Decomposes a multi-clause statement into substantive sub-clauses and binds each clause
 * strictly to the specific CVE(s)/technique(s) referenced in that clause (falling back to the
 * main clause's concrete evidence when a clause uses anaphoric pronouns like "it" or "this flaw").
 */
export function decomposeClaimIntoBoundClauses(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
): BoundClause[] {
  const concrete = evidenceItems.filter((ev) => ev.source !== 'rand-sl5');
  const byId = new Map(evidenceItems.map((ev) => [ev.id.toUpperCase(), ev]));
  const rawParts = statement
    .split(CLAUSE_SPLIT_RE)
    .map((s) => s.trim())
    .filter((s) => s.length >= 8);

  if (rawParts.length <= 1) {
    return [{ text: statement.trim(), boundEvidence: concrete.length > 0 ? concrete : evidenceItems, isConcessive: false }];
  }

  const firstIds = Array.from(rawParts[0].matchAll(ENTITY_ID_RE)).map((m) => m[0].toUpperCase());
  const defaultBound =
    firstIds.length > 0
      ? firstIds.map((id) => byId.get(id)).filter((x): x is ResolvedEvidenceItem => Boolean(x))
      : concrete.length > 0
        ? concrete
        : evidenceItems;

  return rawParts.map((part, idx) => {
    const ids = Array.from(part.matchAll(ENTITY_ID_RE)).map((m) => m[0].toUpperCase());
    const bound =
      ids.length > 0
        ? ids.map((id) => byId.get(id)).filter((x): x is ResolvedEvidenceItem => Boolean(x))
        : defaultBound;
    const anchoredText =
      ids.length === 0 && bound.length > 0 && !part.toLowerCase().includes(bound[0].id.toLowerCase())
        ? `${bound[0].id}: ${part}`
        : part;
    return { text: anchoredText, boundEvidence: bound, isConcessive: idx > 0 };
  });
}
