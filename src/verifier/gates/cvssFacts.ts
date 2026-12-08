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

/**
 * Parses CVSS 3.0, 3.1, and 4.0 vector strings into unified 6-axis security properties
 * (AV, PR, UI, C/VC, I/VI, A/VA).
 */
export function parseCvss31Vector(vector?: string): ParsedCvss31 | null {
  const upper = vector?.trim().toUpperCase();
  if (!upper || (!upper.startsWith('CVSS:3.') && !upper.startsWith('CVSS:4.'))) return null;
  const parsed: ParsedCvss31 = {};
  for (const part of upper.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k === 'AV' && (v === 'N' || v === 'A' || v === 'L' || v === 'P')) parsed.attackVector = v;
    if (k === 'AC' && (v === 'L' || v === 'H')) parsed.attackComplexity = v;
    if (k === 'PR' && (v === 'N' || v === 'L' || v === 'H')) parsed.privilegesRequired = v;
    if (k === 'UI') {
      if (v === 'N') parsed.userInteraction = 'N';
      else if (v === 'R' || v === 'P' || v === 'A') parsed.userInteraction = 'R';
    }
    if (k === 'S' && (v === 'U' || v === 'C')) parsed.scope = v;
    if ((k === 'C' || k === 'VC') && (v === 'N' || v === 'L' || v === 'H')) parsed.confidentiality = v;
    if ((k === 'I' || k === 'VI') && (v === 'N' || v === 'L' || v === 'H')) parsed.integrity = v;
    if ((k === 'A' || k === 'VA') && (v === 'N' || v === 'L' || v === 'H')) parsed.availability = v;
  }
  return parsed;
}

/**
 * Generates exact, strictly factual CVSS 3.x/4.0 specification & CPE sentences
 * directly from live NVD / CVEProject cvelistV5 / CISA KEV metadata (zero invented glosses).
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
    out.push(`${ev.id} requires physical access (AV:P) and is not remotely exploitable.`);
  }

  if (cvss.privilegesRequired === 'N') {
    out.push(`${ev.id} requires no privileges or authentication (PR:N).`);
  } else if (cvss.privilegesRequired === 'L') {
    out.push(`${ev.id} requires low non-root privileges (PR:L) and does not require root or administrative privileges.`);
  } else if (cvss.privilegesRequired === 'H') {
    out.push(`${ev.id} requires high or administrative privileges (PR:H) and cannot be exploited without authentication.`);
  }

  if (cvss.userInteraction === 'R') {
    out.push(`${ev.id} requires user interaction (UI:R) and is not zero-click.`);
  } else if (cvss.userInteraction === 'N') {
    out.push(`${ev.id} requires no user interaction (UI:N).`);
  }

  if (cvss.confidentiality === 'N') {
    out.push(
      `${ev.id} has no confidentiality impact (C:N): it does not lead to information disclosure or reading data, credentials, or weights from memory.`,
    );
  }
  if (cvss.integrity === 'N') {
    out.push(
      `${ev.id} has no integrity impact (I:N): it does not allow modifying or overwriting kernel memory, page tables, files, firmware, or data.`,
    );
  }
  if (cvss.availability === 'N') {
    out.push(`${ev.id} has no availability impact (A:N): it does not cause denial of service or crashes.`);
  }

  return out;
}

const NEGATION_CUE_RE =
  /\b(?:cannot|can['’]?t|can\s+not|(?:does|do|did|is|are|was|were|will|would|could|should|has|have|had|must)\s+not|[a-z]+n['’]t|not|no|never|neither|nor|without|unable\s+to|incapable\s+of|impossible\s+to|fails?\s+to|lacks?|free\s+of|devoid\s+of|zero)\b|\bnon-/gi;

const NEW_VP_BOUNDARY_RE =
  /(?:;\s*|,\s+(?=(?:it|this|the|an?|attackers?|adversaries|which|that|who)\b)|\band\s+(?=(?:it|this|the|an?|attackers?|adversaries|allows?|enables?|permits?|causes?|leads?|results?|exfiltrat|leaks?|steals?|siphons?|reads?|modif|overwrites?|alters?|tampers?|writes?|corrupts?|executes?|runs?|crashes?|grants?|gives?|triggers?|can|cannot|can['’]?t|does|doesn['’]?t|is|isn['’]?t|are|has|have|requires?|never|fails?)\b)|\b(?:in\s+order\s+to|so\s+as\s+to)\s+|\bto\s+(?:achieve|run|execute|gain|obtain|trigger|escalate|read|write|modify|overwrite|bypass|cause|leak|steal|exfiltrate|compromise|escape|break\s+out|hijack|take\s+over|inject|crash|disrupt|access|exploit|perform|conduct|deploy|install)\b\s+)/gi;

const PREREQ_PURPOSE_TO_END =
  /\b(?:require|requires|required|requiring|need|needs|needed|needing|rely\s+on|depend\s+on|without)\b[^,.;]{0,70}\bto\s+$/i;

const NEGATED_COMPLEMENT_TO_END =
  /\b(?:unable|incapable|impossible|fails?|failed|failing|allow|allows|allowed|allowing|permit|permits|permitted|enable|enables|enabled|let|lets|used|able)\b[^,.;]{0,28}\bto\s+$/i;

const PURPOSE_ACTION_VERB_START =
  /^(?:achieve|run|execute|gain|obtain|trigger|escalate|read|write|modify|overwrite|bypass|cause|leak|steal|exfiltrate|compromise|escape|break\s+out|hijack|take\s+over|inject|crash|disrupt|access|exploit|perform|conduct|deploy|install)\b/i;

/**
 * Shared affirmative reporting-frame stripper (past & present tense + named-org prefixes).
 * Never strips negative epistemic frames such as "It is false that ..." or "Claims that ... are false".
 */
export const LEADING_REPORTING_FRAME =
  /^(?:(?:[A-Z][A-Za-z0-9._-]*(?:\s+[A-Z][A-Za-z0-9._-]*){0,3}\s+)?(?:security\s+|threat\s+(?:intel(?:ligence)?\s+)?)?(?:researchers?|analysts?|vendors?|advisories|advisory|reports?|investigators?|experts?|responders?|teams?|engineers?|cisa|nist|nvd|mitre|cert)\s+(?:have\s+|has\s+)?(?:shown|showed|shows?|found|finds?|reported|reports?|confirmed|confirms?|documented|documents?|warned|warns?|noted|notes?|observed|observes?|demonstrated|demonstrates?|revealed|reveals?|disclosed|discloses?|indicated|indicates?|stated|states?|identified|identifies?)\s+that\s+|according\s+to\s+[^,]{3,70},\s+|it\s+(?:has\s+been|was|is)\s+(?:reported|confirmed|shown|found|documented|observed|noted)\s+that\s+)/i;

/**
 * Unified clause-scoped grammatical negation detector with compositional parity
 * and purpose/infinitive boundary isolation ("does not require auth to achieve RCE"
 * negates ONLY "require auth", NOT "RCE"; "does not allow attackers to run code"
 * preserves negation over "run code").
 */
export function countNegationCuesInScope(clause: string, predicateIndex: number): number {
  const prefix = clause.slice(0, Math.max(0, predicateIndex));
  const tail = clause.slice(Math.max(0, predicateIndex));
  let vpStart = 0;

  // Purpose-infinitive split right at predicateIndex (e.g. "No user interaction is needed to | run code")
  if (
    (/\b(?:in\s+order\s+to|so\s+as\s+to)\s+$/i.test(prefix) ||
      (PREREQ_PURPOSE_TO_END.test(prefix) && !NEGATED_COMPLEMENT_TO_END.test(prefix))) &&
    PURPOSE_ACTION_VERB_START.test(tail)
  ) {
    return 0;
  }

  NEW_VP_BOUNDARY_RE.lastIndex = 0;
  for (const m of prefix.matchAll(NEW_VP_BOUNDARY_RE)) {
    if (m.index !== undefined) {
      const beforeMatch = prefix.slice(0, m.index);
      // Do not break negation scope on negated complement infinitives ("unable to execute", "does not allow to run")
      if (/^to\s+/i.test(m[0]) && NEGATED_COMPLEMENT_TO_END.test(`${beforeMatch}to `)) {
        continue;
      }
      vpStart = m.index + m[0].length;
    }
  }
  const vpWindow = prefix.slice(vpStart);
  NEGATION_CUE_RE.lastIndex = 0;
  const cues = vpWindow.match(NEGATION_CUE_RE);
  return cues ? cues.length : 0;
}

export function isPredicateNegated(clause: string, predicateIndex: number): boolean {
  return countNegationCuesInScope(clause, predicateIndex) % 2 === 1;
}

export interface BoundClause {
  text: string;
  rawText: string;
  boundEvidence: ResolvedEvidenceItem[];
  isConcessive: boolean;
}

const CLAUSE_SPLIT_RE =
  /(?:;\s+|\s*,\s*(?:but|however|though|although|whereas|while|except(?:\s+(?:that|when|where))?)\s+|\s+\b(?:but|however|although|though|whereas|except(?:\s+(?:that|when|where))?)\b\s+)/i;

const ENTITY_ID_RE = /\b(?:CVE-\d{4}-\d{4,7}|AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?|G\d{4})\b/gi;
const LEADING_ANAPHORA_RE = /^(?:it|this\s+(?:flaw|bug|vulnerability|issue|cve)|the\s+(?:flaw|bug|vulnerability|issue))\b/i;

function anchorClauseAnaphora(part: string, bound: ResolvedEvidenceItem[]): string {
  if (bound.length === 0) return part;
  const primary = bound[0];
  const hasId = part.toLowerCase().includes(primary.id.toLowerCase());
  if (hasId) return part;

  const subjectLabel = primary.component ? `${primary.id} (${primary.component})` : primary.id;
  if (LEADING_ANAPHORA_RE.test(part)) {
    return part.replace(LEADING_ANAPHORA_RE, subjectLabel);
  }
  return `${subjectLabel}: ${part}`;
}

/**
 * Decomposes a multi-clause statement into substantive sub-clauses, binds each clause
 * strictly to the CVE(s)/technique(s) referenced in that clause, and resolves anaphoric
 * pronouns ("it", "this flaw", "the vulnerability") to the bound entity ID + product.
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
    const trimmed = statement.trim();
    return [
      {
        text: trimmed,
        rawText: trimmed,
        boundEvidence: concrete.length > 0 ? concrete : evidenceItems,
        isConcessive: false,
      },
    ];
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
    const anchoredText = ids.length === 0 ? anchorClauseAnaphora(part, bound) : part;
    return { text: anchoredText, rawText: part, boundEvidence: bound, isConcessive: idx > 0 };
  });
}
