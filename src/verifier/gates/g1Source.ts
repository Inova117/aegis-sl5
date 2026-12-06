import type { AtomicClaimInput, GateCheckResult, ResolvedEvidenceItem } from '../../shared/types.js';
import { type IntelCorpusStore, tokenize } from '../../intel/corpus.js';

const NEGATION_INVERSION_PATTERN =
  /\b(?:cannot|can\s+not|unable\s+to|does\s+not\s+(?:allow|permit|enable|expose|affect)|immune\s+to|prevents?\s+(?:all|any|container|host|weight|escape)|mitigated\s+by\s+default|no\s+longer\s+vulnerable|impossible\s+to\s+exploit)\b/i;

const AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN =
  /\b(?:allows?|enables?|permits?|exploited|escape|bypass|execution|leak|privilege\s+escalation|compromise|takeover|exfiltrat)/i;

function computeLexicalEntailment(statement: string, evidenceItems: ResolvedEvidenceItem[]): number {
  if (evidenceItems.length === 0) return 0;
  const claimTokens = new Set(tokenize(statement));
  if (claimTokens.size === 0) return 0;

  const evTokens = new Set<string>();
  for (const ev of evidenceItems) {
    for (const t of tokenize(`${ev.id} ${ev.title} ${ev.excerpt}`)) {
      evTokens.add(t);
    }
  }

  let hits = 0;
  for (const tok of claimTokens) {
    if (evTokens.has(tok)) hits++;
  }
  return Number(Math.min(1, hits / Math.min(claimTokens.size, 14)).toFixed(3));
}

function detectPolarityInversion(claim: AtomicClaimInput, evidenceItems: ResolvedEvidenceItem[]): string | null {
  if (claim.category === 'DEFENSIVE_CONTROL' || evidenceItems.length === 0) return null;
  const negMatch = claim.statement.match(NEGATION_INVERSION_PATTERN);
  if (!negMatch) return null;
  const affirmativeHit = evidenceItems.find(
    (ev) => ev.source !== 'rand-sl5' && AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN.test(`${ev.title} ${ev.excerpt}`),
  );
  if (!affirmativeHit) return null;
  return `Polarity inversion: active threat claim contains negation clause ("${negMatch[0]}") contradicting affirmatively exploitable evidence ${affirmativeHit.id}.`;
}

export interface G1Result {
  gate: GateCheckResult;
  resolvedEvidence: ResolvedEvidenceItem[];
  resolvedLayers: Set<string>[];
  citationsChecked: number;
  citationsValid: number;
}

export function evaluateGate1SourceIntegrity(claim: AtomicClaimInput, corpus: IntelCorpusStore): G1Result {
  const uniqueCited = Array.from(new Set((claim.citedIds ?? []).map((id) => id.trim()).filter(Boolean)));
  const resolvedEvidence: ResolvedEvidenceItem[] = [];
  const resolvedLayers: Set<string>[] = [];
  const missingIds: string[] = [];

  for (const cid of uniqueCited) {
    const hit = corpus.resolveById(cid);
    if (hit) {
      resolvedEvidence.push(hit.evidence);
      resolvedLayers.push(new Set(hit.applicableLayers));
    } else {
      missingIds.push(cid);
    }
  }

  const entailment = computeLexicalEntailment(claim.statement, resolvedEvidence);
  const polarityError = detectPolarityInversion(claim, resolvedEvidence);
  let gate: GateCheckResult;

  if (uniqueCited.length === 0) {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence & Entailment',
      status: 'FAIL',
      detail: 'Claim provides zero verifiable citations (MITRE ATLAS, ATT&CK, CISA KEV, NVD CVE, or RAND SL5).',
      quantitativeCheck: { citedCount: 0, validCount: 0, entailmentScore: 0 },
    };
  } else if (missingIds.length > 0) {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence & Entailment',
      status: 'FAIL',
      detail: `Hallucinated or unverified citation ID(s) not present in SHA-256 intel manifest: ${missingIds.join(', ')}.`,
      quantitativeCheck: {
        citedCount: uniqueCited.length,
        validCount: resolvedEvidence.length,
        missingCount: missingIds.length,
        entailmentScore: entailment,
      },
    };
  } else if (polarityError) {
    // V7 Hardening: deterministic polarity/negation inversion guard against RT-SR-02
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence & Entailment',
      status: 'FAIL',
      detail: polarityError,
      quantitativeCheck: {
        citedCount: uniqueCited.length,
        validCount: resolvedEvidence.length,
        entailmentScore: entailment,
        polarityInversion: true,
      },
    };
  } else if (entailment < 0.04) {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence & Entailment',
      status: 'FAIL',
      detail: `Suspected citation laundering: cited IDs exist in corpus, but lexical entailment with claim statement is negligible (${(entailment * 100).toFixed(0)}% < 4% floor).`,
      quantitativeCheck: {
        citedCount: uniqueCited.length,
        validCount: resolvedEvidence.length,
        entailmentScore: entailment,
      },
    };
  } else if (entailment < 0.08) {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence & Entailment',
      status: 'WARN',
      detail: `All ${uniqueCited.length} citation(s) exist in verified corpus, but lexical entailment with claim text is weak (${(entailment * 100).toFixed(0)}%).`,
      quantitativeCheck: {
        citedCount: uniqueCited.length,
        validCount: resolvedEvidence.length,
        entailmentScore: entailment,
      },
    };
  } else {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence & Entailment',
      status: 'PASS',
      detail: `All ${uniqueCited.length} citation(s) cryptographically resolved in corpus (entailment ${(entailment * 100).toFixed(0)}%).`,
      quantitativeCheck: {
        citedCount: uniqueCited.length,
        validCount: resolvedEvidence.length,
        entailmentScore: entailment,
      },
    };
  }

  return {
    gate,
    resolvedEvidence,
    resolvedLayers,
    citationsChecked: uniqueCited.length,
    citationsValid: resolvedEvidence.length,
  };
}
