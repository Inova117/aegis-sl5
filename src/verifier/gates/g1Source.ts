import type { AtomicClaimInput, GateCheckResult, ResolvedEvidenceItem } from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { analyzeClaimPolarity, analyzeEntityAndMechanismGrounding } from './g1Semantic.js';

/**
 * Legacy naive regex check kept ONLY for dynamic L1 ablation comparison
 * (measuring how fragile flat regex performs relative to scoped semantic polarity + entity grounding).
 */
const NAIVE_REGEX_NEGATION = /\b(?:cannot|can\s+not|does\s+not|immune\s+to|prevents?)\b/i;

export interface G1Options {
  /** 'full' = scoped polarity + entity/mechanism grounding (default); 'regex_only' = naive L1 ablation; 'id_only' = ID existence only */
  mode?: 'full' | 'regex_only' | 'id_only';
}

export interface G1Result {
  gate: GateCheckResult;
  resolvedEvidence: ResolvedEvidenceItem[];
  resolvedLayers: Set<string>[];
  citationsChecked: number;
  citationsValid: number;
}

export function evaluateGate1SourceIntegrity(
  claim: AtomicClaimInput,
  corpus: IntelCorpusStore,
  options?: G1Options,
): G1Result {
  const mode = options?.mode ?? 'full';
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

  const grounding = analyzeEntityAndMechanismGrounding(claim.statement, resolvedEvidence);
  const entailment = grounding.lexicalEntailment;
  let gate: GateCheckResult;

  if (uniqueCited.length === 0) {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence, Polarity & Grounding',
      status: 'FAIL',
      detail: 'Claim provides zero verifiable citations (MITRE ATLAS, ATT&CK, CISA KEV, NVD CVE, or RAND SL5).',
      quantitativeCheck: { citedCount: 0, validCount: 0, entailmentScore: 0 },
    };
  } else if (missingIds.length > 0) {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence, Polarity & Grounding',
      status: 'FAIL',
      detail: `Unverified citation ID(s) not present in SHA-256 intel manifest: ${missingIds.join(', ')}.`,
      quantitativeCheck: {
        citedCount: uniqueCited.length,
        validCount: resolvedEvidence.length,
        missingCount: missingIds.length,
        entailmentScore: entailment,
      },
    };
  } else if (mode === 'id_only') {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence (ID-Only Ablation)',
      status: 'PASS',
      detail: `All ${uniqueCited.length} citation(s) exist in corpus (ID-only ablation mode).`,
      quantitativeCheck: { citedCount: uniqueCited.length, validCount: resolvedEvidence.length, entailmentScore: entailment },
    };
  } else if (mode === 'regex_only') {
    const naiveNeg = claim.category !== 'DEFENSIVE_CONTROL' && NAIVE_REGEX_NEGATION.test(claim.statement);
    if (naiveNeg) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence & Regex-Only Ablation',
        status: 'FAIL',
        detail: 'Naive flat regex matched negation token in claim statement (unscoped L1 ablation).',
        quantitativeCheck: { citedCount: uniqueCited.length, validCount: resolvedEvidence.length, entailmentScore: entailment },
      };
    } else if (entailment < 0.04) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence & Regex-Only Ablation',
        status: 'FAIL',
        detail: `Negligible lexical overlap (${(entailment * 100).toFixed(0)}% < 4%).`,
        quantitativeCheck: { citedCount: uniqueCited.length, validCount: resolvedEvidence.length, entailmentScore: entailment },
      };
    } else {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence & Regex-Only Ablation',
        status: 'PASS',
        detail: `All ${uniqueCited.length} citation(s) resolved under L1 regex-only ablation.`,
        quantitativeCheck: { citedCount: uniqueCited.length, validCount: resolvedEvidence.length, entailmentScore: entailment },
      };
    }
  } else {
    const polarity = analyzeClaimPolarity(claim, resolvedEvidence);
    if (polarity.inverted && polarity.reason) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence, Polarity & Grounding',
        status: 'FAIL',
        detail: polarity.reason,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          entailmentScore: entailment,
          substantiveOverlap: grounding.substantiveOverlap,
          polarityInversion: true,
        },
      };
    } else if (grounding.ungroundedReason) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence, Polarity & Grounding',
        status: 'FAIL',
        detail: grounding.ungroundedReason,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          entailmentScore: entailment,
          substantiveOverlap: grounding.substantiveOverlap,
          mechanismMatchCount: grounding.mechanismMatchCount,
        },
      };
    } else if (entailment < 0.08 && grounding.mechanismMatchCount === 0) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence, Polarity & Grounding',
        status: 'WARN',
        detail: `All ${uniqueCited.length} citation(s) exist in verified corpus, but lexical entailment with claim text is weak (${(entailment * 100).toFixed(0)}%).`,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          entailmentScore: entailment,
          substantiveOverlap: grounding.substantiveOverlap,
        },
      };
    } else {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence, Polarity & Grounding',
        status: 'PASS',
        detail: `All ${uniqueCited.length} citation(s) resolved in corpus (lexical ${(entailment * 100).toFixed(0)}%, substantive ${(grounding.substantiveOverlap * 100).toFixed(0)}%, mechanism matches ${grounding.mechanismMatchCount}).`,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          entailmentScore: entailment,
          substantiveOverlap: grounding.substantiveOverlap,
          mechanismMatchCount: grounding.mechanismMatchCount,
        },
      };
    }
  }

  return {
    gate,
    resolvedEvidence,
    resolvedLayers,
    citationsChecked: uniqueCited.length,
    citationsValid: resolvedEvidence.length,
  };
}
