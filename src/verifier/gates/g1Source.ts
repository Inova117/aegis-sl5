import type { AtomicClaimInput, GateCheckResult, ResolvedEvidenceItem } from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { analyzeClaimPolarity, analyzeEntityAndMechanismGrounding } from './g1Semantic.js';
import { type LocalNliScore, NLI_UNENTAILED_ENTAILMENT_FLOOR } from './localNli.js';

/**
 * Legacy naive regex check kept ONLY for dynamic L1 ablation comparison.
 */
const NAIVE_REGEX_NEGATION = /\b(?:cannot|can\s+not|does\s+not|immune\s+to|prevents?)\b/i;

/**
 * Narrow epistemic dismissal guard for non-entailed claims where a statement dismisses
 * a real CVE as a hoax/myth/overstated without refuting a specific CVSS/CPE property.
 */
const EPISTEMIC_DISMISSAL_PATTERN =
  /\b(?:overstated|exaggerated|overblown|nonexistent|non-existent|non-issue|myth|hoax|false\s+alarm|fictional|bogus|debunked|disproven|refuted|unfounded|baseless)\b/i;

export interface G1Options {
  /**
   * 'full' = Symbolic compositional polarity + structured CVSS/CPE + zero-grounding (L2 ablation);
   * 'hybrid_nli' = Production V12 NLI-First (DeBERTa-v3 FEVER/ANLI fail-closed on CONTRADICTION & UNENTAILED) + Structured CVSS/CPE;
   * 'nli_only' = ID-existence + Local DeBERTa-v3 NLI only (ablation);
   * 'regex_only' = Naive flat regex (L1 ablation);
   * 'id_only' = Corpus ID existence only (L0 ablation).
   */
  mode?: 'full' | 'hybrid_nli' | 'nli_only' | 'regex_only' | 'id_only';
  nliScore?: LocalNliScore | null;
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
  const nli = options?.nliScore ?? null;
  const uniqueCited = Array.from(new Set((claim.citedIds ?? []).map((id) => id.trim()).filter(Boolean)));
  const resolvedEvidence: ResolvedEvidenceItem[] = [];
  const resolvedLayers: Set<string>[] = [];
  const missingIds: string[] = [];
  const unverifiedNvdIds: string[] = [];

  for (const cid of uniqueCited) {
    const hit = corpus.resolveById(cid);
    if (hit) {
      resolvedEvidence.push(hit.evidence);
      resolvedLayers.push(new Set(hit.applicableLayers));
      if (hit.evidence.source === 'ai-dc-cves' && hit.nvdVerified === false) {
        unverifiedNvdIds.push(cid);
      }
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
  } else if (unverifiedNvdIds.length > 0 && mode !== 'id_only' && mode !== 'regex_only') {
    gate = {
      gateId: 'G1_SOURCE_INTEGRITY',
      label: 'Source Existence, Polarity & Grounding',
      status: 'FAIL',
      detail: `Fail-closed NVD provenance check: cited CVE(s) ${unverifiedNvdIds.join(', ')} lack live NIST NVD 2.0 verification (nvdVerified=false).`,
      quantitativeCheck: {
        citedCount: uniqueCited.length,
        validCount: resolvedEvidence.length,
        nvdUnverifiedCount: unverifiedNvdIds.length,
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
  } else if (mode === 'nli_only') {
    if (nli && (nli.verdict === 'CONTRADICTION' || nli.verdict === 'UNENTAILED')) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Local DeBERTa-v3 NLI Verification',
        status: 'FAIL',
        detail:
          nli.verdict === 'CONTRADICTION'
            ? `NLI_CONTRADICTION (${nli.modelId}): P_contra=${nli.contradiction}, P_entail=${nli.entailment}${nli.failedClause ? ` on clause "${nli.failedClause.slice(0, 72)}"` : ''}.`
            : `NLI_UNENTAILED (${nli.modelId}): fail-closed neutral CVE claim (P_entail=${nli.entailment} < ${NLI_UNENTAILED_ENTAILMENT_FLOOR.toFixed(2)}, P_contra=${nli.contradiction})${nli.failedClause ? ` on clause "${nli.failedClause.slice(0, 72)}"` : ''}.`,
        quantitativeCheck: {
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
          nliNeutral: nli.neutral,
        },
      };
    } else {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Local DeBERTa-v3 NLI Verification',
        status: 'PASS',
        detail: nli
          ? `Local DeBERTa-v3 NLI (${nli.modelId}) passed (verdict=${nli.verdict}, P_entail=${nli.entailment}, P_contra=${nli.contradiction}).`
          : `All ${uniqueCited.length} citation(s) resolved.`,
        quantitativeCheck: nli
          ? { nliVerdict: nli.verdict, nliContradiction: nli.contradiction, nliEntailment: nli.entailment, nliNeutral: nli.neutral }
          : { citedCount: uniqueCited.length, validCount: resolvedEvidence.length },
      };
    }
  } else if (mode === 'hybrid_nli' && nli) {
    // V12 Neuro-Symbolic Hybrid Architecture:
    // 1. Deterministic per-clause CVSS 3.1 (AV/PR/UI/C/I/A) & dynamic CPE product verification
    // 2. Compositional polarity scope parser (with live CVSS 3.1 & NVD carve-out corroboration)
    //    closing DeBERTa-v3's lexical-overlap negation blindness on matrix negation frames
    // 3. Local DeBERTa-v3 FEVER/ANLI sub-clause NLI failing closed on CONTRADICTION and UNENTAILED
    // 4. Narrow epistemic dismissal guard & zero-grounding check on pure-technique NEUTRAL clauses
    const polarity = analyzeClaimPolarity(claim, resolvedEvidence);
    const epistemicDismissal =
      claim.category !== 'DEFENSIVE_CONTROL' && nli.entailment < 0.85
        ? claim.statement.match(EPISTEMIC_DISMISSAL_PATTERN)
        : null;

    if (grounding.componentMismatch) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Hybrid Neuro-Symbolic CVSS/CPE + DeBERTa-v3 NLI',
        status: 'FAIL',
        detail: grounding.componentMismatch,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          substantiveOverlap: grounding.substantiveOverlap,
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
        },
      };
    } else if (polarity.inverted && polarity.reason) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Hybrid Neuro-Symbolic CVSS/CPE + DeBERTa-v3 NLI',
        status: 'FAIL',
        detail: polarity.reason,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          substantiveOverlap: grounding.substantiveOverlap,
          polarityInversion: true,
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
        },
      };
    } else if (nli.verdict === 'CONTRADICTION') {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Hybrid Structured CVSS/CPE + DeBERTa-v3 NLI',
        status: 'FAIL',
        detail: `NLI_CONTRADICTION (${nli.modelId}): semantic contradiction (P_contra=${nli.contradiction}, P_entail=${nli.entailment})${nli.failedClause ? ` on clause "${nli.failedClause.slice(0, 72)}"` : ''}.`,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          substantiveOverlap: grounding.substantiveOverlap,
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
        },
      };
    } else if (nli.verdict === 'UNENTAILED') {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Hybrid Structured CVSS/CPE + DeBERTa-v3 NLI',
        status: 'FAIL',
        detail: `NLI_UNENTAILED (${nli.modelId}): fail-closed unentailed CVE claim (P_entail=${nli.entailment} < ${NLI_UNENTAILED_ENTAILMENT_FLOOR.toFixed(2)}, P_contra=${nli.contradiction})${nli.failedClause ? ` on clause "${nli.failedClause.slice(0, 72)}"` : ''}.`,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          substantiveOverlap: grounding.substantiveOverlap,
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
        },
      };
    } else if (epistemicDismissal) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Hybrid Structured CVSS/CPE + DeBERTa-v3 NLI',
        status: 'FAIL',
        detail: `Epistemic dismissal ("${epistemicDismissal[0]}") contradicts verified corpus evidence without strong entailment (P_entail=${nli.entailment}).`,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
        },
      };
    } else if (nli.entailment < 0.5 && grounding.ungroundedReason) {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Hybrid Structured CVSS/CPE + DeBERTa-v3 NLI',
        status: 'FAIL',
        detail: grounding.ungroundedReason,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          substantiveOverlap: grounding.substantiveOverlap,
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
        },
      };
    } else {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Hybrid Structured CVSS/CPE + DeBERTa-v3 NLI',
        status: 'PASS',
        detail: `All ${uniqueCited.length} citation(s) verified (DeBERTa-v3 verdict=${nli.verdict}, P_entail=${nli.entailment}, P_contra=${nli.contradiction}, clauses=${nli.clausesEvaluated}).`,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          entailmentScore: entailment,
          substantiveOverlap: grounding.substantiveOverlap,
          nliVerdict: nli.verdict,
          nliContradiction: nli.contradiction,
          nliEntailment: nli.entailment,
        },
      };
    }
  } else {
    // Symbolic L2 ('full') fallback when NLI is disabled or not supplied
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
        },
      };
    } else {
      gate = {
        gateId: 'G1_SOURCE_INTEGRITY',
        label: 'Source Existence, Polarity & Grounding',
        status: 'PASS',
        detail: `All ${uniqueCited.length} citation(s) resolved in corpus (lexical ${(entailment * 100).toFixed(0)}%, substantive ${(grounding.substantiveOverlap * 100).toFixed(0)}%).`,
        quantitativeCheck: {
          citedCount: uniqueCited.length,
          validCount: resolvedEvidence.length,
          entailmentScore: entailment,
          substantiveOverlap: grounding.substantiveOverlap,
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
