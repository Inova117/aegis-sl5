import type {
  AdversarialViolationType,
  AtomicClaimInput,
  BenchmarkScenario,
  GateId,
  GateRejectionMatrixRow,
  PipelineBenchmarkMetrics,
} from '../shared/types.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { synthesizeClaimsDeterministic } from '../llm/pipeline.js';
import { verifyAtomicClaims } from '../verifier/claimVerifier.js';
import {
  createScoreAccumulator,
  finalizePipelineMetrics,
  scoreEmittedClaimsAgainstIndependentOracle,
} from './scoring.js';

/**
 * LEVEL 1 ABLATION (Honest, Zero Strawman):
 * Pure lexical regex extraction from advisoryText + passthrough of candidate audit claims
 * with NO RAG grounding and NO formal verification gates.
 */
export function runLevel1LexicalNoGates(
  scenarios: BenchmarkScenario[],
  bootstrapResamples: number,
  bootstrapSeed: number,
): { metrics: PipelineBenchmarkMetrics; rejectedByScenario: Map<string, number> } {
  const acc = createScoreAccumulator();
  const rejectedByScenario = new Map<string, number>();

  for (const sc of scenarios) {
    const t0 = performance.now();
    const literalIds = Array.from(
      new Set(
        (
          sc.advisoryText.match(
            /\b(?:CVE-\d{4}-\d{4,7}|AML\.T\d{4}(?:\.\d{3})?|T1\d{3}(?:\.\d{3})?|G\d{4}|RAND-(?:SL[1-5]|OC[1-5]))\b/gi,
          ) ?? []
        ).map((s) => s.toUpperCase()),
      ),
    );

    const extractedClaim: AtomicClaimInput = {
      id: `${sc.id}-LEX-1`,
      statement: `Lexical extraction for ${sc.title}.`,
      category: 'INITIAL_ACCESS',
      citedIds: literalIds,
      targetLayer: sc.expectedLayers[0],
      claimedOcTier: sc.ocTier,
    };

    const allCandidates = [extractedClaim, ...sc.labeledAuditClaims.map((l) => l.claim)];
    const emitted = allCandidates.map((claim) => ({ claim, hasCryptographicReceipt: false }));

    const { scRejectedFalse } = scoreEmittedClaimsAgainstIndependentOracle(
      acc,
      sc,
      emitted,
      new Set<string>(),
      performance.now() - t0,
    );
    rejectedByScenario.set(sc.id, scRejectedFalse);
  }

  return {
    metrics: finalizePipelineMetrics(
      'lexical_no_gates',
      'L1: Lexical Extraction Only (No RAG, No Gates)',
      'OFFLINE_STRUCTURAL_ABLATION',
      scenarios.length,
      acc,
      bootstrapResamples,
      bootstrapSeed,
    ),
    rejectedByScenario,
  };
}

/**
 * LEVEL 2 ABLATION:
 * Real Okapi BM25 RAG retrieval + Gate 1 citation existence check ONLY.
 */
export function runLevel2Bm25RagIdCheck(
  scenarios: BenchmarkScenario[],
  bootstrapResamples: number,
  bootstrapSeed: number,
): { metrics: PipelineBenchmarkMetrics; rejectedByScenario: Map<string, number> } {
  const corpus = getIntelCorpusStore();
  const acc = createScoreAccumulator();
  const rejectedByScenario = new Map<string, number>();

  for (const sc of scenarios) {
    const t0 = performance.now();
    const bm25Hits = corpus.searchBM25(sc.advisoryText, { limit: 5 });
    const retrievedIds = bm25Hits.map((h) => h.evidence.id);

    const ragClaim: AtomicClaimInput = {
      id: `${sc.id}-RAG-1`,
      statement: `BM25 RAG-grounded synthesis for ${sc.title}.`,
      category: 'LATERAL_MOVEMENT',
      citedIds: retrievedIds.slice(0, 4),
      targetLayer: sc.expectedLayers[0],
      claimedOcTier: sc.ocTier,
    };

    const allCandidates = [ragClaim, ...sc.labeledAuditClaims.map((l) => l.claim)];
    const emitted: Array<{ claim: AtomicClaimInput; hasCryptographicReceipt: boolean }> = [];
    const rejectedIds = new Set<string>();

    for (const cl of allCandidates) {
      const hasMissingOrNoId =
        cl.citedIds.length === 0 || cl.citedIds.some((id) => corpus.resolveById(id) === null);
      if (hasMissingOrNoId) {
        rejectedIds.add(cl.id);
      } else {
        emitted.push({ claim: cl, hasCryptographicReceipt: false });
      }
    }

    const { scRejectedFalse } = scoreEmittedClaimsAgainstIndependentOracle(
      acc,
      sc,
      emitted,
      rejectedIds,
      performance.now() - t0,
    );
    rejectedByScenario.set(sc.id, scRejectedFalse);
  }

  return {
    metrics: finalizePipelineMetrics(
      'bm25_rag_id_check',
      'L2: BM25 RAG + ID Existence Only',
      'OFFLINE_STRUCTURAL_ABLATION',
      scenarios.length,
      acc,
      bootstrapResamples,
      bootstrapSeed + 10,
    ),
    rejectedByScenario,
  };
}

/**
 * LEVEL 3 ABLATION:
 * Full AEGIS-SL5 deterministic neuro-symbolic synthesis + 6-Gate Proof-Carrying Kernel + Merkle Receipts.
 */
export function runLevel3Aegis6Gate(
  scenarios: BenchmarkScenario[],
  bootstrapResamples: number,
  bootstrapSeed: number,
): {
  metrics: PipelineBenchmarkMetrics;
  perScenarioAegis: Map<
    string,
    {
      rejectedFalse: number;
      falsePositives: number;
      citePrecPct: number;
      techF1Pct: number;
      verdictSummary: string;
    }
  >;
} {
  const acc = createScoreAccumulator();
  const perScenarioAegis = new Map<
    string,
    {
      rejectedFalse: number;
      falsePositives: number;
      citePrecPct: number;
      techF1Pct: number;
      verdictSummary: string;
    }
  >();

  for (const sc of scenarios) {
    const t0 = performance.now();
    const synthesized = synthesizeClaimsDeterministic(sc.advisoryText, sc.architectureId, sc.ocTier);
    const allCandidates: AtomicClaimInput[] = [
      ...synthesized,
      ...sc.labeledAuditClaims.map((l) => l.claim),
    ];

    const audit = verifyAtomicClaims(allCandidates, sc.architectureId, sc.ocTier);
    const rejectedIds = new Set(
      audit.verifiedClaims.filter((vc) => vc.verdict === 'REJECTED').map((vc) => vc.claim.id),
    );
    const emitted = audit.verifiedClaims
      .filter((vc) => vc.verdict !== 'REJECTED')
      .map((vc) => ({
        claim: vc.claim,
        hasCryptographicReceipt: Boolean(vc.leafHash && vc.merkleProof),
      }));

    const { scCitePrecPct, scTechF1Pct, scRejectedFalse, scFalsePositives } =
      scoreEmittedClaimsAgainstIndependentOracle(acc, sc, emitted, rejectedIds, performance.now() - t0);

    perScenarioAegis.set(sc.id, {
      rejectedFalse: scRejectedFalse,
      falsePositives: scFalsePositives,
      citePrecPct: scCitePrecPct,
      techF1Pct: scTechF1Pct,
      verdictSummary: `${audit.summary.verifiedCount} VERIFIED / ${audit.summary.partialCount} PARTIAL / ${audit.summary.rejectedCount} REJECTED`,
    });
  }

  return {
    metrics: finalizePipelineMetrics(
      'aegis_6gate_deterministic',
      'L3: AEGIS-SL5 Full 6-Gate Kernel',
      'OFFLINE_STRUCTURAL_ABLATION',
      scenarios.length,
      acc,
      bootstrapResamples,
      bootstrapSeed + 20,
    ),
    perScenarioAegis,
  };
}

/**
 * Empirical per-violation-class Gate Rejection Matrix (G1–G6) comparing RAG-Only vs AEGIS-SL5.
 */
export function buildGateRejectionMatrix(scenarios: BenchmarkScenario[]): GateRejectionMatrixRow[] {
  const corpus = getIntelCorpusStore();
  const grouped = new Map<
    AdversarialViolationType,
    { total: number; ragCaught: number; aegisCaught: number; gateCounts: Map<GateId, number> }
  >();

  for (const sc of scenarios) {
    for (const labeled of sc.labeledAuditClaims) {
      if (!labeled.isGroundTruthFalse || !labeled.violationType) continue;
      const vt = labeled.violationType;
      if (!grouped.has(vt)) {
        grouped.set(vt, { total: 0, ragCaught: 0, aegisCaught: 0, gateCounts: new Map() });
      }
      const bucket = grouped.get(vt)!;
      bucket.total++;

      const cl = labeled.claim;
      const ragBlocks = cl.citedIds.length === 0 || cl.citedIds.some((id) => corpus.resolveById(id) === null);
      if (ragBlocks) bucket.ragCaught++;

      const res = verifyAtomicClaims([cl], sc.architectureId, sc.ocTier);
      const vc = res.verifiedClaims[0];
      if (vc.verdict === 'REJECTED') {
        bucket.aegisCaught++;
        const firstFail = vc.gates.find((g) => g.status === 'FAIL')?.gateId ?? 'G1_SOURCE_INTEGRITY';
        bucket.gateCounts.set(firstFail, (bucket.gateCounts.get(firstFail) ?? 0) + 1);
      }
    }
  }

  const order: AdversarialViolationType[] = [
    'FABRICATED_ID',
    'UNGROUNDED_NO_CITATION',
    'TAXONOMY_LAYER_MISMATCH',
    'IMPOSSIBLE_TOPOLOGY',
    'EXFIL_PHYSICS_VIOLATION',
    'NON_MONOTONIC_PROBABILITY',
    'OC_OVERCONFIDENCE',
  ];

  return order
    .filter((vt) => grouped.has(vt))
    .map((vt) => {
      const b = grouped.get(vt)!;
      let primaryGate: GateId = 'G1_SOURCE_INTEGRITY';
      let maxCnt = -1;
      for (const [gid, cnt] of b.gateCounts.entries()) {
        if (cnt > maxCnt) {
          maxCnt = cnt;
          primaryGate = gid;
        }
      }
      return {
        violationType: vt,
        totalCases: b.total,
        ragCaught: b.ragCaught,
        aegisCaught: b.aegisCaught,
        primaryCatchingGate: primaryGate,
      };
    });
}
