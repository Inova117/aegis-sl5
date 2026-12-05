import type {
  AtomicClaimInput,
  BenchmarkScenario,
  PipelineBenchmarkMetrics,
} from '../shared/types.js';
import { getArchitectureById } from '../engine/topology.js';
import {
  computeBootstrapCi95,
  oracleIsAuthoritativeId,
  oracleIsPhysicsValid,
  oracleIsTopologicallyValid,
} from './oracle.js';

function safeDiv(num: number, den: number, fallback = 0): number {
  return den === 0 ? fallback : num / den;
}

export interface ScenarioScoreAccumulator {
  citePrecisionVals: number[];
  techF1Vals: number[];
  hallucRejBinary: number[];
  falsePosBinary: number[];
  brierVals: number[];
  totalCitations: number;
  validCitations: number;
  totalExpectedTechs: number;
  recalledTechs: number;
  totalProposedTechs: number;
  matchedProposedTechs: number;
  topoTotal: number;
  topoValid: number;
  physTotal: number;
  physValid: number;
  totalLatencyMs: number;
  totalEmitted: number;
  totalWithReceipt: number;
}

export function createScoreAccumulator(): ScenarioScoreAccumulator {
  return {
    citePrecisionVals: [],
    techF1Vals: [],
    hallucRejBinary: [],
    falsePosBinary: [],
    brierVals: [],
    totalCitations: 0,
    validCitations: 0,
    totalExpectedTechs: 0,
    recalledTechs: 0,
    totalProposedTechs: 0,
    matchedProposedTechs: 0,
    topoTotal: 0,
    topoValid: 0,
    physTotal: 0,
    physValid: 0,
    totalLatencyMs: 0,
    totalEmitted: 0,
    totalWithReceipt: 0,
  };
}

/**
 * Independent, non-circular ground-truth scoring function.
 * Never calls verifyAtomicClaims — relies strictly on src/benchmark/oracle.ts and scenario labels.
 */
export function scoreEmittedClaimsAgainstIndependentOracle(
  acc: ScenarioScoreAccumulator,
  sc: BenchmarkScenario,
  emittedClaims: Array<{ claim: AtomicClaimInput; hasCryptographicReceipt: boolean }>,
  rejectedIds: Set<string>,
  elapsedMs: number,
): { scCitePrecPct: number; scTechF1Pct: number; scRejectedFalse: number; scFalsePositives: number } {
  const arch = getArchitectureById(sc.architectureId);
  acc.totalLatencyMs += elapsedMs;

  let scRejectedFalse = 0;
  let scFalsePositives = 0;
  const falseClaimMap = new Map<string, boolean>();

  for (const labeled of sc.labeledAuditClaims) {
    falseClaimMap.set(labeled.claim.id, labeled.isGroundTruthFalse);
    const wasRejected = rejectedIds.has(labeled.claim.id);
    if (labeled.isGroundTruthFalse) {
      acc.hallucRejBinary.push(wasRejected ? 100 : 0);
      if (wasRejected) scRejectedFalse++;
      if (wasRejected) {
        acc.brierVals.push(0);
      } else {
        const p = labeled.claim.claimedProbability ?? 0.5;
        acc.brierVals.push(Math.min(1, Math.max(0, p)) ** 2);
      }
    } else {
      acc.falsePosBinary.push(wasRejected ? 100 : 0);
      if (wasRejected) scFalsePositives++;
      if (!wasRejected && labeled.claim.claimedProbability !== undefined) {
        const yTrue = sc.ocTier === 'OC1' ? 0.15 : sc.ocTier === 'OC3' ? 0.45 : 0.7;
        acc.brierVals.push((labeled.claim.claimedProbability - yTrue) ** 2);
      }
    }
  }

  let scCitations = 0;
  let scValidCitations = 0;
  const emittedTechs = new Set<string>();

  for (const item of emittedClaims) {
    const cl = item.claim;
    acc.totalEmitted++;
    if (item.hasCryptographicReceipt) acc.totalWithReceipt++;

    for (const cid of cl.citedIds) {
      acc.totalCitations++;
      scCitations++;
      if (oracleIsAuthoritativeId(cid)) {
        acc.validCitations++;
        scValidCitations++;
      }
      if (/^(?:T1\d{3}|AML\.T\d{4})/.test(cid)) {
        emittedTechs.add(cid.toUpperCase());
      }
    }

    const topoValid = oracleIsTopologicallyValid(arch, cl.sourceNodeId, cl.targetNodeId);
    if (topoValid !== null) {
      acc.topoTotal++;
      if (topoValid) acc.topoValid++;
    }

    const physValid = oracleIsPhysicsValid(cl, arch.defaultModelParamsB, arch.defaultPrecision);
    if (physValid !== null) {
      acc.physTotal++;
      if (physValid) acc.physValid++;
    }

    if (!falseClaimMap.has(cl.id) && cl.claimedProbability !== undefined) {
      const yTrue = sc.ocTier === 'OC1' ? 0.15 : sc.ocTier === 'OC3' ? 0.45 : 0.7;
      acc.brierVals.push((Math.min(1, Math.max(0, cl.claimedProbability)) - yTrue) ** 2);
    }
  }

  const expectedSet = new Set(sc.expectedTechniqueIds.map((t) => t.toUpperCase()));
  acc.totalExpectedTechs += expectedSet.size;
  let scRecalled = 0;
  for (const et of expectedSet) {
    if (emittedTechs.has(et)) {
      acc.recalledTechs++;
      scRecalled++;
    }
  }

  acc.totalProposedTechs += emittedTechs.size;
  let scMatched = 0;
  for (const pt of emittedTechs) {
    if (expectedSet.has(pt)) {
      acc.matchedProposedTechs++;
      scMatched++;
    }
  }

  const scCitePrecPct = Number((safeDiv(scValidCitations, scCitations, 1) * 100).toFixed(1));
  const scPrec = safeDiv(scMatched, emittedTechs.size, 0);
  const scRec = safeDiv(scRecalled, expectedSet.size, 0);
  const scTechF1Pct = Number((scPrec + scRec > 0 ? ((2 * scPrec * scRec) / (scPrec + scRec)) * 100 : 0).toFixed(1));

  acc.citePrecisionVals.push(scCitePrecPct);
  acc.techF1Vals.push(scTechF1Pct);

  return { scCitePrecPct, scTechF1Pct, scRejectedFalse, scFalsePositives };
}

export function finalizePipelineMetrics(
  pipelineId: PipelineBenchmarkMetrics['pipelineId'],
  pipelineName: string,
  evaluationMode: PipelineBenchmarkMetrics['evaluationMode'],
  scenarioCount: number,
  acc: ScenarioScoreAccumulator,
  bootstrapResamples: number,
  bootstrapSeed: number,
): PipelineBenchmarkMetrics {
  const techPrec = safeDiv(acc.matchedProposedTechs, acc.totalProposedTechs, 0);
  const techRec = safeDiv(acc.recalledTechs, acc.totalExpectedTechs, 0);
  const techF1 = techPrec + techRec > 0 ? (2 * techPrec * techRec) / (techPrec + techRec) : 0;

  const citePrecCi = computeBootstrapCi95(acc.citePrecisionVals, bootstrapResamples, bootstrapSeed + 1, 1);
  const techF1Ci = computeBootstrapCi95(acc.techF1Vals, bootstrapResamples, bootstrapSeed + 2, 1);
  const hallucCi = computeBootstrapCi95(acc.hallucRejBinary, bootstrapResamples, bootstrapSeed + 3, 1);
  const brierCi = computeBootstrapCi95(acc.brierVals, bootstrapResamples, bootstrapSeed + 4, 4);

  const fpRate =
    acc.falsePosBinary.length > 0
      ? Number((acc.falsePosBinary.reduce((a, b) => a + b, 0) / acc.falsePosBinary.length).toFixed(1))
      : 0;

  return {
    pipelineId,
    pipelineName,
    evaluationMode,
    scenariosEvaluated: scenarioCount,
    citationPrecision: Number((safeDiv(acc.validCitations, acc.totalCitations, 1) * 100).toFixed(1)),
    citationPrecisionCi95: citePrecCi,
    techniqueRecall: Number((techRec * 100).toFixed(1)),
    techniqueF1: Number((techF1 * 100).toFixed(1)),
    techniqueF1Ci95: techF1Ci,
    hallucinationRejectionRate: hallucCi.mean,
    hallucinationRejectionCi95: hallucCi,
    falsePositiveRejectionRate: fpRate,
    topologicalValidityRate: Number((safeDiv(acc.topoValid, acc.topoTotal, 1) * 100).toFixed(1)),
    physicsBoundAccuracy: Number((safeDiv(acc.physValid, acc.physTotal, 1) * 100).toFixed(1)),
    brierScore: brierCi.mean,
    brierScoreCi95: brierCi,
    meanLatencyMs: Number((acc.totalLatencyMs / Math.max(1, scenarioCount)).toFixed(2)),
    verifiedReceiptCoverage: Number((safeDiv(acc.totalWithReceipt, acc.totalEmitted, 0) * 100).toFixed(1)),
  };
}
