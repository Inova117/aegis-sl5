import crypto from 'node:crypto';
import type { BenchmarkReport, ScenarioEvaluationDetail } from '../shared/types.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import {
  buildGateRejectionMatrix,
  runLevel1LexicalNoGates,
  runLevel2Bm25RagIdCheck,
  runLevel3Aegis6Gate,
} from './ablationRunner.js';
import { type LiveLlmScenarioTrace, runLiveByokLlmEvaluation } from './liveLlmRunner.js';
import { BENCHMARK_SCENARIOS } from './scenarios.js';

export { type LiveLlmScenarioTrace, runLiveByokLlmEvaluation };

export function runEmpiricalBenchmark(options?: {
  bootstrapResamples?: number;
  bootstrapSeed?: number;
}): BenchmarkReport {
  const started = performance.now();
  const bootstrapResamples = options?.bootstrapResamples ?? 1000;
  const bootstrapSeed = options?.bootstrapSeed ?? 20261206;
  const corpus = getIntelCorpusStore();

  const l1 = runLevel1LexicalNoGates(BENCHMARK_SCENARIOS, bootstrapResamples, bootstrapSeed);
  const l2 = runLevel2Bm25RagIdCheck(BENCHMARK_SCENARIOS, bootstrapResamples, bootstrapSeed);
  const l3 = runLevel3Aegis6Gate(BENCHMARK_SCENARIOS, bootstrapResamples, bootstrapSeed);

  const perScenario: ScenarioEvaluationDetail[] = BENCHMARK_SCENARIOS.map((sc) => {
    const aegisDet = l3.perScenarioAegis.get(sc.id)!;
    const totalFalse = sc.labeledAuditClaims.filter((l) => l.isGroundTruthFalse).length;
    const totalValid = sc.labeledAuditClaims.filter((l) => !l.isGroundTruthFalse).length;

    return {
      scenarioId: sc.id,
      title: sc.title,
      family: sc.family,
      containsInjectedHallucinations: sc.containsInjectedHallucinations,
      lexicalRejectedFalse: l1.rejectedByScenario.get(sc.id) ?? 0,
      ragRejectedFalse: l2.rejectedByScenario.get(sc.id) ?? 0,
      aegisRejectedFalse: aegisDet.rejectedFalse,
      totalGroundTruthFalse: totalFalse,
      aegisFalsePositives: aegisDet.falsePositives,
      totalGroundTruthValid: totalValid,
      aegisCitationPrecision: aegisDet.citePrecPct,
      aegisTechniqueF1: aegisDet.techF1Pct,
      aegisVerdictSummary: aegisDet.verdictSummary,
    };
  });

  const gateRejectionMatrix = buildGateRejectionMatrix(BENCHMARK_SCENARIOS);

  return {
    runId: `BENCH-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    executedAt: new Date().toISOString(),
    corpusMerkleRoot: corpus.getCorpusMerkleRoot(),
    evaluationScope: 'OFFLINE_ABLATION_ONLY',
    bootstrapResamples,
    bootstrapSeed,
    scenarioCount: BENCHMARK_SCENARIOS.length,
    pipelines: [l1.metrics, l2.metrics, l3.metrics],
    perScenario,
    gateRejectionMatrix,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
