import type { AtomicClaimInput, PipelineBenchmarkMetrics } from '../shared/types.js';
import { runThreatIntelligencePipeline } from '../llm/pipeline.js';
import { verifyAtomicClaims } from '../verifier/claimVerifier.js';
import { BENCHMARK_SCENARIOS } from './scenarios.js';
import {
  createScoreAccumulator,
  finalizePipelineMetrics,
  scoreEmittedClaimsAgainstIndependentOracle,
} from './scoring.js';

export interface LiveLlmScenarioTrace {
  scenarioId: string;
  provider: 'openai' | 'anthropic' | 'gemini' | 'openrouter';
  model: string;
  rawLlmClaims: AtomicClaimInput[];
  postAegisVerifiedCount: number;
  postAegisRejectedCount: number;
  rejectedClaimIds: string[];
  latencyMs: number;
}

/**
 * LEVEL 4 LIVE BYOK LLM EVALUATION:
 * Runs a real frontier LLM (OpenAI / Anthropic / Gemini / OpenRouter) across benchmark scenarios,
 * comparing raw unverified LLM output vs. post-AEGIS 6-Gate filtered output using the independent oracle.
 */
export async function runLiveByokLlmEvaluation(options: {
  provider: 'openai' | 'anthropic' | 'gemini' | 'openrouter';
  apiKey?: string;
  model?: string;
  limit?: number;
  bootstrapResamples?: number;
  bootstrapSeed?: number;
}): Promise<{
  rawMetrics: PipelineBenchmarkMetrics;
  aegisMetrics: PipelineBenchmarkMetrics;
  modelLabel: string;
  traces: LiveLlmScenarioTrace[];
}> {
  const bootstrapResamples = options.bootstrapResamples ?? 1000;
  const bootstrapSeed = options.bootstrapSeed ?? 20261206;
  const subset = BENCHMARK_SCENARIOS.slice(0, Math.min(BENCHMARK_SCENARIOS.length, options.limit ?? 24));

  const rawAcc = createScoreAccumulator();
  const aegisAcc = createScoreAccumulator();
  const traces: LiveLlmScenarioTrace[] = [];
  let modelLabel = options.model ?? options.provider;

  for (const sc of subset) {
    const t0 = performance.now();
    const dossier = await runThreatIntelligencePipeline({
      title: sc.title,
      rawText: sc.advisoryText,
      architectureId: sc.architectureId,
      ocTier: sc.ocTier,
      provider: options.provider,
      apiKey: options.apiKey,
      model: options.model,
    });
    const elapsed = performance.now() - t0;
    modelLabel = dossier.modelUsed;

    const llmClaims = dossier.claims.map((vc) => vc.claim);
    const combined = [...llmClaims, ...sc.labeledAuditClaims.map((l) => l.claim)];

    scoreEmittedClaimsAgainstIndependentOracle(
      rawAcc,
      sc,
      combined.map((claim) => ({ claim, hasCryptographicReceipt: false })),
      new Set<string>(),
      elapsed,
    );

    const tVerify = performance.now();
    const postAudit = verifyAtomicClaims(combined, sc.architectureId, sc.ocTier);
    const rejectedIds = new Set(
      postAudit.verifiedClaims.filter((vc) => vc.verdict === 'REJECTED').map((vc) => vc.claim.id),
    );
    const accepted = postAudit.verifiedClaims
      .filter((vc) => vc.verdict !== 'REJECTED')
      .map((vc) => ({ claim: vc.claim, hasCryptographicReceipt: Boolean(vc.leafHash && vc.merkleProof) }));

    scoreEmittedClaimsAgainstIndependentOracle(
      aegisAcc,
      sc,
      accepted,
      rejectedIds,
      elapsed + (performance.now() - tVerify),
    );

    traces.push({
      scenarioId: sc.id,
      provider: options.provider,
      model: modelLabel,
      rawLlmClaims: llmClaims,
      postAegisVerifiedCount: postAudit.summary.verifiedCount,
      postAegisRejectedCount: postAudit.summary.rejectedCount,
      rejectedClaimIds: Array.from(rejectedIds),
      latencyMs: Number(elapsed.toFixed(1)),
    });
  }

  return {
    modelLabel,
    traces,
    rawMetrics: finalizePipelineMetrics(
      'live_byok_llm_raw',
      `L4a: Live BYOK Raw (${modelLabel})`,
      'LIVE_BYOK_LLM',
      subset.length,
      rawAcc,
      bootstrapResamples,
      bootstrapSeed + 30,
    ),
    aegisMetrics: finalizePipelineMetrics(
      'live_byok_llm_aegis',
      `L4b: Live BYOK + AEGIS 6-Gate (${modelLabel})`,
      'LIVE_BYOK_LLM',
      subset.length,
      aegisAcc,
      bootstrapResamples,
      bootstrapSeed + 40,
    ),
  };
}
