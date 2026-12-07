import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';
import { runExternalAdvisoryEvaluation } from '../src/benchmark/externalEval.js';
import { runEmpiricalBenchmark } from '../src/benchmark/harness.js';
import { type V10BenchmarkReport, runV10FullBenchmark } from '../src/benchmark/v10Benchmark.js';
import { optimizeDefensivePortfolio } from '../src/engine/optimizer.js';
import { runMonteCarloSimulation } from '../src/engine/probabilistic.js';
import { runTornadoSensitivity } from '../src/engine/sensitivity.js';
import { getIntelCorpusStore } from '../src/intel/corpus.js';
import { buildMerkleTree } from '../src/verifier/crypto.js';

function formatTablesMarkdown(params: {
  corpusRoot: string;
  corpusGeneratedAt: string;
  newestKev: string;
  totalCorpusRecords: number;
  nvdVerifiedCount: number;
  aiDcTotal: number;
  liveEpssCount: number;
  epssDate: string;
  v10: V10BenchmarkReport;
  ablation: ReturnType<typeof runEmpiricalBenchmark>;
  redteam: ReturnType<typeof runAdversarialRedTeamFuzzer>;
  externalEval: ReturnType<typeof runExternalAdvisoryEvaluation>;
  simBaseline: ReturnType<typeof runMonteCarloSimulation>;
  simSl5: ReturnType<typeof runMonteCarloSimulation>;
  opt: ReturnType<typeof optimizeDefensivePortfolio>;
  tornado: ReturnType<typeof runTornadoSensitivity>;
}): string {
  const {
    corpusRoot,
    corpusGeneratedAt,
    newestKev,
    totalCorpusRecords,
    nvdVerifiedCount,
    aiDcTotal,
    liveEpssCount,
    epssDate,
    v10,
    ablation,
    redteam,
    externalEval,
    simBaseline,
    simSl5,
    opt,
    tornado,
  } = params;

  const v10Rows = v10.ablationModes.map(
    (m) =>
      `| ${m.label} | ${m.precisionPct}% [${m.precisionCi95[0]}–${m.precisionCi95[1]}] | ${m.recallPct}% [${m.recallCi95[0]}–${m.recallCi95[1]}] | **${m.f1Score}%** | ${m.falsePositiveRatePct}% [${m.falsePositiveRateCi95[0]}–${m.falsePositiveRateCi95[1]}] | ${m.falseNegativeRatePct}% | ${m.meanLatencyMs.toFixed(2)} ms |`,
  );

  const v10CatRows = v10.byCategory.map(
    (c) =>
      `| \`${c.category}\` | ${c.total} | ${c.compositionalCaughtOrAccepted}/${c.total} (${c.compositionalRatePct}%) | **${c.hybridNliCaughtOrAccepted}/${c.total} (${c.hybridNliRatePct}%)** |`,
  );

  const dynRtRows = redteam.dynamicAblation.map(
    (r) =>
      `| ${r.label} | ${r.precisionPct}% [${r.precisionCi95[0]}–${r.precisionCi95[1]}] | ${r.recallPct}% [${r.recallCi95[0]}–${r.recallCi95[1]}] | **${r.f1Score}%** | ${r.falsePositiveRatePct}% [${r.falsePositiveRateCi95[0]}–${r.falsePositiveRateCi95[1]}] | ${r.falseNegativeRatePct}% |`,
  );

  const heldOutRows = externalEval.heldOutSplit.dynamicAblation.map(
    (r) =>
      `| ${r.label} | ${r.precisionPct}% [${r.precisionCi95[0]}–${r.precisionCi95[1]}] | ${r.recallPct}% [${r.recallCi95[0]}–${r.recallCi95[1]}] | **${r.f1Score}%** | ${r.falsePositiveRatePct}% [${r.falsePositiveRateCi95[0]}–${r.falsePositiveRateCi95[1]}] | ${r.falseNegativeRatePct}% |`,
  );

  const familyRows = redteam.byFamily.map((f) => {
    const outcome = f.isAdversarial
      ? `${f.caught}/${f.total} caught (${f.evaded} evaded)`
      : `${f.total - f.falsePositives}/${f.total} accepted (${f.falsePositives} FP)`;
    return `| \`${f.family}\` | ${f.total} | **${f.ratePct}%** | ${outcome} |`;
  });

  const tornadoRows = tornado.rows.map(
    (r) =>
      `| ${r.label} | ${r.optimisticBreachPct.toFixed(2)}% | ${r.baselineBreachPct.toFixed(2)}% | ${r.pessimisticBreachPct.toFixed(2)}% | **${r.swingPp.toFixed(2)} pp** |`,
  );

  const ablationRows = ablation.pipelines.map(
    (p) =>
      `| ${p.pipelineName} | ${p.citationPrecision}% [${p.citationPrecisionCi95.ciLow}–${p.citationPrecisionCi95.ciHigh}] | ${p.precision}% [${p.precisionCi95.ciLow}–${p.precisionCi95.ciHigh}] | ${p.hallucinationRejectionRate}% [${p.hallucinationRejectionCi95.ciLow}–${p.hallucinationRejectionCi95.ciHigh}] | ${p.f1Score}% | ${p.falsePositiveRejectionRate}% [${p.falsePositiveRateCi95.ciLow}–${p.falsePositiveRateCi95.ciHigh}] | ${p.topologicalValidityRate}% | ${p.physicsBoundAccuracy}% |`,
  );

  const [rrLow, rrHigh] = tornado.jointUncertainty.riskReductionInterval;

  return [
    '# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables (V10 Single Source of Truth)',
    '',
    `- **Generated At:** \`${new Date().toISOString()}\``,
    `- **Live Corpus Timestamp:** \`${corpusGeneratedAt}\``,
    `- **Total Live Authoritative Records:** \`${totalCorpusRecords}\` (${nvdVerifiedCount}/${aiDcTotal} AI-DC CVEs live NIST NVD 2.0 verified; ${liveEpssCount} live FIRST.org EPSS scores dated \`${epssDate}\`)`,
    `- **Verified Corpus Merkle Root:** \`${corpusRoot}\``,
    `- **Newest CISA KEV Record:** \`${newestKev}\``,
    `- **Frozen V10 Evaluation Dataset SHA-256:** \`${v10.datasetSha256}\` (n=${v10.totalClaims}: ${v10.trueClaims} true, ${v10.falseClaims} false)`,
    `- **Local NLI Model:** \`${v10.localNliModelId}\``,
    '',
    '## Table 1 (Primary Evaluation). Hash-Frozen n=224 Unseen Paraphrase & Adversarial Benchmark — 5-Way Head-to-Head Ablation (Wilson 95% CIs)',
    '',
    '| Verifier Architecture | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ | Mean Latency |',
    '|---|---:|---:|---:|---:|---:|---:|',
    ...v10Rows,
    '',
    `- **Hybrid (L4) Residual Misses:** \`${v10.hybridMissedFalseIds.join(', ') || 'none'}\``,
    `- **Hybrid (L4) False Positives:** \`${v10.hybridFalsePositiveIds.join(', ') || 'none'}\``,
    `- **Symbolic Compositional (L2) Residual Misses:** \`${v10.compositionalMissedFalseIds.join(', ') || 'none'}\``,
    `- **Symbolic Compositional (L2) False Positives:** \`${v10.compositionalFalsePositiveIds.join(', ') || 'none'}\``,
    '',
    '### Table 1B. Per-Category Breakdown (L2 Compositional Symbolic vs. L4 Hybrid + Local DeBERTa-v3 NLI)',
    '',
    '| Benchmark Category | Claims | L2 Compositional | L4 Hybrid + DeBERTa-v3 NLI |',
    '|---|---:|---:|---:|',
    ...v10CatRows,
    '',
    '## Table 2. Dynamic Gate-Subset Ablation on 68-Vector Adversarial Red-Team Suite (Executed Live)',
    '',
    '| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |',
    '|---|---:|---:|---:|---:|---:|',
    ...dynRtRows,
    '',
    '### Per-Family Red-Team Breakdown (V10 Full 6-Gate Compositional Verifier)',
    '',
    '| Family | Vectors | V10 Rate | V10 Exact Outcome |',
    '|---|---:|---:|---|',
    ...familyRows,
    '',
    '## Table 3. External Public Advisory Evaluation — Strictly Held-Out Split (N=18: 10 False, 8 Valid)',
    '',
    '| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |',
    '|---|---:|---:|---:|---:|---:|',
    ...heldOutRows,
    '',
    `- **Held-Out Missed False Claims:** \`${externalEval.heldOutSplit.missedFalseIds.join(', ') || 'none'}\``,
    `- **Held-Out False Positives:** \`${externalEval.heldOutSplit.falsePositiveIds.join(', ') || 'none'}\``,
    '',
    '## Table 4. Bayesian Scenario Analysis — 100K-GPU Supercluster OC5 Defense Posture (N=10,000, seed=20261205)',
    '',
    `> *Scenario Modeling Note:* Transition priors and control log-odds deltas are expert-elicited assumptions grounded in RAND RRA2849-1 (Nevo et al., 2024), not measured empirical nation-state breach rates. Under joint simultaneous prior uncertainty (±25% attacker edge priors AND ±25% all control log-odds), the Pareto SL5 portfolio yields a **${rrLow}×–${rrHigh}× risk-reduction interval** (SL5 breach range: ${tornado.jointUncertainty.optimisticSl5BreachPct.toFixed(2)}%–${tornado.jointUncertainty.pessimisticSl5BreachPct.toFixed(2)}% vs. Baseline ${tornado.jointUncertainty.optimisticBaselineBreachPct.toFixed(2)}%–${tornado.jointUncertainty.pessimisticBaselineBreachPct.toFixed(2)}%).`,
    '',
    '| Configuration | P(Weight Exfil \\| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |',
    '|---|---:|---:|---:|---:|---|---:|---:|',
    `| Baseline (SL3 Cyber-Only: 2 controls) | ${(simBaseline.breachProbability * 100).toFixed(2)}% [${(simBaseline.breachProbCi95[0] * 100).toFixed(1)}–${(simBaseline.breachProbCi95[1] * 100).toFixed(1)}%] | ${(simBaseline.detectionProbability * 100).toFixed(1)}% | ${simBaseline.medianTtweHours ?? 'Blocked'}h | ${simBaseline.slPostureScore} | **${simBaseline.achievedSecurityLevel}** | $2.05M | 1.2% |`,
    `| Pareto Optimal SL5 ($15M / 8% cap: ${opt.recommended.controlIds.length} controls) | ${(simSl5.breachProbability * 100).toFixed(2)}% [${(simSl5.breachProbCi95[0] * 100).toFixed(1)}–${(simSl5.breachProbCi95[1] * 100).toFixed(1)}%] | ${(simSl5.detectionProbability * 100).toFixed(1)}% | ${simSl5.medianTtweHours ?? 'Blocked'}h | ${simSl5.slPostureScore} | **${simSl5.achievedSecurityLevel}** | $${(opt.recommended.totalCostUsd / 1e6).toFixed(2)}M | ${opt.recommended.totalGpuOverheadPct.toFixed(1)}% |`,
    '',
    '## Table 5. Tornado One-Way & Joint Prior Sensitivity Analysis on SL5 Portfolio (±50% Control Log-Odds, ±25% Edge Priors, N=10,000)',
    '',
    '| Perturbed Assumption | Optimistic P(Exfil) | Baseline P(Exfil) | Pessimistic P(Exfil) | Total Swing |',
    '|---|---:|---:|---:|---:|',
    ...tornadoRows,
    '',
    '## Appendix B (Sanity Check). 24-Scenario Internal Structural Ablation (Wilson 95% CIs, seed=20261206)',
    '',
    '| Pipeline | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |',
    '|---|---:|---:|---:|---:|---:|---:|---:|',
    ...ablationRows,
    '',
  ].join('\n');
}

async function main(): Promise<void> {
  const started = performance.now();

  // 1. Live Corpus Integrity Verification
  const store = getIntelCorpusStore();
  const corpus = store.getCorpus();
  const recomputedRoot = buildMerkleTree(corpus.manifests.map((m) => m.sha256)).root;
  assert.equal(recomputedRoot, corpus.corpusMerkleRoot, 'Corpus Merkle root mismatch!');
  const newestKev = corpus.cisaKevs[0]
    ? `${corpus.cisaKevs[0].cveID} (${corpus.cisaKevs[0].dateAdded})`
    : 'none';
  const totalCorpusRecords =
    corpus.atlasTechniques.length +
    corpus.attackTechniques.length +
    corpus.aptGroups.length +
    corpus.cisaKevs.length +
    corpus.aiDcCves.length;
  const nvdVerifiedCount = corpus.aiDcCves.filter((c) => c.nvdVerified).length;
  const liveEpssAiDcCount = corpus.aiDcCves.filter((c) => c.epssSource === 'FIRST.org API').length;
  const liveEpssKevCount = corpus.cisaKevs.filter((k) => k.epssSource === 'FIRST.org API').length;
  const epssDate = corpus.aiDcCves[0]?.epssDate ?? corpus.cisaKevs[0]?.epssDate ?? 'unknown';

  // 2. Primary V10 Hash-Frozen n=224 5-Way Ablation (incl. Real Local ONNX DeBERTa-v3-xsmall NLI)
  const v10Benchmark = await runV10FullBenchmark({ includeLocalNli: true });

  // 3. Appendix B Sanity Check: 24-Scenario Structural Ablation
  const ablation = runEmpiricalBenchmark({ bootstrapResamples: 1000, bootstrapSeed: 20261206 });

  // 4. 68-Vector Adversarial Red-Team Suite with Live Dynamic L0-L3 Gate-Subset Ablation
  const redteam = runAdversarialRedTeamFuzzer('v10.0-compositional-nli');

  // 5. 36-Claim External Public Advisory Evaluation (18 Dev + 18 Strictly Held-Out)
  const externalEval = runExternalAdvisoryEvaluation();

  // 6. Bayesian Scenario Analysis (OC5 Baseline vs. Pareto SL5) + Joint & Tornado Prior Sensitivity
  const simBaseline = runMonteCarloSimulation({
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    activeControlIds: ['CTRL_ZERO_TRUST_BASTION', 'CTRL_EBPF_KERNEL_EDR'],
    modelParamsB: 2000,
    precision: 'FP8',
    exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
    trials: 10000,
    seed: 20261205,
  });

  const opt = optimizeDefensivePortfolio({
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    maxBudgetUsd: 15_000_000,
    maxGpuOverheadPct: 8.0,
  });

  const simSl5 = runMonteCarloSimulation({
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    activeControlIds: opt.recommended.controlIds,
    modelParamsB: 2000,
    precision: 'FP8',
    exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
    trials: 10000,
    seed: 20261205,
  });

  const tornado = runTornadoSensitivity({
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    activeControlIds: opt.recommended.controlIds,
    modelParamsB: 2000,
    precision: 'FP8',
    exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
    trialsPerScenario: 10000,
    seed: 20261205,
  });

  const riskReductionFactor = Number(
    (simBaseline.breachProbability / Math.max(0.0001, simSl5.breachProbability)).toFixed(1),
  );

  const paperDir = path.resolve(process.cwd(), 'paper');
  fs.mkdirSync(paperDir, { recursive: true });

  const artifact = {
    schemaVersion: 'aegis-sl5-paper-results-v10',
    reproducedAt: new Date().toISOString(),
    totalComputeMs: Number((performance.now() - started).toFixed(2)),
    corpus: {
      generatedAt: corpus.generatedAt,
      corpusMerkleRoot: corpus.corpusMerkleRoot,
      merkleVerified: recomputedRoot === corpus.corpusMerkleRoot,
      newestCisaKev: newestKev,
      totalRecords: totalCorpusRecords,
      nvdVerifiedAiDcCves: `${nvdVerifiedCount}/${corpus.aiDcCves.length}`,
      liveFirstOrgEpssCount: liveEpssAiDcCount + liveEpssKevCount,
      liveFirstOrgEpssDate: epssDate,
      counts: {
        atlasTechniques: corpus.atlasTechniques.length,
        attackTechniques: corpus.attackTechniques.length,
        aptGroups: corpus.aptGroups.length,
        cisaKevsDcFiltered: corpus.cisaKevs.length,
        aiDcCves: corpus.aiDcCves.length,
      },
      manifests: corpus.manifests,
    },
    v10Benchmark,
    redteam,
    externalAdvisoryEval: externalEval,
    ablationAppendixSanityCheck: ablation,
    ablation,
    monteCarloSl5CaseStudy: {
      seed: 20261205,
      trials: 10000,
      riskReductionFactor,
      riskReductionInterval: tornado.jointUncertainty.riskReductionInterval,
      methodologyNote: tornado.methodologyNote,
      baseline: {
        activeControls: simBaseline.activeControlIds,
        breachProbability: simBaseline.breachProbability,
        breachProbCi95: simBaseline.breachProbCi95,
        detectionProbability: simBaseline.detectionProbability,
        medianTtweHours: simBaseline.medianTtweHours,
        slPostureScore: simBaseline.slPostureScore,
        achievedSecurityLevel: simBaseline.achievedSecurityLevel,
      },
      paretoOptimal: {
        budgetCapUsd: 15_000_000,
        gpuOverheadCapPct: 8.0,
        evaluatedPortfolios: opt.evaluatedPortfoliosCount,
        recommendedControls: opt.recommended.controlIds,
        totalCostUsd: opt.recommended.totalCostUsd,
        totalGpuOverheadPct: opt.recommended.totalGpuOverheadPct,
        breachProbability: simSl5.breachProbability,
        breachProbCi95: simSl5.breachProbCi95,
        detectionProbability: simSl5.detectionProbability,
        medianTtweHours: simSl5.medianTtweHours,
        slPostureScore: simSl5.slPostureScore,
        achievedSecurityLevel: simSl5.achievedSecurityLevel,
      },
      tornadoSensitivity: tornado,
    },
  };

  const resultsPath = path.join(paperDir, 'results.json');
  const tablesPath = path.join(paperDir, 'generated-tables.md');
  fs.writeFileSync(resultsPath, `${JSON.stringify(artifact, null, 2)}\n`, 'utf-8');
  fs.writeFileSync(
    tablesPath,
    formatTablesMarkdown({
      corpusRoot: corpus.corpusMerkleRoot,
      corpusGeneratedAt: corpus.generatedAt,
      newestKev,
      totalCorpusRecords,
      nvdVerifiedCount,
      aiDcTotal: corpus.aiDcCves.length,
      liveEpssCount: liveEpssAiDcCount + liveEpssKevCount,
      epssDate,
      v10: v10Benchmark,
      ablation,
      redteam,
      externalEval,
      simBaseline,
      simSl5,
      opt,
      tornado,
    }),
    'utf-8',
  );

  const l2 = v10Benchmark.ablationModes[2];
  const l3 = v10Benchmark.ablationModes[3];
  const l4 = v10Benchmark.ablationModes[4];

  process.stdout.write(
    `${JSON.stringify(
      {
        status: 'REPRODUCED',
        schemaVersion: artifact.schemaVersion,
        resultsPath,
        tablesPath,
        corpusMerkleRoot: corpus.corpusMerkleRoot,
        totalCorpusRecords,
        nvdVerifiedAiDcCves: `${nvdVerifiedCount}/${corpus.aiDcCves.length}`,
        liveFirstOrgEpssCount: liveEpssAiDcCount + liveEpssKevCount,
        v10PrimaryBenchmark: {
          datasetSha256: v10Benchmark.datasetSha256,
          totalClaims: v10Benchmark.totalClaims,
          l2Compositional: { recallPct: l2.recallPct, fprPct: l2.falsePositiveRatePct, f1Score: l2.f1Score },
          l3LocalNli: { recallPct: l3.recallPct, fprPct: l3.falsePositiveRatePct, f1Score: l3.f1Score },
          l4HybridNli: { recallPct: l4.recallPct, fprPct: l4.falsePositiveRatePct, f1Score: l4.f1Score },
        },
        redteamV10: {
          runId: redteam.runId,
          precisionPct: redteam.precisionPct,
          recallPct: redteam.detectionRatePct,
          f1Score: redteam.f1Score,
          fprPct: redteam.falsePositiveRatePct,
          evadedCount: redteam.evadedVectors.length,
        },
        externalHeldOut: {
          precisionPct: externalEval.heldOutSplit.fullVerifierMetrics.precisionPct,
          recallPct: externalEval.heldOutSplit.fullVerifierMetrics.recallPct,
          f1Score: externalEval.heldOutSplit.fullVerifierMetrics.f1Score,
          fprPct: externalEval.heldOutSplit.fullVerifierMetrics.falsePositiveRatePct,
        },
        monteCarloOc5: {
          baselineBreachPct: Number((simBaseline.breachProbability * 100).toFixed(2)),
          baselineSL: simBaseline.achievedSecurityLevel,
          optimalBreachPct: Number((simSl5.breachProbability * 100).toFixed(2)),
          optimalSL: simSl5.achievedSecurityLevel,
          riskReductionFactor,
          riskReductionInterval: tornado.jointUncertainty.riskReductionInterval,
          tornadoMaxSwingPp: tornado.rows[0]?.swingPp ?? 0,
        },
        elapsedMs: artifact.totalComputeMs,
      },
      null,
      2,
    )}\n`,
  );
}

main().catch((err) => {
  process.stderr.write(`REPRODUCE PAPER FAILED: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
});
