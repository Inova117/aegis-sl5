import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';
import { runExternalAdvisoryEvaluation } from '../src/benchmark/externalEval.js';
import { runEmpiricalBenchmark } from '../src/benchmark/harness.js';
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
    ablation,
    redteam,
    externalEval,
    simBaseline,
    simSl5,
    opt,
    tornado,
  } = params;

  const ablationRows = ablation.pipelines.map(
    (p) =>
      `| ${p.pipelineName} | ${p.citationPrecision}% [${p.citationPrecisionCi95.ciLow}–${p.citationPrecisionCi95.ciHigh}] | ${p.precision}% [${p.precisionCi95.ciLow}–${p.precisionCi95.ciHigh}] | ${p.hallucinationRejectionRate}% [${p.hallucinationRejectionCi95.ciLow}–${p.hallucinationRejectionCi95.ciHigh}] | ${p.f1Score}% | ${p.falsePositiveRejectionRate}% [${p.falsePositiveRateCi95.ciLow}–${p.falsePositiveRateCi95.ciHigh}] | ${p.topologicalValidityRate}% | ${p.physicsBoundAccuracy}% |`,
  );

  const dynRtRows = redteam.dynamicAblation.map(
    (r) =>
      `| ${r.label} | ${r.precisionPct}% [${r.precisionCi95[0]}–${r.precisionCi95[1]}] | ${r.recallPct}% [${r.recallCi95[0]}–${r.recallCi95[1]}] | **${r.f1Score}%** | ${r.falsePositiveRatePct}% [${r.falsePositiveRateCi95[0]}–${r.falsePositiveRateCi95[1]}] | ${r.falseNegativeRatePct}% |`,
  );

  const heldOutRows = externalEval.heldOutSplit.dynamicAblation.map(
    (r) =>
      `| ${r.label} | ${r.precisionPct}% [${r.precisionCi95[0]}–${r.precisionCi95[1]}] | ${r.recallPct}% [${r.recallCi95[0]}–${r.recallCi95[1]}] | **${r.f1Score}%** | ${r.falsePositiveRatePct}% [${r.falsePositiveRateCi95[0]}–${r.falsePositiveRateCi95[1]}] | ${r.falseNegativeRatePct}% |`,
  );

  const devRows = externalEval.devSplit.dynamicAblation.map(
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

  return [
    '# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables (Single Source of Truth)',
    '',
    `- **Generated At:** \`${new Date().toISOString()}\``,
    `- **Live Corpus Timestamp:** \`${corpusGeneratedAt}\``,
    `- **Total Live Authoritative Records:** \`${totalCorpusRecords}\``,
    `- **Verified Corpus Merkle Root:** \`${corpusRoot}\``,
    `- **Newest CISA KEV Record:** \`${newestKev}\``,
    '',
    '## Table 1. 24-Scenario Non-Circular Structural Ablation (Wilson 95% CIs, seed=20261206)',
    '',
    '| Pipeline | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |',
    '|---|---:|---:|---:|---:|---:|---:|---:|',
    ...ablationRows,
    '',
    '## Table 2. Dynamic Gate-Subset Ablation on 68-Vector Adversarial Red-Team Suite (Executed Live — Zero Hardcoded Baselines)',
    '',
    '| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |',
    '|---|---:|---:|---:|---:|---:|',
    ...dynRtRows,
    '',
    '### Per-Family Red-Team Breakdown (V9 Full 6-Gate Verifier)',
    '',
    '| Family | Vectors | V9 Rate | V9 Exact Outcome |',
    '|---|---:|---:|---|',
    ...familyRows,
    '',
    '## Table 3A. External Public Advisory Evaluation — Strictly Held-Out Split (N=18: 10 False, 8 Valid)',
    '',
    '| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |',
    '|---|---:|---:|---:|---:|---:|',
    ...heldOutRows,
    '',
    `- **Held-Out Missed False Claims:** \`${externalEval.heldOutSplit.missedFalseIds.join(', ') || 'none'}\``,
    `- **Held-Out False Positives:** \`${externalEval.heldOutSplit.falsePositiveIds.join(', ') || 'none'}\``,
    '',
    '## Table 3B. External Public Advisory Evaluation — Development Split (N=18: 10 False, 8 Valid)',
    '',
    '| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |',
    '|---|---:|---:|---:|---:|---:|',
    ...devRows,
    '',
    '## Table 4. Bayesian Scenario Analysis — 100K-GPU Supercluster OC5 Defense Posture (N=10,000, seed=20261205)',
    '',
    '> *Scenario Modeling Note:* Transition priors and control log-odds deltas are expert-elicited assumptions grounded in RAND RRA2849-1 (Nevo et al., 2024), not measured empirical nation-state breach rates.',
    '',
    '| Configuration | P(Weight Exfil \\| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |',
    '|---|---:|---:|---:|---:|---|---:|---:|',
    `| Baseline (SL3 Cyber-Only: 2 controls) | ${(simBaseline.breachProbability * 100).toFixed(2)}% [${(simBaseline.breachProbCi95[0] * 100).toFixed(1)}–${(simBaseline.breachProbCi95[1] * 100).toFixed(1)}%] | ${(simBaseline.detectionProbability * 100).toFixed(1)}% | ${simBaseline.medianTtweHours ?? 'Blocked'}h | ${simBaseline.slPostureScore} | **${simBaseline.achievedSecurityLevel}** | $2.05M | 1.2% |`,
    `| Pareto Optimal SL5 ($15M / 8% cap: ${opt.recommended.controlIds.length} controls) | ${(simSl5.breachProbability * 100).toFixed(2)}% [${(simSl5.breachProbCi95[0] * 100).toFixed(1)}–${(simSl5.breachProbCi95[1] * 100).toFixed(1)}%] | ${(simSl5.detectionProbability * 100).toFixed(1)}% | ${simSl5.medianTtweHours ?? 'Blocked'}h | ${simSl5.slPostureScore} | **${simSl5.achievedSecurityLevel}** | $${(opt.recommended.totalCostUsd / 1e6).toFixed(2)}M | ${opt.recommended.totalGpuOverheadPct.toFixed(1)}% |`,
    '',
    '## Table 5. Tornado One-Way Prior Sensitivity Analysis on SL5 Portfolio (±50% Control Log-Odds, ±25% Edge Priors, N=10,000)',
    '',
    '| Perturbed Assumption | Optimistic P(Exfil) | Baseline P(Exfil) | Pessimistic P(Exfil) | Total Swing |',
    '|---|---:|---:|---:|---:|',
    ...tornadoRows,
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

  // 2. Non-Circular 24-Scenario Structural Ablation
  const ablation = runEmpiricalBenchmark({ bootstrapResamples: 1000, bootstrapSeed: 20261206 });

  // 3. 68-Vector Adversarial Red-Team Suite with Live Dynamic L0-L3 Gate-Subset Ablation
  const redteam = runAdversarialRedTeamFuzzer('v9-semantic-hardened');

  // 4. 36-Claim External Public Advisory Evaluation (18 Dev + 18 Strictly Held-Out)
  const externalEval = runExternalAdvisoryEvaluation();

  // 5. Bayesian Scenario Analysis (OC5 Baseline vs. Pareto SL5) + Tornado ±50% Prior Sensitivity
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
    schemaVersion: 'aegis-sl5-paper-results-v9',
    reproducedAt: new Date().toISOString(),
    totalComputeMs: Number((performance.now() - started).toFixed(2)),
    corpus: {
      generatedAt: corpus.generatedAt,
      corpusMerkleRoot: corpus.corpusMerkleRoot,
      merkleVerified: recomputedRoot === corpus.corpusMerkleRoot,
      newestCisaKev: newestKev,
      totalRecords: totalCorpusRecords,
      counts: {
        atlasTechniques: corpus.atlasTechniques.length,
        attackTechniques: corpus.attackTechniques.length,
        aptGroups: corpus.aptGroups.length,
        cisaKevsDcFiltered: corpus.cisaKevs.length,
        aiDcCves: corpus.aiDcCves.length,
      },
      manifests: corpus.manifests,
    },
    ablation,
    redteam,
    externalAdvisoryEval: externalEval,
    monteCarloSl5CaseStudy: {
      seed: 20261205,
      trials: 10000,
      riskReductionFactor,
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

  process.stdout.write(
    `${JSON.stringify(
      {
        status: 'REPRODUCED',
        schemaVersion: artifact.schemaVersion,
        resultsPath,
        tablesPath,
        corpusMerkleRoot: corpus.corpusMerkleRoot,
        totalCorpusRecords,
        ablationL3: {
          citePrec: ablation.pipelines[2].citationPrecision,
          precision: ablation.pipelines[2].precision,
          recall: ablation.pipelines[2].hallucinationRejectionRate,
          f1: ablation.pipelines[2].f1Score,
          fpr: ablation.pipelines[2].falsePositiveRejectionRate,
        },
        redteamV9: {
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
          l1RegexFprPct: externalEval.heldOutSplit.dynamicAblation[1].falsePositiveRatePct,
        },
        monteCarloOc5: {
          baselineBreachPct: Number((simBaseline.breachProbability * 100).toFixed(2)),
          baselineSL: simBaseline.achievedSecurityLevel,
          optimalBreachPct: Number((simSl5.breachProbability * 100).toFixed(2)),
          optimalSL: simSl5.achievedSecurityLevel,
          riskReductionFactor,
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
