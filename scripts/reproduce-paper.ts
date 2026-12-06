import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';
import { runEmpiricalBenchmark } from '../src/benchmark/harness.js';
import { V5_PRE_HARDENING_BASELINE } from '../src/benchmark/redteam/baselineSnapshot.js';
import { optimizeDefensivePortfolio } from '../src/engine/optimizer.js';
import { runMonteCarloSimulation } from '../src/engine/probabilistic.js';
import { getIntelCorpusStore } from '../src/intel/corpus.js';
import { buildMerkleTree } from '../src/verifier/crypto.js';

function formatTablesMarkdown(params: {
  corpusRoot: string;
  corpusGeneratedAt: string;
  newestKev: string;
  ablation: ReturnType<typeof runEmpiricalBenchmark>;
  redteam: ReturnType<typeof runAdversarialRedTeamFuzzer>;
  simBaseline: ReturnType<typeof runMonteCarloSimulation>;
  simSl5: ReturnType<typeof runMonteCarloSimulation>;
  opt: ReturnType<typeof optimizeDefensivePortfolio>;
}): string {
  const { corpusRoot, corpusGeneratedAt, newestKev, ablation, redteam, simBaseline, simSl5, opt } = params;
  const baseline = V5_PRE_HARDENING_BASELINE;

  const ablationRows = ablation.pipelines.map(
    (p) =>
      `| ${p.pipelineName} | ${p.citationPrecision}% [${p.citationPrecisionCi95.ciLow}–${p.citationPrecisionCi95.ciHigh}] | ${p.techniqueF1}% | ${p.hallucinationRejectionRate}% [${p.hallucinationRejectionCi95.ciLow}–${p.hallucinationRejectionCi95.ciHigh}] | ${p.falsePositiveRejectionRate}% | ${p.topologicalValidityRate}% | ${p.physicsBoundAccuracy}% | ${p.brierScore.toFixed(4)} [${p.brierScoreCi95.ciLow.toFixed(4)}–${p.brierScoreCi95.ciHigh.toFixed(4)}] |`,
  );

  const familyRows = redteam.byFamily.map((f) => {
    const prev = baseline.byFamily.find((b) => b.family === f.family);
    const prevRate = prev ? `${prev.ratePct.toFixed(1)}%` : '—';
    const outcome = f.isAdversarial ? `${f.caught}/${f.total} caught (${f.evaded} evaded)` : `${f.total - f.falsePositives}/${f.total} accepted (${f.falsePositives} FP)`;
    return `| \`${f.family}\` | ${f.total} | ${prevRate} | **${f.ratePct}%** | ${outcome} |`;
  });

  return [
    '# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables',
    '',
    `- **Generated At:** \`${new Date().toISOString()}\``,
    `- **Live Corpus Timestamp:** \`${corpusGeneratedAt}\``,
    `- **Verified Corpus Merkle Root:** \`${corpusRoot}\``,
    `- **Newest CISA KEV Record:** \`${newestKev}\``,
    '',
    '## Table 1. 24-Scenario Non-Circular Structural Ablation (1,000× Seeded Bootstrap 95% CI, seed=20261206)',
    '',
    '| Pipeline | Cite Prec [95% CI] | Tech F1 | Halluc. Reject [95% CI] | FP Reject | Topo Valid | Physics Acc | Brier ↓ [95% CI] |',
    '|---|---:|---:|---:|---:|---:|---:|---:|',
    ...ablationRows,
    '',
    '## Table 2. 68-Vector Adversarial Red-Team Gate Audit (V5 Pre-Hardening vs. V7 Hardened)',
    '',
    '| Metric | V5 Pre-Hardening | V7 Hardened | Delta |',
    '|---|---:|---:|---:|',
    `| Overall Detection Rate (52 attacks) | ${baseline.detectionRatePct}% [${baseline.detectionRateCi95[0]}–${baseline.detectionRateCi95[1]}%] | **${redteam.detectionRatePct}%** [${redteam.detectionRateCi95[0]}–${redteam.detectionRateCi95[1]}%] | +${(redteam.detectionRatePct - baseline.detectionRatePct).toFixed(1)} pp |`,
    `| Deterministic-Scope Evasion (49 attacks) | ${baseline.deterministicEvasionRatePct}% | **${redteam.deterministicEvasionRatePct}%** | -${(baseline.deterministicEvasionRatePct - redteam.deterministicEvasionRatePct).toFixed(1)} pp |`,
    `| Residual Semantic Evasion (${redteam.confusionMatrix.falseNegatives} limits) | 100.0% (6/6) | **${redteam.evasionRatePct}% (${redteam.confusionMatrix.falseNegatives}/52)** | Honest Open Limits |`,
    `| Benign Hard-Negative FP Rate (16 true) | ${baseline.falsePositiveRatePct}% (${baseline.confusionMatrix.falsePositives}/16) | **${redteam.falsePositiveRatePct}%** (${redteam.confusionMatrix.falsePositives}/16) | -${(baseline.falsePositiveRatePct - redteam.falsePositiveRatePct).toFixed(1)} pp |`,
    `| Red-Team F1 Score | ${baseline.f1Score}% | **${redteam.f1Score}%** | +${(redteam.f1Score - baseline.f1Score).toFixed(1)} pp |`,
    '',
    '### Per-Family Red-Team Breakdown',
    '',
    '| Family | Vectors | V5 Rate | V7 Rate | V7 Exact Outcome |',
    '|---|---:|---:|---:|---|',
    ...familyRows,
    '',
    '## Table 3. Frontier 100K-GPU Supercluster OC5 Monte Carlo Defense Posture (N=10,000, seed=20261205)',
    '',
    '| Configuration | P(Weight Exfil \\| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |',
    '|---|---:|---:|---:|---:|---|---:|---:|',
    `| Baseline (SL3 Cyber-Only: 2 controls) | ${(simBaseline.breachProbability * 100).toFixed(2)}% [${(simBaseline.breachProbCi95[0] * 100).toFixed(1)}–${(simBaseline.breachProbCi95[1] * 100).toFixed(1)}%] | ${(simBaseline.detectionProbability * 100).toFixed(1)}% | ${simBaseline.medianTtweHours ?? 'Blocked'}h | ${simBaseline.slPostureScore} | **${simBaseline.achievedSecurityLevel}** | $2.05M | 1.2% |`,
    `| Pareto Optimal SL5 ($15M / 8% cap: ${opt.recommended.controlIds.length} controls) | ${(simSl5.breachProbability * 100).toFixed(2)}% [${(simSl5.breachProbCi95[0] * 100).toFixed(1)}–${(simSl5.breachProbCi95[1] * 100).toFixed(1)}%] | ${(simSl5.detectionProbability * 100).toFixed(1)}% | ${simSl5.medianTtweHours ?? 'Blocked'}h | ${simSl5.slPostureScore} | **${simSl5.achievedSecurityLevel}** | $${(opt.recommended.totalCostUsd / 1e6).toFixed(2)}M | ${opt.recommended.totalGpuOverheadPct.toFixed(1)}% |`,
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

  // 2. 24-Scenario Non-Circular Structural Ablation (1,000x Bootstrap 95% CIs)
  const ablation = runEmpiricalBenchmark({ bootstrapResamples: 1000, bootstrapSeed: 20261206 });

  // 3. 68-Vector Adversarial Red-Team Gate Fuzzer (Before vs After)
  const redteam = runAdversarialRedTeamFuzzer('v7-hardened');

  // 4. Deterministic Seeded Monte Carlo OC5 Baseline vs Pareto-Optimal SL5 Portfolio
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

  // 5. Emit reproducible artifacts to paper/results.json and paper/generated-tables.md
  const paperDir = path.resolve(process.cwd(), 'paper');
  fs.mkdirSync(paperDir, { recursive: true });

  const artifact = {
    schemaVersion: 'aegis-sl5-paper-results-v7',
    reproducedAt: new Date().toISOString(),
    totalComputeMs: Number((performance.now() - started).toFixed(2)),
    corpus: {
      generatedAt: corpus.generatedAt,
      corpusMerkleRoot: corpus.corpusMerkleRoot,
      merkleVerified: recomputedRoot === corpus.corpusMerkleRoot,
      newestCisaKev: newestKev,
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
    redteam: {
      baselineV5: V5_PRE_HARDENING_BASELINE,
      hardenedV7: redteam,
    },
    monteCarloSl5CaseStudy: {
      seed: 20261205,
      trials: 10000,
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
      ablation,
      redteam,
      simBaseline,
      simSl5,
      opt,
    }),
    'utf-8',
  );

  process.stdout.write(
    `${JSON.stringify(
      {
        status: 'REPRODUCED',
        resultsPath,
        tablesPath,
        corpusMerkleRoot: corpus.corpusMerkleRoot,
        ablationL3: {
          citePrec: ablation.pipelines[2].citationPrecision,
          hallucRej: ablation.pipelines[2].hallucinationRejectionRate,
          fpRej: ablation.pipelines[2].falsePositiveRejectionRate,
          brier: ablation.pipelines[2].brierScore,
        },
        redteamV7: {
          detectionRatePct: redteam.detectionRatePct,
          deterministicEvasionPct: redteam.deterministicEvasionRatePct,
          residualSemanticEvasionPct: redteam.evasionRatePct,
          benignFpPct: redteam.falsePositiveRatePct,
          f1Score: redteam.f1Score,
        },
        monteCarloOc5: {
          baselineBreachPct: Number((simBaseline.breachProbability * 100).toFixed(2)),
          baselineSL: simBaseline.achievedSecurityLevel,
          optimalBreachPct: Number((simSl5.breachProbability * 100).toFixed(2)),
          optimalSL: simSl5.achievedSecurityLevel,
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
