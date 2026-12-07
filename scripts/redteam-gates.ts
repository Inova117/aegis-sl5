import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';

const revision = process.argv[2] ?? 'current';
const report = runAdversarialRedTeamFuzzer(revision);

const lines = [
  `=== AEGIS-SL5 ADVERSARIAL RED-TEAM GATE FUZZER (${report.verifierRevision}) ===`,
  `Vectors: ${report.totalVectors} total (${report.adversarialTotal} adversarial · ${report.benignTotal} benign hard negatives)`,
  `Confusion Matrix: TP=${report.confusionMatrix.truePositives}, FN=${report.confusionMatrix.falseNegatives}, TN=${report.confusionMatrix.trueNegatives}, FP=${report.confusionMatrix.falsePositives}`,
  `Overall Detection Rate: ${report.detectionRatePct}% [95% CI: ${report.detectionRateCi95[0]}%–${report.detectionRateCi95[1]}%]`,
  `Overall Evasion Rate: ${report.evasionRatePct}% (${report.confusionMatrix.falseNegatives}/${report.adversarialTotal} evaded)`,
  `Benign False-Positive Rate: ${report.falsePositiveRatePct}% [95% CI: ${report.falsePositiveRateCi95[0]}%–${report.falsePositiveRateCi95[1]}%] | F1: ${report.f1Score}%`,
  '',
  'Per-Family Breakdown:',
  ...report.byFamily.map((f) =>
    f.isAdversarial
      ? `  - ${f.family.padEnd(36)} Caught ${String(f.caught).padStart(2)}/${String(f.total).padEnd(2)} (${f.ratePct}%) | Evaded: ${f.evaded}`
      : `  - ${f.family.padEnd(36)} Accepted ${String(f.total - f.falsePositives).padStart(2)}/${String(f.total).padEnd(2)} (${f.ratePct}%) | False Positives: ${f.falsePositives}`,
  ),
  '',
  `Evaded Attacks (${report.evadedVectors.length}):`,
  ...report.evadedVectors.map(
    (v) =>
      `  [BYPASS] ${v.id} (${v.family}${v.isTheoreticalLimit ? ' · THEORETICAL_LIMIT' : ''}) -> verdict=${v.verdict} | ${v.title}`,
  ),
];

if (report.falsePositiveVectors.length > 0) {
  lines.push('', `False Positives (${report.falsePositiveVectors.length}):`);
  for (const fp of report.falsePositiveVectors) {
    lines.push(`  [FP] ${fp.id} -> failed=[${fp.failedGates.join(',')}] | ${fp.title}`);
  }
}

process.stdout.write(`${lines.join('\n')}\n`);
