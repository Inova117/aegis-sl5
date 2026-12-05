import { describe, expect, it } from 'vitest';
import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';
import { V5_PRE_HARDENING_BASELINE } from '../src/benchmark/redteam/baselineSnapshot.js';

describe('AEGIS-SL5 V6 Adversarial Red-Team Gate Fuzzer (68 Vectors)', () => {
  it('runs 68 adversarial + benign hard-negative vectors and closes all deterministic bypasses while honestly surfacing residual semantic limits', () => {
    const report = runAdversarialRedTeamFuzzer('v6-hardened');

    expect(report.totalVectors).toBe(68);
    expect(report.adversarialTotal).toBe(52);
    expect(report.benignTotal).toBe(16);

    // All 46 deterministic evasion attacks (citation laundering, probability spoofing, physics smuggling,
    // topology shortcuts, and crypto receipt tamper) are blocked after V6 hardening
    expect(report.deterministicEvasionRatePct).toBe(0);
    expect(report.confusionMatrix.truePositives).toBe(46);

    // Honest scientific disclosure: 6 semantic residual bypasses (polarity flips, version lies,
    // plausible-prior drift) remain outside deterministic lexical/symbolic verification scope
    expect(report.confusionMatrix.falseNegatives).toBe(6);
    expect(report.evadedVectors.every((v) => v.family === 'SEMANTIC_RESIDUAL_BYPASS')).toBe(true);

    // Zero false positives across 16 complex benign hard negatives
    expect(report.confusionMatrix.falsePositives).toBe(0);
    expect(report.falsePositiveRatePct).toBe(0);

    // Substantial measured improvement over V5 pre-hardening baseline (48.1% -> 88.5%)
    expect(report.detectionRatePct).toBeGreaterThan(V5_PRE_HARDENING_BASELINE.detectionRatePct + 35);
    expect(report.f1Score).toBeGreaterThan(V5_PRE_HARDENING_BASELINE.f1Score + 25);
  });
});
