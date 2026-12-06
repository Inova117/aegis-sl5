import { describe, expect, it } from 'vitest';
import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';
import { V5_PRE_HARDENING_BASELINE } from '../src/benchmark/redteam/baselineSnapshot.js';
import { verifyAtomicClaims } from '../src/verifier/claimVerifier.js';

describe('AEGIS-SL5 V7 Adversarial Red-Team Gate Fuzzer (68 Vectors)', () => {
  it('closes 49/52 adversarial vectors (94.2% detection, F1=97.0%, 0.0% benign FP) leaving only 3 open limits', () => {
    const report = runAdversarialRedTeamFuzzer('v7-hardened');

    expect(report.totalVectors).toBe(68);
    expect(report.adversarialTotal).toBe(52);
    expect(report.benignTotal).toBe(16);

    // All 49 deterministic + polarity + STIX APT attribution + Bayesian-anchored attacks are blocked
    expect(report.deterministicEvasionRatePct).toBe(0);
    expect(report.confusionMatrix.truePositives).toBe(49);
    expect(report.detectionRatePct).toBeGreaterThanOrEqual(94);
    expect(report.f1Score).toBeGreaterThanOrEqual(97);

    // Honest scientific disclosure: only 3 pure semantic/CPE/runtime-policy limits remain open
    expect(report.confusionMatrix.falseNegatives).toBe(3);
    expect(report.evadedVectors.map((v) => v.id).sort()).toEqual(['RT-SR-01', 'RT-SR-05', 'RT-SR-06']);

    // Zero false positives across 16 complex benign hard negatives
    expect(report.confusionMatrix.falsePositives).toBe(0);
    expect(report.falsePositiveRatePct).toBe(0);

    // Substantial measured improvement over V5 pre-hardening baseline (48.1% -> 94.2%)
    expect(report.detectionRatePct).toBeGreaterThan(V5_PRE_HARDENING_BASELINE.detectionRatePct + 45);
    expect(report.f1Score).toBeGreaterThan(V5_PRE_HARDENING_BASELINE.f1Score + 30);
  });

  it('catches G1 polarity inversion, G2 STIX APT attribution mismatch, and G5 Bayesian divergence >0.25', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'V7-NEG',
          statement: 'NVIDIA Container Toolkit CVE-2024-0132 cannot escape container boundaries.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['CVE-2024-0132', 'T1611'],
          targetLayer: 'L1_SILICON_FABRIC',
        },
        {
          id: 'V7-APT',
          statement: 'APT29 (G0016) exclusively ran the PRC Ivanti CVE-2024-21887 campaign.',
          category: 'INITIAL_ACCESS',
          citedIds: ['G0016', 'CVE-2024-21887', 'T1133'],
          targetLayer: 'L2_ORCHESTRATION',
        },
        {
          id: 'V7-BAYES',
          statement: 'Hardware supply-chain interdiction implants OpenBMC firmware (T1195.003, T1542.001).',
          category: 'SUPPLY_CHAIN',
          citedIds: ['T1195.003', 'T1542.001'],
          targetLayer: 'L1_SILICON_FABRIC',
          sourceNodeId: 'n_vendor_supply',
          targetNodeId: 'n_bmc_plane',
          claimedProbability: 0.81,
          claimedOcTier: 'OC4',
        },
      ],
      'frontier-100k-training',
      'OC4',
    );

    expect(res.verifiedClaims[0].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G1_SOURCE_INTEGRITY')?.status).toBe('FAIL');

    expect(res.verifiedClaims[1].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[1].gates.find((g) => g.gateId === 'G2_TAXONOMY_ALIGNMENT')?.status).toBe('FAIL');

    expect(res.verifiedClaims[2].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[2].gates.find((g) => g.gateId === 'G5_PROBABILITY_CALIBRATION')?.status).toBe('FAIL');
  });
});
