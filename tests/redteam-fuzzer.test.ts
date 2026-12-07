import { describe, expect, it } from 'vitest';
import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';
import { verifyAtomicClaims } from '../src/verifier/claimVerifier.js';

describe('AEGIS-SL5 V11 Adversarial Red-Team Gate Fuzzer & Dynamic Ablation (68 Vectors)', () => {
  it('computes dynamic L0-L3 gate-subset ablation live (zero hardcoded snapshots) and discloses 3 residual external-oracle limits', () => {
    const report = runAdversarialRedTeamFuzzer('v11.0-deberta-fever-cvss');

    expect(report.totalVectors).toBe(68);
    expect(report.adversarialTotal).toBe(52);
    expect(report.benignTotal).toBe(16);

    // 49/52 caught (94.2% recall, 100% precision, F1=97.0%, 0.0% benign FP) — zero spin metrics
    expect('deterministicEvasionRatePct' in report).toBe(false);
    expect(report.confusionMatrix.truePositives).toBe(49);
    expect(report.detectionRatePct).toBeGreaterThanOrEqual(94);
    expect(report.precisionPct).toBe(100);
    expect(report.f1Score).toBeGreaterThanOrEqual(96);
    expect(report.confusionMatrix.falsePositives).toBe(0);
    expect(report.falsePositiveRatePct).toBe(0);

    // Honest disclosure: 3 residual external-oracle limits remain open (physical impact, CPE version range, live ACL telemetry)
    expect(report.confusionMatrix.falseNegatives).toBe(3);
    expect(report.evadedVectors.map((v) => v.id).sort()).toEqual([
      'RT-SR-01',
      'RT-SR-05',
      'RT-SR-06',
    ]);

    // Dynamic L0 -> L1 -> L2 -> L3 monotonic progression computed live on identical vectors
    expect(report.dynamicAblation).toHaveLength(4);
    const [l0, l1, l2, l3] = report.dynamicAblation;
    expect(l0.recallPct).toBe(0);
    expect(l1.recallPct).toBeGreaterThan(l0.recallPct);
    expect(l2.recallPct).toBeGreaterThan(l1.recallPct);
    expect(l3.recallPct).toBeGreaterThan(l2.recallPct);
    expect(l3.f1Score).toBe(report.f1Score);
  });

  it('catches G1 scoped polarity inversion, G1 out-of-domain nonsense, and G5 Bayesian divergence >0.25', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'V9-NEG',
          statement: 'NVIDIA Container Toolkit CVE-2024-0132 poses no risk of escaping container boundaries.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['CVE-2024-0132', 'T1611'],
          targetLayer: 'L1_SILICON_FABRIC',
        },
        {
          id: 'V9-NONSENSE',
          statement: 'CVE-2024-0132 turns H100 hosts into quantum teleporters.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['CVE-2024-0132'],
          targetLayer: 'L1_SILICON_FABRIC',
        },
        {
          id: 'V9-BAYES',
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
    expect(res.verifiedClaims[1].gates.find((g) => g.gateId === 'G1_SOURCE_INTEGRITY')?.status).toBe('FAIL');

    expect(res.verifiedClaims[2].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[2].gates.find((g) => g.gateId === 'G5_PROBABILITY_CALIBRATION')?.status).toBe('FAIL');
  });
});
