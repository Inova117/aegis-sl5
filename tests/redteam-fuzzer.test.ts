import { describe, expect, it } from 'vitest';
import { runAdversarialRedTeamFuzzer } from '../src/benchmark/adversarialFuzzer.js';
import { verifyAtomicClaims } from '../src/verifier/claimVerifier.js';

describe('AEGIS-SL5 V9 Adversarial Red-Team Gate Fuzzer & Dynamic Ablation (68 Vectors)', () => {
  it('computes dynamic L0-L3 gate-subset ablation live (zero hardcoded snapshots) and discloses 4 external-oracle limits', () => {
    const report = runAdversarialRedTeamFuzzer('v9-semantic-hardened');

    expect(report.totalVectors).toBe(68);
    expect(report.adversarialTotal).toBe(52);
    expect(report.benignTotal).toBe(16);

    // Zero deterministic-scope evasion; 48/52 caught (92.3% recall, 100% precision, F1=96.0%, 0.0% benign FP)
    expect(report.deterministicEvasionRatePct).toBe(0);
    expect(report.confusionMatrix.truePositives).toBe(48);
    expect(report.detectionRatePct).toBeGreaterThanOrEqual(92);
    expect(report.precisionPct).toBe(100);
    expect(report.f1Score).toBeGreaterThanOrEqual(95);
    expect(report.confusionMatrix.falsePositives).toBe(0);
    expect(report.falsePositiveRatePct).toBe(0);

    // Honest disclosure: 4 external-oracle limits remain open without hand-authored attribution hacks
    expect(report.confusionMatrix.falseNegatives).toBe(4);
    expect(report.evadedVectors.map((v) => v.id).sort()).toEqual([
      'RT-SR-01',
      'RT-SR-04',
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
