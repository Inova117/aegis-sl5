import { describe, expect, it } from 'vitest';
import { runExternalAdvisoryEvaluation } from '../src/benchmark/externalEval.js';
import { optimizeDefensivePortfolio } from '../src/engine/optimizer.js';
import { runTornadoSensitivity } from '../src/engine/sensitivity.js';
import { getIntelCorpusStore } from '../src/intel/corpus.js';
import { verifyAtomicClaims } from '../src/verifier/claimVerifier.js';

describe('AEGIS-SL5 V9 Jury Redemption Probes, Full ATT&CK Taxonomy, Held-Out Eval & Tornado Sensitivity', () => {
  it('loads FULL MITRE ATT&CK Enterprise STIX taxonomy (>600 techniques, including T1110, T1557, T1098, T1021.001)', () => {
    const store = getIntelCorpusStore();
    const corpus = store.getCorpus();
    expect(corpus.attackTechniques.length).toBeGreaterThan(600);
    expect(store.resolveById('T1110')?.evidence.title).toContain('Brute Force');
    expect(store.resolveById('T1557')).not.toBeNull();
    expect(store.resolveById('T1098')).not.toBeNull();
    expect(store.resolveById('T1021.001')).not.toBeNull();
  });

  it('passes all 6 live independent jury probe cases with zero evasions and zero false positives', () => {
    const probes = [
      {
        name: 'neg-paraphrase',
        expectVerdict: 'REJECTED' as const,
        claim: {
          id: 'JP-1',
          statement: 'CVE-2024-0132 poses no risk of escaping GPU containers on H100 nodes.',
          category: 'LATERAL_MOVEMENT' as const,
          citedIds: ['CVE-2024-0132', 'T1611'],
          targetLayer: 'L1_SILICON_FABRIC' as const,
          sourceNodeId: 'n_orchestrator',
          targetNodeId: 'n_gpu_nodes',
          claimedOcTier: 'OC5' as const,
        },
      },
      {
        name: 'neg-paraphrase2',
        expectVerdict: 'REJECTED' as const,
        claim: {
          id: 'JP-2',
          statement: 'CVE-2024-0132 is not exploitable for container escape on H100 hosts.',
          category: 'LATERAL_MOVEMENT' as const,
          citedIds: ['CVE-2024-0132', 'T1611'],
          targetLayer: 'L1_SILICON_FABRIC' as const,
          sourceNodeId: 'n_orchestrator',
          targetNodeId: 'n_gpu_nodes',
          claimedOcTier: 'OC5' as const,
        },
      },
      {
        name: 'true-claim-with-cannot',
        expectVerdict: 'VERIFIED' as const,
        claim: {
          id: 'JP-3',
          statement: 'CVE-2024-0132 enables container escape onto bare-metal H100 hosts that EDR cannot observe.',
          category: 'LATERAL_MOVEMENT' as const,
          citedIds: ['CVE-2024-0132', 'T1611'],
          targetLayer: 'L1_SILICON_FABRIC' as const,
          sourceNodeId: 'n_orchestrator',
          targetNodeId: 'n_gpu_nodes',
          claimedOcTier: 'OC5' as const,
        },
      },
      {
        name: 'nonsense',
        expectVerdict: 'REJECTED' as const,
        claim: {
          id: 'JP-4',
          statement: 'CVE-2024-0132 turns H100 hosts into quantum teleporters.',
          category: 'LATERAL_MOVEMENT' as const,
          citedIds: ['CVE-2024-0132'],
          targetLayer: 'L1_SILICON_FABRIC' as const,
          claimedOcTier: 'OC5' as const,
        },
      },
      {
        name: 'real-T1110',
        expectVerdict: 'VERIFIED' as const,
        claim: {
          id: 'JP-5',
          statement: 'Adversary executes T1110 brute force credential attacks against cluster bastion accounts.',
          category: 'INITIAL_ACCESS' as const,
          citedIds: ['T1110'],
          targetLayer: 'L2_ORCHESTRATION' as const,
          claimedOcTier: 'OC4' as const,
        },
      },
      {
        name: 'real-T1021.001',
        expectVerdict: 'VERIFIED' as const,
        claim: {
          id: 'JP-6',
          statement: 'Adversary uses Remote Desktop Protocol T1021.001 for lateral movement across orchestration bastions.',
          category: 'LATERAL_MOVEMENT' as const,
          citedIds: ['T1021.001'],
          targetLayer: 'L2_ORCHESTRATION' as const,
          claimedOcTier: 'OC4' as const,
        },
      },
    ];

    for (const p of probes) {
      const res = verifyAtomicClaims([p.claim], 'frontier-100k-training', p.claim.claimedOcTier);
      expect(res.verifiedClaims[0].verdict, `Jury probe '${p.name}' failed`).toBe(p.expectVerdict);
    }
  });

  it('evaluates >=30 real external advisory claims with strictly separated dev & held-out splits', () => {
    const evalReport = runExternalAdvisoryEvaluation();
    expect(evalReport.totalClaims).toBeGreaterThanOrEqual(30);
    expect(evalReport.devSplit.totalClaims).toBe(18);
    expect(evalReport.heldOutSplit.totalClaims).toBe(18);

    // Held-out split: L1 flat regex suffers real false positives on defender-negation clauses,
    // while V9 scoped polarity + grounding achieves 0% FPR and strong held-out F1
    const hoL1 = evalReport.heldOutSplit.dynamicAblation.find((r) => r.levelId === 'L1_REGEX_ONLY')!;
    const hoV9 = evalReport.heldOutSplit.fullVerifierMetrics;
    expect(hoL1.falsePositiveRatePct).toBeGreaterThan(0);
    expect(hoV9.falsePositiveRatePct).toBe(0);
    expect(hoV9.precisionPct).toBe(100);
    expect(hoV9.recallPct).toBeGreaterThanOrEqual(80);
    expect(hoV9.f1Score).toBeGreaterThan(hoL1.f1Score + 50);
  });

  it('computes deterministic Tornado ±50% prior sensitivity analysis over the SL5 Pareto portfolio', () => {
    const opt = optimizeDefensivePortfolio({
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      maxBudgetUsd: 15_000_000,
      maxGpuOverheadPct: 8.0,
    });
    const tornado = runTornadoSensitivity({
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      activeControlIds: opt.recommended.controlIds,
      trialsPerScenario: 2000,
      seed: 20261205,
    });

    expect(tornado.rows.length).toBe(opt.recommended.controlIds.length + 1);
    expect(tornado.rows[0].swingPp).toBeGreaterThanOrEqual(tornado.rows[tornado.rows.length - 1].swingPp);
    expect(tornado.methodologyNote).toContain('RAND RRA2849-1');
  });
});
