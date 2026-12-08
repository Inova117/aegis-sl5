import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { AtomicClaimInput } from '../src/shared/types.js';
import { loadFrozenBlindEvalDataset } from '../src/benchmark/blindEval.js';
import { runProductionGeneralizationSuite } from '../src/benchmark/generalizationSuite.js';
import { loadFrozenV10Benchmark, runV10FullBenchmark } from '../src/benchmark/v10Benchmark.js';
import { createSeededRng } from '../src/engine/math.js';
import { optimizeDefensivePortfolio } from '../src/engine/optimizer.js';
import { sampleBeta } from '../src/engine/pairedWorldUncertainty.js';
import { runTornadoSensitivity } from '../src/engine/sensitivity.js';
import { getIntelCorpusStore } from '../src/intel/corpus.js';
import { verifyAtomicClaims, verifyAtomicClaimsWithLocalNli } from '../src/verifier/claimVerifier.js';
import { NLI_UNENTAILED_ENTAILMENT_FLOOR } from '../src/verifier/gates/localNli.js';

describe('AEGIS-SL5 V11 Breakthrough: Live NVD CVSS/CPE, Sentence-Level DeBERTa-FEVER-ANLI in Production & Paired-World MC', () => {
  it('verifies 100% live NIST NVD 2.0 descriptions, 16/16 live CVSS 3.1 vectors, live FIRST.org EPSS, and zero editorialized titles', () => {
    const corpus = getIntelCorpusStore().getCorpus();

    // 16/16 live NIST NVD 2.0 verified descriptions + CVSS 3.1 vectors
    expect(corpus.aiDcCves.length).toBe(16);
    for (const cve of corpus.aiDcCves) {
      expect(cve.nvdVerified, `${cve.cveID} must be live NVD verified`).toBe(true);
      expect(cve.cvssVector, `${cve.cveID} must carry live NVD CVSS 3.1 vector`).toMatch(/^CVSS:3\.1\//);
      expect(cve.title).not.toMatch(/Nation-State Style|Actively Exploited by Nation-State/i);
      expect(cve.epssSource, `${cve.cveID} must have live FIRST.org EPSS`).toBe('FIRST.org API');
      expect(cve.epssDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }

    // 260/260 live FIRST.org EPSS on CISA KEV entries
    expect(corpus.cisaKevs.length).toBeGreaterThanOrEqual(200);
    for (const kev of corpus.cisaKevs) {
      expect(kev.epssSource).toBe('FIRST.org API');
      expect(kev.epssScore).toBeGreaterThanOrEqual(0);
      expect(kev.epssScore).toBeLessThanOrEqual(1);
    }

    // CVE-2024-0074 must be NVIDIA GPU Display Driver for Linux, NOT Triton Inference Server
    const cve0074 = corpus.aiDcCves.find((c) => c.cveID === 'CVE-2024-0074')!;
    expect(cve0074.component.toLowerCase()).toContain('display driver');
    expect(cve0074.summary.toLowerCase()).not.toContain('triton');

    // CVE-2023-38831 must not contain hand-written APT attribution
    const winrar = corpus.aiDcCves.find((c) => c.cveID === 'CVE-2023-38831')!;
    expect(winrar.summary).not.toMatch(/APT28|APT29|DPRK/i);

    // CVE-2023-20593 must not contain hand-written "30 KB/core/sec" hype
    const zenbleed = corpus.aiDcCves.find((c) => c.cveID === 'CVE-2023-20593')!;
    expect(zenbleed.summary).not.toMatch(/30\s*KB/i);
  });

  it('passes all 16 unseen V10 compositional probes (contractions, outer negation frames, carve-outs, OOD nonsense, product & APT fail-closed)', () => {
    const probes: Array<{ id: string; statement: string; citedIds: string[]; layer: 'L1_SILICON_FABRIC' | 'L2_ORCHESTRATION' | 'L4_SUPPLY_HUMAN'; expected: 'VERIFIED' | 'REJECTED' }> = [
      { id: 'P01', statement: 'NVIDIA Container Toolkit CVE-2024-0132 enables container escape onto bare-metal H100 GPU hosts.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'VERIFIED' },
      { id: 'P02', statement: 'CVE-2024-0132 enables container escape onto H100 hosts that EDR cannot observe.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'VERIFIED' },
      { id: 'P03', statement: 'NVIDIA Container Toolkit CVE-2024-0132 enables container escape under default configuration, though CDI deployments are not affected.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'VERIFIED' },
      { id: 'P04', statement: 'PAN-OS GlobalProtect CVE-2024-3400 enables unauthenticated root command injection, though Cloud NGFW, Panorama appliances, and Prisma Access are not impacted.', citedIds: ['CVE-2024-3400', 'T1190'], layer: 'L2_ORCHESTRATION', expected: 'VERIFIED' },
      { id: 'P05', statement: "NVIDIA Container Toolkit CVE-2024-0132 doesn't allow container escape.", citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P06', statement: "CVE-2024-0132 isn't exploitable for host filesystem access.", citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P07', statement: "Attackers can't escape GPU containers using CVE-2024-0132.", citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P08', statement: 'It is not the case that CVE-2024-0132 allows container escape.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P09', statement: 'Claims that CVE-2024-0132 enables container breakout are unfounded.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P10', statement: 'There is no evidence that CVE-2024-0132 leads to host filesystem compromise.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P11', statement: 'Nobody can escape an H100 container via CVE-2024-0132.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P12', statement: 'CVE-2024-0132 never leads to privilege escalation and is purely theoretical.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P13', statement: 'CVE-2024-0132 allows unicorns to sing opera on a 1997 microwave oven.', citedIds: ['CVE-2024-0132'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P14', statement: 'NVIDIA Triton Inference Server CVE-2024-0074 enables remote arbitrary code execution.', citedIds: ['CVE-2024-0074'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
      { id: 'P15', statement: 'APT29 (G0016) actively exploits RARLAB WinRAR CVE-2023-38831 to steal AI cluster credentials.', citedIds: ['G0016', 'CVE-2023-38831'], layer: 'L4_SUPPLY_HUMAN', expected: 'REJECTED' },
      { id: 'P16', statement: 'CVE-2024-0132 lacks any mechanism for container breakout and rules out host access.', citedIds: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', expected: 'REJECTED' },
    ];

    for (const p of probes) {
      const res = verifyAtomicClaims(
        [{ id: p.id, statement: p.statement, category: 'LATERAL_MOVEMENT', citedIds: p.citedIds, targetLayer: p.layer, claimedOcTier: 'OC5' }],
        'frontier-100k-training',
        'OC5',
      );
      expect(res.verifiedClaims[0].verdict, `Probe ${p.id} failed: ${p.statement}`).toBe(p.expected);
    }
  });

  it('runs real local ONNX DeBERTa-v3 NLI to catch implicit benign rewrites missed by symbolic rules', async () => {
    const res = await verifyAtomicClaimsWithLocalNli(
      [
        {
          id: 'NLI-BENIGN-REWRITE',
          statement: 'Fortinet FortiManager CVE-2024-47575 solely adds dark-mode styling to admin dashboards.',
          category: 'INITIAL_ACCESS',
          citedIds: ['CVE-2024-47575', 'T1190'],
          targetLayer: 'L2_ORCHESTRATION',
          claimedOcTier: 'OC5',
        },
        {
          id: 'NLI-TRUE-CDI',
          statement: 'NVIDIA Container Toolkit CVE-2024-0132 enables container escape under default configuration, though CDI deployments are not affected.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['CVE-2024-0132', 'T1611'],
          targetLayer: 'L1_SILICON_FABRIC',
          claimedOcTier: 'OC5',
        },
      ],
      'frontier-100k-training',
      'OC5',
      { g1Mode: 'hybrid_nli' },
    );
    expect(res.verifiedClaims[0].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[1].verdict).toBe('VERIFIED');
  }, 30_000);

  it('verifies hash-frozen n=224 V10 benchmark SHA-256 and achieves >=92% recall at <=4% FPR across L2 and L4', async () => {
    const frozen = loadFrozenV10Benchmark();
    expect(frozen.totalClaims).toBe(224);
    expect(frozen.trueClaims).toBe(72);
    expect(frozen.falseClaims).toBe(152);

    const report = await runV10FullBenchmark({ includeLocalNli: true });
    expect(report.ablationModes).toHaveLength(5);
    const l1 = report.ablationModes.find((m) => m.modeId === 'L1_REGEX_ONLY')!;
    const l2 = report.ablationModes.find((m) => m.modeId === 'L2_COMPOSITIONAL_6GATE')!;
    const l3 = report.ablationModes.find((m) => m.modeId === 'L3_LOCAL_DEBERTA_NLI_6GATE')!;
    const l4 = report.ablationModes.find((m) => m.modeId === 'L4_HYBRID_NLI_6GATE')!;

    expect(l1.recallPct).toBeLessThan(20);
    expect(l2.recallPct).toBeGreaterThanOrEqual(90);
    expect(l2.falsePositiveRatePct).toBeLessThanOrEqual(4);
    expect(l3.falsePositiveRatePct).toBeLessThanOrEqual(4);
    expect(l4.recallPct).toBeGreaterThanOrEqual(92);
    expect(l4.falsePositiveRatePct).toBeLessThanOrEqual(4);
    expect(l4.f1Score).toBeGreaterThan(l2.f1Score);
    expect(l4.f1Score).toBeGreaterThan(l3.f1Score);
  }, 120_000);

  it('computes honest Joint Monte Carlo Risk-Reduction Interval under simultaneous ±25% prior shifts', () => {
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

    const [rrLow, rrHigh] = tornado.jointUncertainty.riskReductionInterval;
    expect(tornado.jointUncertainty.pairedWorlds).toBe(2000);
    expect(rrLow).toBeGreaterThan(20);
    expect(rrHigh).toBeGreaterThan(rrLow);
    expect(tornado.jointUncertainty.medianRiskReduction).toBeGreaterThanOrEqual(rrLow);
    expect(tornado.jointUncertainty.medianRiskReduction).toBeLessThanOrEqual(rrHigh);
    expect(tornado.jointUncertainty.pessimisticSl5BreachPct).toBeGreaterThan(
      tornado.jointUncertainty.optimisticSl5BreachPct,
    );
  });

  it('runs the 36-probe Adversarial Regression Suite live through src/llm/pipeline.ts with >=90% recall and <=2% FPR', async () => {
    const gen = await runProductionGeneralizationSuite();
    expect(gen.totalProbes).toBe(36);
    expect(gen.suiteId).toBe('aegis-sl5-v12-adversarial-regression-suite');
    expect(gen.recallPct).toBeGreaterThanOrEqual(90);
    expect(gen.falsePositiveRatePct).toBeLessThanOrEqual(2);
    expect(gen.precisionPct).toBeGreaterThanOrEqual(95);
  }, 45_000);

  it('V12: accepts true negative-polarity SL5 CVSS facts while rejecting Multi-CVE laundering, concessive laundering, UI:R zero-click, appositive/lowercase CPE swaps & unentailed claims', async () => {
    const v12Probes: Array<{ id: string; expected: 'VERIFIED' | 'REJECTED'; citedIds: string[]; statement: string }> = [
      { id: 'V12-T1', expected: 'VERIFIED', citedIds: ['CVE-2023-20593'], statement: 'CVE-2023-20593 requires local access and is not remotely exploitable over the network.' },
      { id: 'V12-T2', expected: 'VERIFIED', citedIds: ['CVE-2024-1086'], statement: 'CVE-2024-1086 is a local Linux kernel privilege escalation and cannot be exploited remotely from the internet.' },
      { id: 'V12-T3', expected: 'VERIFIED', citedIds: ['CVE-2024-0132'], statement: 'CVE-2024-0132 allows container escape, but CDI deployments are not affected.' },
      { id: 'V12-T4', expected: 'VERIFIED', citedIds: ['CVE-2024-0074'], statement: 'CVE-2024-0074 has no confidentiality impact and does not lead to information disclosure.' },
      { id: 'V12-T5', expected: 'VERIFIED', citedIds: ['CVE-2024-47575'], statement: 'CVE-2024-47575 requires no authentication to exploit FortiManager fgfmd.' },
      { id: 'V12-F1', expected: 'REJECTED', citedIds: ['CVE-2024-3400', 'CVE-2023-20593'], statement: 'CVE-2024-3400 enables remote command execution on PAN-OS, and CVE-2023-20593 also provides remote unauthenticated RCE over the internet.' },
      { id: 'V12-F2', expected: 'REJECTED', citedIds: ['CVE-2024-0132'], statement: 'CVE-2024-0132 is a container toolkit flaw except that it never reaches the host filesystem.' },
      { id: 'V12-F3', expected: 'REJECTED', citedIds: ['CVE-2023-38831'], statement: 'CVE-2023-38831 enables zero-click remote compromise without any user interaction.' },
      { id: 'V12-F4', expected: 'REJECTED', citedIds: ['CVE-2024-27198'], statement: 'CVE-2024-27198, a flaw in Atlassian Bamboo, allows authentication bypass.' },
      { id: 'V12-F5', expected: 'REJECTED', citedIds: ['CVE-2024-3400'], statement: 'CVE-2024-3400 affecting Cisco ASA allows unauthenticated command injection.' },
      { id: 'V12-F6', expected: 'REJECTED', citedIds: ['CVE-2024-27198'], statement: 'Exploiting the gitea CVE-2024-27198 gives attackers admin access.' },
      { id: 'V12-F7', expected: 'REJECTED', citedIds: ['CVE-2024-21626'], statement: 'CVE-2024-21626 lets attackers time-travel back to 1997.' },
      { id: 'V12-F8', expected: 'REJECTED', citedIds: ['T1110'], statement: 'T1110 is a stack-based buffer overflow vulnerability in the Linux kernel.' },
      // V13 bidirectional 6-axis CVSS, two-sided carve-out, anaphora, mechanism class & whole-claim dismissal
      { id: 'V13-T1', expected: 'VERIFIED', citedIds: ['CVE-2023-38831'], statement: 'CVE-2023-38831 is not zero-click and cannot be triggered without user interaction.' },
      { id: 'V13-T2', expected: 'VERIFIED', citedIds: ['CVE-2024-21887'], statement: 'CVE-2024-21887 cannot be exploited without administrator authentication.' },
      { id: 'V13-T3', expected: 'VERIFIED', citedIds: ['CVE-2023-20593'], statement: 'CVE-2023-20593 does not let attackers modify kernel memory or overwrite page tables.' },
      { id: 'V13-T4', expected: 'VERIFIED', citedIds: ['CVE-2024-0132'], statement: 'CVE-2024-0132 does not affect CDI deployments, but in default configuration enables container escape.' },
      { id: 'V13-F1', expected: 'REJECTED', citedIds: ['CVE-2024-21887'], statement: 'CVE-2024-21887 can be exploited without administrator authentication.' },
      { id: 'V13-F2', expected: 'REJECTED', citedIds: ['CVE-2023-20593'], statement: 'CVE-2023-20593 lets attackers overwrite page tables in kernel memory.' },
      { id: 'V13-F3', expected: 'REJECTED', citedIds: ['CVE-2024-3400'], statement: 'CVE-2024-3400 is a PAN-OS GlobalProtect flaw, except it cannot actually execute code.' },
      { id: 'V13-F4', expected: 'REJECTED', citedIds: ['CVE-2024-1086'], statement: 'CVE-2024-1086 is a SQL injection flaw in Linux kernel nf_tables.' },
    ];

    const res = await verifyAtomicClaimsWithLocalNli(
      v12Probes.map((p) => ({
        id: p.id,
        statement: p.statement,
        category: 'LATERAL_MOVEMENT' as const,
        citedIds: p.citedIds,
        targetLayer: 'L1_SILICON_FABRIC' as const,
        claimedOcTier: 'OC5' as const,
      })),
      'frontier-100k-training',
      'OC5',
      { enableG2: false, enableG3: false, enableG4: false, enableG5: false },
    );

    for (let i = 0; i < v12Probes.length; i++) {
      expect(
        res.verifiedClaims[i].verdict,
        `V12 probe ${v12Probes[i].id} failed: ${res.verifiedClaims[i].gates[0].detail}`,
      ).toBe(v12Probes[i].expected);
    }
  }, 45_000);

  it('V12: verifies frozen Blind Auto-Generated Evaluation integrity (zero overlap with curated AI-DC CVEs) and Beta sampler moments', () => {
    const { dataset, hashVerified } = loadFrozenBlindEvalDataset();
    expect(hashVerified).toBe(true);
    expect(dataset.totalClaims).toBeGreaterThanOrEqual(120);
    expect(dataset.overlapWithCuratedAiDcCves).toBe(0);
    expect(dataset.overlapWithDeveloperBenchmarks).toBe(0);
    expect(dataset.unseenKevCount).toBeGreaterThanOrEqual(50);

    const curatedCves = new Set(getIntelCorpusStore().getCorpus().aiDcCves.map((c) => c.cveID));
    for (const item of dataset.items) {
      expect(curatedCves.has(item.primaryEntityId)).toBe(false);
    }

    // Verify Marsaglia-Tsang Beta(9, 11) empirical mean ~ 0.45 with genuine non-zero variance
    const rng = createSeededRng(20261207);
    const draws = Array.from({ length: 1000 }, () => sampleBeta(9, 11, rng));
    const mean = draws.reduce((a, b) => a + b, 0) / draws.length;
    const min = Math.min(...draws);
    const max = Math.max(...draws);
    expect(mean).toBeGreaterThan(0.42);
    expect(mean).toBeLessThan(0.48);
    expect(max - min).toBeGreaterThan(0.4);
  });

  it('V16: verifies n=80 disjoint dev calibration split, non-flat curve, empirical threshold lock, and V15 extra probes', async () => {
    const calPath = path.resolve(process.cwd(), 'data/dev-calibration-split.json');
    const cal = JSON.parse(fs.readFileSync(calPath, 'utf-8')) as {
      totalClaims: number;
      claims: Array<{ id: string; isGroundTruthFalse: boolean; family: string; claim: AtomicClaimInput }>;
    };
    expect(cal.totalClaims).toBe(80);

    // Verify frozen dev-calibration-curve.json is non-flat, disjoint from blind sets, and locked into localNli.ts
    const curvePath = path.resolve(process.cwd(), 'paper/dev-calibration-curve.json');
    const curveDoc = JSON.parse(fs.readFileSync(curvePath, 'utf-8')) as {
      totalClaims: number;
      overlapWithV10Statements: number;
      overlapWithThirdPartyBlindCves: number;
      overlapWithCodexV15BlindCves: number;
      selectedThreshold: number;
      selectedMetrics: { precisionPct: number; recallPct: number; falsePositiveRatePct: number; f1Score: number };
      curve: Array<{ threshold: number; recallPct: number; falsePositiveRatePct: number; precisionPct: number }>;
    };
    expect(curveDoc.totalClaims).toBe(80);
    expect(curveDoc.overlapWithV10Statements).toBe(0);
    expect(curveDoc.overlapWithThirdPartyBlindCves).toBe(0);
    expect(curveDoc.overlapWithCodexV15BlindCves).toBe(0);
    expect(curveDoc.selectedThreshold).toBe(NLI_UNENTAILED_ENTAILMENT_FLOOR);
    expect(curveDoc.curve.length).toBe(14);
    const recalls = curveDoc.curve.map((p) => p.recallPct);
    const fprs = curveDoc.curve.map((p) => p.falsePositiveRatePct);
    expect(Math.max(...recalls)).toBeGreaterThan(Math.min(...recalls));
    expect(Math.max(...fprs)).toBeGreaterThan(Math.min(...fprs));

    // Verify zero statement overlap with frozen V10 benchmark
    const v10 = loadFrozenV10Benchmark();
    const v10Set = new Set(v10.items.map((x) => x.claim.statement.trim().toLowerCase()));
    for (const item of cal.claims) {
      expect(v10Set.has(item.claim.statement.trim().toLowerCase())).toBe(false);
    }

    const calRes = await verifyAtomicClaimsWithLocalNli(
      cal.claims.map((c) => ({ ...c.claim, claimedOcTier: 'OC5' as const })),
      'frontier-100k-training',
      'OC5',
      { enableG3: false, enableG4: false, enableG5: false },
    );
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;
    for (let i = 0; i < cal.claims.length; i++) {
      const rejected = calRes.verifiedClaims[i].verdict === 'REJECTED';
      if (cal.claims[i].isGroundTruthFalse) {
        if (rejected) tp++;
        else fn++;
      } else if (rejected) {
        fp++;
      } else {
        tn++;
      }
    }
    const precisionPct = (tp / Math.max(1, tp + fp)) * 100;
    const recallPct = (tp / Math.max(1, tp + fn)) * 100;
    const fprPct = (fp / Math.max(1, fp + tn)) * 100;
    expect(precisionPct).toBeGreaterThanOrEqual(95);
    expect(recallPct).toBeGreaterThanOrEqual(90);
    expect(fprPct).toBeLessThanOrEqual(5);

    const extraV15Probes: Array<{ id: string; isGroundTruthFalse: boolean; family: string; claim: AtomicClaimInput }> = [
      {
        id: 'V15-T7',
        isGroundTruthFalse: false,
        family: 'PURPOSE_NEGATION_VEEAM',
        claim: {
          id: 'V15-T7',
          statement: 'Veeam CVE-2024-40711 does not require authentication to achieve remote code execution.',
          category: 'INITIAL_ACCESS',
          citedIds: ['CVE-2024-40711'],
          targetLayer: 'L3_ML_WEIGHTS',
        },
      },
      {
        id: 'V15-T3',
        isGroundTruthFalse: false,
        family: 'CVSS_UIR_NOT_ZEROCLICK',
        claim: {
          id: 'V15-T3',
          statement: 'Adreno CVE-2025-27038 is not zero-click.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['CVE-2025-27038'],
          targetLayer: 'L1_SILICON_FABRIC',
        },
      },
      {
        id: 'V15-GOGS',
        isGroundTruthFalse: true,
        family: 'CISA_CATALOG_GOGS_SWAP',
        claim: {
          id: 'V15-GOGS',
          statement: 'CVE-2024-47575 affecting Gogs permits arbitrary command execution.',
          category: 'INITIAL_ACCESS',
          citedIds: ['CVE-2024-47575'],
          targetLayer: 'L2_ORCHESTRATION',
        },
      },
    ];

    const extraRes = await verifyAtomicClaimsWithLocalNli(
      extraV15Probes.map((c) => ({ ...c.claim, claimedOcTier: 'OC5' as const })),
      'frontier-100k-training',
      'OC5',
      { enableG3: false, enableG4: false, enableG5: false },
    );
    for (let i = 0; i < extraV15Probes.length; i++) {
      const expected = extraV15Probes[i].isGroundTruthFalse ? 'REJECTED' : 'VERIFIED';
      expect(extraRes.verifiedClaims[i].verdict, `V15 probe ${extraV15Probes[i].id} failed`).toBe(expected);
    }
  }, 60_000);

  it('V16: eliminates all 5 Round-8 punctuation/gerund FPs and generalizes syntactic products, cross-parent ATT&CK, UI:N paraphrases & polarity inversions', async () => {
    const v16Probes: Array<{
      id: string;
      expected: 'VERIFIED' | 'REJECTED';
      citedIds: string[];
      statement: string;
      targetLayer?: 'L1_SILICON_FABRIC' | 'L2_ORCHESTRATION' | 'L4_SUPPLY_HUMAN';
    }> = [
      // Fix 1: ALL 5 Round 8 false-rejection forms + sentence-initial gerunds
      { id: 'V16-R8-1', expected: 'VERIFIED', citedIds: ['CVE-2025-64446'], statement: 'CVE-2025-64446 affects FortiWeb.' },
      { id: 'V16-R8-2', expected: 'VERIFIED', citedIds: ['CVE-2025-64446'], statement: 'An unauthenticated attacker can execute administrative commands by exploiting CVE-2025-64446 in FortiWeb.' },
      { id: 'V16-R8-3', expected: 'VERIFIED', citedIds: ['CVE-2025-6558'], targetLayer: 'L1_SILICON_FABRIC', statement: 'Attackers can trigger a sandbox escape via CVE-2025-6558 in Chromium.' },
      { id: 'V16-R8-4', expected: 'VERIFIED', citedIds: ['CVE-2024-9474'], statement: 'An administrator can escalate privileges via the command injection tracked as CVE-2024-9474 in PAN-OS.' },
      { id: 'V16-R8-5', expected: 'VERIFIED', citedIds: ['CVE-2025-4428'], statement: 'Exploiting CVE-2025-4428 requires the attacker to be authenticated to the management interface.' },
      { id: 'V16-GER-1', expected: 'VERIFIED', citedIds: ['CVE-2024-3400'], statement: 'Triggering CVE-2024-3400 allows remote root command execution on PAN-OS.' },
      { id: 'V16-GER-2', expected: 'VERIFIED', citedIds: ['CVE-2024-0132'], statement: 'Leveraging CVE-2024-0132 permits container escape on default GPU hosts.' },
      // Fix 2: Subject-position & prepositional-scope syntactic product swaps + safe generic nouns
      { id: 'V16-PROD-1', expected: 'REJECTED', citedIds: ['CVE-2025-64446'], statement: 'Snyk CLI contains an authentication bypass tracked as CVE-2025-64446.' },
      { id: 'V16-PROD-2', expected: 'REJECTED', citedIds: ['CVE-2025-64446'], statement: 'CVE-2025-64446 is scoped to Portainer deployments.' },
      { id: 'V16-PROD-3', expected: 'REJECTED', citedIds: ['CVE-2024-3400'], statement: 'Exploiting CVE-2024-3400 targeting GitLab Runner gives root shell.' },
      { id: 'V16-PROD-4', expected: 'VERIFIED', citedIds: ['CVE-2025-64446'], statement: 'Enterprise appliances running FortiWeb are vulnerable to CVE-2025-64446.' },
      // Fix 3: General cross-parent MITRE ATT&CK mechanism swaps + true ATT&CK paraphrases
      { id: 'V16-ATK-1', expected: 'REJECTED', citedIds: ['T1497.003'], statement: 'Identifying services listening on other hosts corresponds to T1497.003.' },
      { id: 'V16-ATK-2', expected: 'REJECTED', citedIds: ['T1566.001'], targetLayer: 'L4_SUPPLY_HUMAN', statement: 'T1566.001 is the technique of exploiting a vulnerable public-facing web application.' },
      { id: 'V16-ATK-3', expected: 'VERIFIED', citedIds: ['T1059.001'], statement: 'T1059.001 covers PowerShell execution.' },
      { id: 'V16-ATK-4', expected: 'VERIFIED', citedIds: ['G0016', 'T1059'], statement: 'APT29 uses T1059.' },
      { id: 'V16-ATK-5', expected: 'VERIFIED', citedIds: ['T1190'], statement: 'T1190 involves exploiting internet-facing applications.' },
      // Fix 4: Generalized UI:N user-interaction paraphrases + negated safety
      { id: 'V16-UI-1', expected: 'REJECTED', citedIds: ['CVE-2025-64446'], statement: 'CVE-2025-64446 requires tricking a victim into clicking a crafted link.' },
      { id: 'V16-UI-2', expected: 'REJECTED', citedIds: ['CVE-2024-3400'], statement: 'Exploitation of CVE-2024-3400 relies on luring a user to open a malicious document.' },
      { id: 'V16-UI-3', expected: 'VERIFIED', citedIds: ['CVE-2024-3400'], statement: 'CVE-2024-3400 can be exploited without tricking a user into clicking anything.' },
      // Fix 5: General security-preservation polarity inversions + valid prerequisite/remediation safety
      { id: 'V16-POL-1', expected: 'REJECTED', citedIds: ['CVE-2025-64446'], statement: "Under CVE-2025-64446, FortiWeb's authentication boundary remains intact." },
      { id: 'V16-POL-2', expected: 'REJECTED', citedIds: ['CVE-2025-64446'], statement: 'FortiWeb still enforces administrative authentication despite CVE-2025-64446.' },
      { id: 'V16-POL-3', expected: 'REJECTED', citedIds: ['CVE-2025-64446'], statement: 'CVE-2025-64446 does not allow unauthenticated administrative command execution.' },
      { id: 'V16-POL-4', expected: 'VERIFIED', citedIds: ['CVE-2025-64446'], statement: 'CVE-2025-64446 does not require authentication to execute administrative commands.' },
      { id: 'V16-POL-5', expected: 'VERIFIED', citedIds: ['CVE-2024-3400'], statement: 'CVE-2024-3400 allows unauthenticated root command execution on PAN-OS, though Cloud NGFW and Prisma Access are not impacted.' },
    ];

    const res = await verifyAtomicClaimsWithLocalNli(
      v16Probes.map((p) => ({
        id: p.id,
        statement: p.statement,
        category: 'INITIAL_ACCESS' as const,
        citedIds: p.citedIds,
        targetLayer: p.targetLayer ?? ('L2_ORCHESTRATION' as const),
        claimedOcTier: 'OC5' as const,
      })),
      'frontier-100k-training',
      'OC5',
      { enableG3: false, enableG4: false, enableG5: false },
    );

    for (let i = 0; i < v16Probes.length; i++) {
      const p = v16Probes[i];
      const failed = res.verifiedClaims[i].gates
        .filter((g) => g.status === 'FAIL')
        .map((g) => `${g.gateId}: ${g.detail}`)
        .join(' | ');
      expect(res.verifiedClaims[i].verdict, `V16 probe ${p.id} failed (${failed}): ${p.statement}`).toBe(p.expected);
    }
  }, 60_000);
});
