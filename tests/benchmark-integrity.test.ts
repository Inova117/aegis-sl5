import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseBenchmarkCliArgs } from '../scripts/run-benchmark.js';
import { runEmpiricalBenchmark } from '../src/benchmark/harness.js';
import {
  computeBootstrapCi95,
  oracleIsAuthoritativeId,
  oracleIsPhysicsValid,
  oracleIsTopologicallyValid,
  oracleMinPhysicalExfilHours,
} from '../src/benchmark/oracle.js';
import { BENCHMARK_SCENARIOS } from '../src/benchmark/scenarios.js';
import { DATACENTER_ARCHITECTURES } from '../src/engine/topology.js';
import { runThreatIntelligencePipeline } from '../src/llm/pipeline.js';
import { resetAegisDatabaseForTests } from '../src/storage/db.js';

describe('AEGIS-SL5 Non-Circular Benchmark Integrity, Bootstrap CIs & CLI Receipt Verifier', () => {
  it('independent oracle computes first-principles exfiltration bounds without touching claimVerifier', () => {
    const dnsHours = oracleMinPhysicalExfilHours(2000, 'FP8', 'DNS_TUNNELING');
    const nvmeHours = oracleMinPhysicalExfilHours(2000, 'FP8', 'INSIDER_ENCRYPTED_NVME');
    expect(dnsHours).toBeGreaterThan(45_000);
    expect(nvmeHours).toBeLessThan(0.3);

    expect(
      oracleIsPhysicsValid(
        {
          id: 'P1',
          statement: 'DNS 12h',
          category: 'EXFILTRATION',
          citedIds: ['AML.T0025'],
          targetLayer: 'L3_ML_WEIGHTS',
          claimedExfilHours: 12,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'DNS_TUNNELING',
        },
        2000,
        'FP8',
      ),
    ).toBe(false);
  });

  it('independent graph reachability oracle validates directed paths and rejects impossible reverse edges', () => {
    const arch = DATACENTER_ARCHITECTURES[0];
    expect(oracleIsTopologicallyValid(arch, 'n_orchestrator', 'n_gpu_nodes')).toBe(true);
    expect(oracleIsTopologicallyValid(arch, 'n_ext_edge', 'n_gpu_nodes')).toBe(true);
    expect(oracleIsTopologicallyValid(arch, 'n_model_weights', 'n_vendor_supply')).toBe(false);
    expect(oracleIsTopologicallyValid(arch, 'n_nonexistent', 'n_gpu_nodes')).toBe(false);
  });

  it('independent authoritative ID oracle distinguishes real MITRE/CISA records from fabricated IDs', () => {
    expect(oracleIsAuthoritativeId('CVE-2025-23266')).toBe(true);
    expect(oracleIsAuthoritativeId('AML.T0044')).toBe(true);
    expect(oracleIsAuthoritativeId('T1542.001')).toBe(true);
    expect(oracleIsAuthoritativeId('G0016')).toBe(true);
    expect(oracleIsAuthoritativeId('CVE-2025-99412')).toBe(false);
    expect(oracleIsAuthoritativeId('AML.T0999')).toBe(false);
  });

  it('computes deterministic seeded 95% Bootstrap CIs satisfying ciLow <= mean <= ciHigh', () => {
    const ci1 = computeBootstrapCi95([10, 20, 40, 80, 90, 100], 1000, 42, 2);
    const ci2 = computeBootstrapCi95([10, 20, 40, 80, 90, 100], 1000, 42, 2);
    expect(ci1).toEqual(ci2);
    expect(ci1.ciLow).toBeLessThanOrEqual(ci1.mean);
    expect(ci1.mean).toBeLessThanOrEqual(ci1.ciHigh);

    const constCi = computeBootstrapCi95([100, 100, 100, 100], 500, 42, 1);
    expect(constCi).toEqual({ mean: 100, ciLow: 100, ciHigh: 100 });
  });

  it('contains 24 scenarios with both labeled ground-truth valid claims and all 7 adversarial violation types', () => {
    expect(BENCHMARK_SCENARIOS).toHaveLength(24);
    const allLabeled = BENCHMARK_SCENARIOS.flatMap((s) => s.labeledAuditClaims);
    const validCount = allLabeled.filter((l) => !l.isGroundTruthFalse).length;
    const falseCount = allLabeled.filter((l) => l.isGroundTruthFalse).length;
    const violationTypes = new Set(allLabeled.filter((l) => l.isGroundTruthFalse).map((l) => l.violationType));

    expect(validCount).toBeGreaterThanOrEqual(10);
    expect(falseCount).toBeGreaterThanOrEqual(10);
    expect(violationTypes.size).toBe(7);
  });

  it('non-circular harness has zero strawman fabricated IDs in L1 lexical baseline (high honest cite precision)', () => {
    const report = runEmpiricalBenchmark({ bootstrapResamples: 500, bootstrapSeed: 20261206 });
    const l1 = report.pipelines.find((p) => p.pipelineId === 'lexical_no_gates')!;
    // Because L1 extracts only literal IDs from advisoryText (never injecting fake CVE-2025-00001),
    // its citation precision reflects genuine text precision (>90%) rather than an artificial strawman drop.
    expect(l1.citationPrecision).toBeGreaterThan(90);
    expect(l1.hallucinationRejectionRate).toBe(0);
    expect(l1.falsePositiveRejectionRate).toBe(0);
  });

  it('3-level structural ablation proves AEGIS-SL5 achieves 100% recall, 100% F1, and non-overlapping Wilson 95% CIs', () => {
    const report = runEmpiricalBenchmark({ bootstrapResamples: 1000, bootstrapSeed: 20261206 });
    const l1 = report.pipelines.find((p) => p.pipelineId === 'lexical_no_gates')!;
    const l2 = report.pipelines.find((p) => p.pipelineId === 'bm25_rag_id_check')!;
    const l3 = report.pipelines.find((p) => p.pipelineId === 'aegis_6gate_deterministic')!;

    expect(l3.citationPrecision).toBe(100);
    expect(l3.hallucinationRejectionRate).toBe(100);
    expect(l3.precision).toBe(100);
    expect(l3.f1Score).toBe(100);
    expect(l3.topologicalValidityRate).toBe(100);
    expect(l3.physicsBoundAccuracy).toBe(100);
    expect(l3.verifiedReceiptCoverage).toBe(100);
    expect(l3.hallucinationRejectionRate).toBeGreaterThan(l2.hallucinationRejectionRate);
    expect(l2.hallucinationRejectionRate).toBeGreaterThan(l1.hallucinationRejectionRate);

    // Non-overlapping Wilson 95% CIs on hallucination detection recall between L3 AEGIS and L1/L2
    expect(l3.hallucinationRejectionCi95.ciLow).toBeGreaterThan(l2.hallucinationRejectionCi95.ciHigh);
    expect(l3.hallucinationRejectionCi95.ciLow).toBeGreaterThan(l1.hallucinationRejectionCi95.ciHigh);

    // Honest false-positive over-rejection bound
    expect(l3.falsePositiveRejectionRate).toBe(0);
  });

  it('computes 6-Gate adversarial rejection matrix covering all 7 violation classes with accurate G1-G5 gate attribution', () => {
    const report = runEmpiricalBenchmark({ bootstrapResamples: 200, bootstrapSeed: 20261206 });
    expect(report.gateRejectionMatrix).toHaveLength(7);
    const totalCases = report.gateRejectionMatrix.reduce((a, r) => a + r.totalCases, 0);
    const totalAegis = report.gateRejectionMatrix.reduce((a, r) => a + r.aegisCaught, 0);
    const totalRag = report.gateRejectionMatrix.reduce((a, r) => a + r.ragCaught, 0);
    expect(totalCases).toBe(10);
    expect(totalAegis).toBe(10);
    expect(totalRag).toBe(2);

    expect(report.gateRejectionMatrix.find((r) => r.violationType === 'EXFIL_PHYSICS_VIOLATION')?.primaryCatchingGate).toBe('G4_EXFIL_PHYSICS');
    expect(report.gateRejectionMatrix.find((r) => r.violationType === 'NON_MONOTONIC_PROBABILITY')?.primaryCatchingGate).toBe('G5_PROBABILITY_CALIBRATION');
    expect(report.gateRejectionMatrix.find((r) => r.violationType === 'OC_OVERCONFIDENCE')?.primaryCatchingGate).toBe('G5_PROBABILITY_CALIBRATION');
  });

  it('parses multi-provider and OpenRouter 2026 frontier multi-model CLI flags cleanly', () => {
    const parsed = parseBenchmarkCliArgs([
      '--providers',
      'openai,anthropic,gemini,openrouter',
      '--models',
      'anthropic/claude-opus-5-5,openai/gpt-6.2,google/gemini-4',
      '--limit',
      '12',
    ]);
    expect(parsed.providers).toEqual(['openai', 'anthropic', 'gemini', 'openrouter']);
    expect(parsed.models).toEqual([
      'anthropic/claude-opus-5-5',
      'openai/gpt-6.2',
      'google/gemini-4',
    ]);
    expect(parsed.limit).toBe(12);
  });

  it('independent CLI verify:receipt returns exit 0 for intact signed dossier and exit 1 on 1-byte tamper', async () => {
    const db = resetAegisDatabaseForTests(':memory:');
    const dossier = await runThreatIntelligencePipeline({
      title: 'CLI Receipt Verification Test',
      rawText: 'NVIDIAScape CVE-2025-23266 (T1611) container escape on H100 nodes.',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      provider: 'deterministic',
    });
    db.saveDossier(dossier);
    db.addClaimReview({
      dossierId: dossier.dossierId,
      claimId: dossier.claims[0].claim.id,
      analystName: 'CLI Auditor',
      analystRole: 'SL5 Reviewer',
      decision: 'CONFIRMED',
      rationale: 'Verified for CLI receipt test.',
    });
    const signed = db.finalizeDossierSignoff(dossier.dossierId, 'CLI Auditor');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-cli-receipt-'));
    const intactPath = path.join(tmpDir, 'intact.json');
    const tamperedPath = path.join(tmpDir, 'tampered.json');
    try {
      fs.writeFileSync(intactPath, JSON.stringify(signed, null, 2), 'utf-8');
      const tampered = structuredClone(signed);
      tampered.claims[0].claim.statement += 'X';
      fs.writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2), 'utf-8');

      const tsxBin = path.resolve(process.cwd(), 'node_modules/.bin/tsx');
      const scriptPath = path.resolve(process.cwd(), 'scripts/verify-receipt.ts');

      const outIntact = execFileSync(tsxBin, [scriptPath, intactPath], { encoding: 'utf-8' });
      expect(outIntact).toContain('CRYPTOGRAPHICALLY INTACT');

      let tamperedExitCode = 0;
      let tamperedStderr = '';
      try {
        execFileSync(tsxBin, [scriptPath, tamperedPath], { encoding: 'utf-8', stdio: 'pipe' });
      } catch (err: unknown) {
        const e = err as { status?: number; stderr?: string };
        tamperedExitCode = e.status ?? 1;
        tamperedStderr = String(e.stderr ?? '');
      }
      expect(tamperedExitCode).toBe(1);
      expect(tamperedStderr).toContain('TAMPERING DETECTED');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
