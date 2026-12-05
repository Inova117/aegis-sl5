import { describe, expect, it } from 'vitest';
import { optimizeDefensivePortfolio } from '../src/engine/optimizer.js';
import {
  EXFIL_CHANNELS,
  calculateAllChannelsPhysics,
  calculateChannelPhysics,
  computeWeightPayloadBytes,
} from '../src/engine/physics.js';
import {
  createSeededRng,
  runMonteCarloSimulation,
  samplePertHours,
} from '../src/engine/probabilistic.js';
import { DATACENTER_ARCHITECTURES, DEFENSIVE_CONTROLS } from '../src/engine/topology.js';
import type { ExfilChannelId, OperationalCapacity } from '../src/shared/types.js';

describe('AEGIS-SL5 Exfiltration Physics, Bayesian Graph, Monte Carlo & Pareto Optimizer', () => {
  it('computes realistic entropy-adjusted weight payload sizes monotonically across precisions', () => {
    const fp32 = computeWeightPayloadBytes(2000, 'FP32');
    const fp16 = computeWeightPayloadBytes(2000, 'FP16');
    const fp8 = computeWeightPayloadBytes(2000, 'FP8');
    const int4 = computeWeightPayloadBytes(2000, 'INT4');

    expect(fp32).toBeGreaterThan(fp16);
    expect(fp16).toBeGreaterThan(fp8);
    expect(fp8).toBeGreaterThan(int4);
    expect(fp8).toBeGreaterThan(1.9e12);
    expect(fp8).toBeLessThan(2.1e12);
  });

  it('evaluates all 8 exfiltration channels sorted by stealth duration with valid physical invariants', () => {
    const all = calculateAllChannelsPhysics(2000, 'FP8');
    expect(all).toHaveLength(Object.keys(EXFIL_CHANNELS).length);
    for (let i = 1; i < all.length; i++) {
      expect(all[i].stealthHours).toBeGreaterThanOrEqual(all[i - 1].stealthHours);
    }
    for (const ch of all) {
      expect(ch.stealthHours).toBeGreaterThanOrEqual(ch.minPhysicalHours);
      expect(ch.payloadTiB).toBeGreaterThan(1.5);
    }
  });

  it('proves DNS tunneling & NVLink telemetry are infeasible for 2T FP8 while physical NVMe takes <1h', () => {
    const dns = calculateChannelPhysics(2000, 'FP8', 'DNS_TUNNELING');
    const telemetry = calculateChannelPhysics(2000, 'FP8', 'NVLINK_TELEMETRY_SIDECHANNEL');
    const nvme = calculateChannelPhysics(2000, 'FP8', 'INSIDER_ENCRYPTED_NVME');

    expect(dns.minPhysicalHours).toBeGreaterThan(40_000);
    expect(dns.feasibleWithin30Days).toBe(false);
    expect(telemetry.minPhysicalHours).toBeGreaterThan(200_000);
    expect(telemetry.feasibleWithin30Days).toBe(false);
    expect(nvme.minPhysicalHours).toBeLessThan(0.5);
    expect(nvme.feasibleWithin72Hours).toBe(true);
  });

  it('enforces hardware egress diode bandwidth cap across all external network channels', () => {
    const networkChannels: ExfilChannelId[] = [
      'INFINIBAND_RDMA_EGRESS',
      'CHECKPOINT_CLOUD_MIRROR',
      'HTTPS_COVERT_C2',
      'BMC_OOB_MANAGEMENT',
    ];
    for (const ch of networkChannels) {
      const uncapped = calculateChannelPhysics(2000, 'FP8', ch, []);
      const capped = calculateChannelPhysics(2000, 'FP8', ch, ['CTRL_RDMA_EGRESS_ALLOWLIST']);
      expect(capped.maxBandwidthMbps).toBeLessThanOrEqual(10);
      expect(capped.stealthHours).toBeGreaterThanOrEqual(uncapped.stealthHours);
    }
  });

  it('enforces Tensor DLP cap on API distillation and Two-Person physical cap on NVMe sleds', () => {
    const apiBase = calculateChannelPhysics(685, 'FP8', 'API_LOGPROB_DISTILLATION', []);
    const apiDlp = calculateChannelPhysics(685, 'FP8', 'API_LOGPROB_DISTILLATION', ['CTRL_WEIGHT_WATERMARK_DLP']);
    expect(apiDlp.maxBandwidthMbps).toBeLessThan(apiBase.maxBandwidthMbps);

    const nvmeBase = calculateChannelPhysics(2000, 'FP8', 'INSIDER_ENCRYPTED_NVME', []);
    const nvmeTwoPerson = calculateChannelPhysics(2000, 'FP8', 'INSIDER_ENCRYPTED_NVME', ['CTRL_TWO_PERSON_PHYSICAL']);
    expect(nvmeTwoPerson.stealthHours).toBeGreaterThan(nvmeBase.stealthHours * 100);
  });

  it('keeps Beta-PERT samples strictly within [min, max] with mean near (min + 4*mode + max)/6', () => {
    const rng = createSeededRng(7777);
    const pert: [number, number, number] = [4, 24, 96];
    const samples: number[] = [];
    for (let i = 0; i < 3000; i++) {
      const s = samplePertHours(pert, rng);
      expect(s).toBeGreaterThanOrEqual(pert[0]);
      expect(s).toBeLessThanOrEqual(pert[2]);
      samples.push(s);
    }
    const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
    const expectedMean = (4 + 4 * 24 + 96) / 6; // 32.67
    expect(Math.abs(mean - expectedMean)).toBeLessThan(1.5);
  });

  it('produces bit-exact reproducible Monte Carlo results for identical seeds', () => {
    const req = {
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5' as const,
      activeControlIds: ['CTRL_ZERO_TRUST_BASTION'],
      modelParamsB: 2000,
      precision: 'FP8' as const,
      exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR' as const,
      trials: 3000,
      seed: 133742,
    };
    const run1 = runMonteCarloSimulation(req);
    const run2 = runMonteCarloSimulation(req);

    expect(run1.breachProbability).toBe(run2.breachProbability);
    expect(run1.medianTtweHours).toBe(run2.medianTtweHours);
    expect(run1.detectionProbability).toBe(run2.detectionProbability);
    expect(run1.topPaths).toEqual(run2.topPaths);
  });

  it('exhibits Monte Carlo statistical convergence between 4,000 and 16,000 trials (overlapping 95% CIs)', () => {
    const base = {
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5' as const,
      activeControlIds: ['CTRL_ZERO_TRUST_BASTION', 'CTRL_EBPF_KERNEL_EDR'],
      modelParamsB: 2000,
      precision: 'FP8' as const,
      exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR' as const,
    };
    const sim4k = runMonteCarloSimulation({ ...base, trials: 4000, seed: 101 });
    const sim16k = runMonteCarloSimulation({ ...base, trials: 16000, seed: 202 });

    expect(Math.abs(sim4k.breachProbability - sim16k.breachProbability)).toBeLessThan(0.03);
    expect(sim4k.breachProbCi95[0]).toBeLessThanOrEqual(sim16k.breachProbCi95[1]);
    expect(sim16k.breachProbCi95[0]).toBeLessThanOrEqual(sim4k.breachProbCi95[1]);
  });

  it('scales breach probability monotonically across RAND threat actor tiers OC1 -> OC5', () => {
    const tiers: OperationalCapacity[] = ['OC1', 'OC2', 'OC3', 'OC4', 'OC5'];
    const probs = tiers.map(
      (ocTier) =>
        runMonteCarloSimulation({
          architectureId: 'frontier-100k-training',
          ocTier,
          activeControlIds: ['CTRL_ZERO_TRUST_BASTION'],
          modelParamsB: 2000,
          precision: 'FP8',
          exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
          trials: 3000,
          seed: 5050,
        }).breachProbability,
    );
    for (let i = 1; i < probs.length; i++) {
      expect(probs[i]).toBeGreaterThanOrEqual(probs[i - 1]);
    }
    expect(probs[4]).toBeGreaterThan(probs[0] + 0.4);
  });

  it('shows strict risk reduction from Unprotected -> Cyber-Only -> Full SL5', () => {
    const run = (activeControlIds: string[]) =>
      runMonteCarloSimulation({
        architectureId: 'frontier-100k-training',
        ocTier: 'OC5',
        activeControlIds,
        modelParamsB: 2000,
        precision: 'FP8',
        exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
        trials: 3500,
        seed: 4242,
      });

    const unprotected = run([]);
    const cyberOnly = run(['CTRL_ZERO_TRUST_BASTION', 'CTRL_EBPF_KERNEL_EDR']);
    const fullSl5 = run(DEFENSIVE_CONTROLS.map((c) => c.id));

    expect(cyberOnly.breachProbability).toBeLessThan(unprotected.breachProbability);
    expect(fullSl5.breachProbability).toBeLessThan(cyberOnly.breachProbability * 0.15);
    expect(fullSl5.achievedSecurityLevel).toBe('SL5');
  });

  it('simulates all 3 built-in architectures cleanly with ranked chokepoints and valid paths', () => {
    for (const arch of DATACENTER_ARCHITECTURES) {
      const sim = runMonteCarloSimulation({
        architectureId: arch.id,
        ocTier: 'OC5',
        activeControlIds: arch.defaultControlIds,
        modelParamsB: arch.defaultModelParamsB,
        precision: arch.defaultPrecision,
        exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
        trials: 1000,
        seed: 2026,
      });
      expect(sim.topPaths.length).toBeGreaterThan(0);
      expect(sim.chokepoints.length).toBeGreaterThan(0);
      expect(sim.slPostureScore).toBeGreaterThanOrEqual(0);
      expect(sim.slPostureScore).toBeLessThanOrEqual(100);
    }
  });

  it('solves exact Pareto defense frontier obeying strict budget and GPU overhead caps', () => {
    const maxBudgetUsd = 10_000_000;
    const maxGpuOverheadPct = 4.5;

    const opt = optimizeDefensivePortfolio({
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      maxBudgetUsd,
      maxGpuOverheadPct,
    });

    expect(opt.evaluatedPortfoliosCount).toBeGreaterThan(50);
    expect(opt.paretoFrontier.length).toBeGreaterThan(2);
    expect(opt.recommended.totalCostUsd).toBeLessThanOrEqual(maxBudgetUsd);
    expect(opt.recommended.totalGpuOverheadPct).toBeLessThanOrEqual(maxGpuOverheadPct + 1e-6);
    expect(opt.recommended.monteCarloBreachProb).toBeLessThan(opt.baselineBreachProb);

    // Non-dominated analytical frontier: strictly decreasing analytical risk as cost increases
    for (let i = 1; i < opt.paretoFrontier.length; i++) {
      expect(opt.paretoFrontier[i].totalCostUsd).toBeGreaterThanOrEqual(opt.paretoFrontier[i - 1].totalCostUsd);
      expect(opt.paretoFrontier[i].analyticalBreachRisk).toBeLessThanOrEqual(
        opt.paretoFrontier[i - 1].analyticalBreachRisk + 1e-5,
      );
    }
  });

  it('respects lockedControlIds inside the Pareto optimizer', () => {
    const opt = optimizeDefensivePortfolio({
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      maxBudgetUsd: 12_000_000,
      maxGpuOverheadPct: 6.5,
      lockedControlIds: ['CTRL_NVIDIA_CC', 'CTRL_HSM_SHAMIR'],
    });
    expect(opt.recommended.controlIds).toContain('CTRL_NVIDIA_CC');
    expect(opt.recommended.controlIds).toContain('CTRL_HSM_SHAMIR');
  });

  it('returns empty zero-cost fallback gracefully when budget is $0', () => {
    const opt = optimizeDefensivePortfolio({
      architectureId: 'sovereign-inference-fleet',
      ocTier: 'OC4',
      maxBudgetUsd: 0,
      maxGpuOverheadPct: 0,
    });
    expect(opt.recommended.controlIds).toEqual([]);
    expect(opt.recommended.totalCostUsd).toBe(0);
  });
});
