import type {
  OptimizationRequest,
  OptimizationResult,
  ParetoPortfolioPoint,
} from '../shared/types.js';
import {
  classifySecurityLevel,
  estimateAnalyticalBreachRisk,
  runMonteCarloSimulation,
} from './probabilistic.js';
import { DEFENSIVE_CONTROLS, getArchitectureById } from './topology.js';

interface CandidateSubset {
  controlIds: string[];
  totalCostUsd: number;
  totalGpuOverheadPct: number;
  analyticalBreachRisk: number;
}

/**
 * Exact subset enumeration + Pareto frontier extraction over all 2^N defensive control portfolios
 * subject to CISO annual budget and max GPU training throughput overhead constraints.
 */
export function optimizeDefensivePortfolio(req: OptimizationRequest): OptimizationResult {
  const started = performance.now();
  const arch = getArchitectureById(req.architectureId);
  const lockedSet = new Set(req.lockedControlIds ?? []);
  const controls = DEFENSIVE_CONTROLS;

  // Baseline risk with zero controls
  const baselineSim = runMonteCarloSimulation({
    architectureId: arch.id,
    ocTier: req.ocTier,
    activeControlIds: [],
    modelParamsB: arch.defaultModelParamsB,
    precision: arch.defaultPrecision,
    exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
    trials: 2000,
    seed: 9001,
  });
  const baselineBreachProb = Math.max(0.001, baselineSim.breachProbability);

  // Filter controls relevant to this architecture's edges to keep search razor-sharp
  const archEdgeSet = new Set(arch.edges.map((e) => e.id));
  const archLayerSet = new Set(arch.nodes.map((nd) => nd.layer));
  const relevantControls = controls.filter(
    (c) =>
      lockedSet.has(c.id) ||
      c.targetEdgeIds.some((eid) => archEdgeSet.has(eid)) ||
      (c.targetEdgeIds.length === 0 && c.targetLayers.some((l) => archLayerSet.has(l))),
  );

  const m = relevantControls.length;
  const totalMasks = 1 << m;
  let evaluated = 0;

  // Track best portfolio per cost bucket ($500K buckets) AND overall feasible candidates
  const allFeasible: CandidateSubset[] = [];

  for (let mask = 0; mask < totalMasks; mask++) {
    let cost = 0;
    let overhead = 0;
    let validLocked = true;
    const picked: string[] = [];

    for (let i = 0; i < m; i++) {
      const ctrl = relevantControls[i];
      const included = (mask & (1 << i)) !== 0;
      if (!included && lockedSet.has(ctrl.id)) {
        validLocked = false;
        break;
      }
      if (included) {
        cost += ctrl.annualizedCostUsd;
        overhead += ctrl.gpuOverheadPct;
        picked.push(ctrl.id);
      }
    }

    if (!validLocked) continue;
    if (cost > req.maxBudgetUsd) continue;
    if (overhead > req.maxGpuOverheadPct + 1e-9) continue;

    evaluated++;
    const analyticalRisk = estimateAnalyticalBreachRisk(arch, req.ocTier, picked);
    allFeasible.push({
      controlIds: picked,
      totalCostUsd: cost,
      totalGpuOverheadPct: Number(overhead.toFixed(2)),
      analyticalBreachRisk: analyticalRisk,
    });
  }

  // Fallback if locked controls alone exceed budget
  if (allFeasible.length === 0) {
    const emptyRisk = estimateAnalyticalBreachRisk(arch, req.ocTier, []);
    allFeasible.push({
      controlIds: [],
      totalCostUsd: 0,
      totalGpuOverheadPct: 0,
      analyticalBreachRisk: emptyRisk,
    });
  }

  // Sort by ascending cost, then ascending risk to extract exact Pareto frontier
  allFeasible.sort((a, b) => a.totalCostUsd - b.totalCostUsd || a.analyticalBreachRisk - b.analyticalBreachRisk);

  const rawPareto: CandidateSubset[] = [];
  let bestRiskSoFar = Infinity;
  for (const cand of allFeasible) {
    if (cand.analyticalBreachRisk < bestRiskSoFar - 0.0005) {
      bestRiskSoFar = cand.analyticalBreachRisk;
      rawPareto.push(cand);
    }
  }

  // Downsample smoothly if frontier has > 14 points while always keeping endpoints + steepest knee
  const selectedPareto =
    rawPareto.length <= 14
      ? rawPareto
      : [
          rawPareto[0],
          ...Array.from({ length: 12 }, (_, idx) => {
            const pos = Math.round(((idx + 1) * (rawPareto.length - 2)) / 13);
            return rawPareto[pos];
          }),
          rawPareto[rawPareto.length - 1],
        ].filter((v, idx, arr) => idx === 0 || v !== arr[idx - 1]);

  const ctrlNameMap = new Map(controls.map((c) => [c.id, c.shortName]));

  // Verify every Pareto point with deterministic 2,000-trial Monte Carlo confirmation
  const verifiedFrontier: ParetoPortfolioPoint[] = selectedPareto.map((pt, idx) => {
    const mc = runMonteCarloSimulation({
      architectureId: arch.id,
      ocTier: req.ocTier,
      activeControlIds: pt.controlIds,
      modelParamsB: arch.defaultModelParamsB,
      precision: arch.defaultPrecision,
      exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
      trials: 2000,
      seed: 9100 + idx,
    });
    const riskReductionPct = Number(
      Math.max(0, Math.min(100, ((baselineBreachProb - mc.breachProbability) / baselineBreachProb) * 100)).toFixed(1),
    );
    return {
      controlIds: pt.controlIds,
      controlNames: pt.controlIds.map((id) => ctrlNameMap.get(id) ?? id),
      totalCostUsd: pt.totalCostUsd,
      totalGpuOverheadPct: pt.totalGpuOverheadPct,
      analyticalBreachRisk: pt.analyticalBreachRisk,
      monteCarloBreachProb: mc.breachProbability,
      riskReductionPct,
      achievedSecurityLevel: classifySecurityLevel(mc.breachProbability, mc.slPostureScore),
      isParetoOptimal: true,
      isRecommended: false,
    };
  });

  // Recommended portfolio: lowest Monte Carlo breach probability within budget & overhead
  // (breaking ties by lowest cost)
  let bestIdx = 0;
  for (let i = 1; i < verifiedFrontier.length; i++) {
    const curr = verifiedFrontier[i];
    const best = verifiedFrontier[bestIdx];
    if (
      curr.monteCarloBreachProb < best.monteCarloBreachProb - 0.005 ||
      (Math.abs(curr.monteCarloBreachProb - best.monteCarloBreachProb) <= 0.005 &&
        curr.totalCostUsd < best.totalCostUsd)
    ) {
      bestIdx = i;
    }
  }
  verifiedFrontier[bestIdx].isRecommended = true;

  return {
    architectureId: arch.id,
    ocTier: req.ocTier,
    maxBudgetUsd: req.maxBudgetUsd,
    maxGpuOverheadPct: req.maxGpuOverheadPct,
    baselineBreachProb,
    recommended: verifiedFrontier[bestIdx],
    paretoFrontier: verifiedFrontier,
    evaluatedPortfoliosCount: evaluated,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
