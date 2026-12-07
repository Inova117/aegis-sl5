import type {
  DatacenterArchitecture,
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
} from '../shared/types.js';
import { computeEffectiveEdges } from './graphAnalysis.js';
import { createSeededRng } from './math.js';
import { calculateChannelPhysics } from './physics.js';
import { DEFENSIVE_CONTROLS } from './topology.js';

type EffectiveEdgeState = ReturnType<typeof computeEffectiveEdges>[number];

export interface JointUncertaintyInterval {
  /** Number of independent paired-world Monte Carlo draws (same priors for baseline & SL5 per world) */
  pairedWorlds: number;
  /** Median paired risk-reduction factor across all N worlds: median(P_baseline(w) / P_sl5(w)) */
  medianRiskReduction: number;
  /** 5th-95th percentile paired-world risk-reduction interval [p5, p95] */
  riskReductionInterval: [number, number];
  /** 95th percentile (pessimistic) SL5 breach % across paired worlds */
  pessimisticSl5BreachPct: number;
  /** 50th percentile (median) SL5 breach % across paired worlds */
  medianSl5BreachPct: number;
  /** 5th percentile (optimistic) SL5 breach % across paired worlds */
  optimisticSl5BreachPct: number;
  /** 95th percentile (pessimistic) baseline breach % across paired worlds */
  pessimisticBaselineBreachPct: number;
  /** 50th percentile (median) baseline breach % across paired worlds */
  medianBaselineBreachPct: number;
  /** 5th percentile (optimistic) baseline breach % across paired worlds */
  optimisticBaselineBreachPct: number;
}

interface CompactEdge {
  srcBit: number;
  dstBit: number;
  q: number;
}

/**
 * Exact analytical graph reachability probability via Shannon edge factoring
 * over the active attack-graph edges (eliminating inner Monte Carlo discretization noise).
 */
function exactReachabilityProb(
  entryMask: number,
  targetBit: number,
  edges: CompactEdge[],
): number {
  const factor = (reached: number, active: CompactEdge[]): number => {
    if ((reached & targetBit) !== 0) return 1;
    // Find first frontier edge leaving `reached` whose destination is not yet reached
    let chosenIdx = -1;
    for (let i = 0; i < active.length; i++) {
      const e = active[i];
      if ((reached & e.srcBit) !== 0 && (reached & e.dstBit) === 0) {
        chosenIdx = i;
        break;
      }
    }
    if (chosenIdx === -1) return 0;

    const chosen = active[chosenIdx];
    const remaining: CompactEdge[] = [];
    for (let i = 0; i < active.length; i++) {
      if (i === chosenIdx) continue;
      const e = active[i];
      if ((reached & e.dstBit) === 0) remaining.push(e);
    }

    const q = chosen.q;
    const pWith = q > 0 ? factor(reached | chosen.dstBit, remaining) : 0;
    const pWithout = q < 1 ? factor(reached, remaining) : 0;
    return q * pWith + (1 - q) * pWithout;
  };

  return factor(entryMask, edges);
}

function applyWorldToEdges(
  baseEdges: EffectiveEdgeState[],
  nodeBitById: Map<string, number>,
  ctrlMap: Map<string, (typeof DEFENSIVE_CONTROLS)[number]>,
  edgePriorScale: number,
  ctrlMultipliers: Map<string, number>,
): CompactEdge[] {
  const out: CompactEdge[] = [];
  for (const edge of baseEdges) {
    const srcBit = nodeBitById.get(edge.source);
    const dstBit = nodeBitById.get(edge.target);
    if (srcBit === undefined || dstBit === undefined) continue;

    let p = edge.posteriorSuccessProb;
    // Apply shared baseline edge prior multiplier in odds space
    const odds = (p / Math.max(1e-5, 1 - p)) * edgePriorScale;
    p = odds / (1 + odds);

    // Apply per-control log-odds multiplier shift for all controls active on this edge
    let totalShift = 0;
    for (const cid of edge.appliedControls) {
      const ctrl = ctrlMap.get(cid);
      const mult = ctrlMultipliers.get(cid) ?? 1;
      if (ctrl) totalShift += ctrl.hardeningLogOddsDelta * (1 - mult);
    }
    if (totalShift !== 0) {
      const logOdds = Math.log(Math.max(1e-5, p) / Math.max(1e-5, 1 - p)) + totalShift;
      p = 1 / (1 + Math.exp(-logOdds));
    }
    p = Math.min(0.995, Math.max(0.0005, p));
    const q = Math.min(0.995, Math.max(0, p * (1 - edge.posteriorDetectionProb)));
    out.push({ srcBit, dstBit, q });
  }
  return out;
}

function quantile(sorted: number[], q: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor(q * (sorted.length - 1))));
  return sorted[idx];
}

/**
 * TRUE Paired-World Monte Carlo Sensitivity (`N = 2,000` independent parameter worlds):
 * In each world `w`, samples ONE shared baseline edge-prior scale (`Uniform[0.75, 1.25]`)
 * and ONE shared vector of per-control log-odds scales (`Uniform[0.75, 1.25]`), then computes
 * BOTH `P_baseline(w)` and `P_sl5(w)` in that exact same world to obtain the exact paired
 * ratio `R(w) = P_baseline(w) / P_sl5(w)` (median and 5th-95th percentile interval).
 */
export function runPairedWorldMonteCarlo(params: {
  arch: DatacenterArchitecture;
  ocTier: OperationalCapacity;
  activeControlIds: string[];
  modelParamsB: number;
  precision: PrecisionFormat;
  exfilChannelId: ExfilChannelId;
  seed: number;
  worlds?: number;
}): JointUncertaintyInterval {
  const worlds = params.worlds ?? 2000;
  const rng = createSeededRng(params.seed + 777);
  const ctrlMap = new Map(DEFENSIVE_CONTROLS.map((c) => [c.id, c]));
  const cyberOnlyIds = ['CTRL_ZERO_TRUST_BASTION', 'CTRL_EBPF_KERNEL_EDR'];

  const baseEdgesCyber = computeEffectiveEdges(params.arch, params.ocTier, cyberOnlyIds);
  const baseEdgesSl5 = computeEffectiveEdges(params.arch, params.ocTier, params.activeControlIds);

  const cyberExfil = calculateChannelPhysics(params.modelParamsB, params.precision, params.exfilChannelId, cyberOnlyIds);
  const sl5Exfil = calculateChannelPhysics(
    params.modelParamsB,
    params.precision,
    params.exfilChannelId,
    params.activeControlIds,
  );
  const cyberExfilPass = 1 - (1 - Math.exp(-cyberExfil.stealthHours / 960)) * 0.45;
  const sl5ExfilPass = 1 - (1 - Math.exp(-sl5Exfil.stealthHours / 960)) * 0.45;

  const nodeBitById = new Map<string, number>();
  params.arch.nodes.forEach((n, idx) => {
    nodeBitById.set(n.id, 1 << idx);
  });
  let entryMask = 0;
  for (const n of params.arch.nodes) {
    if (n.isEntryPoint) entryMask |= nodeBitById.get(n.id) ?? 0;
  }
  const weightNode =
    params.arch.nodes.find((n) => n.id === 'n_model_weights') ??
    params.arch.nodes.find((n) => n.isCrownJewel);
  const targetBit = weightNode ? (nodeBitById.get(weightNode.id) ?? 0) : 0;

  const allControlIds = DEFENSIVE_CONTROLS.map((c) => c.id);
  const ratios: number[] = [];
  const basePcts: number[] = [];
  const sl5Pcts: number[] = [];

  for (let w = 0; w < worlds; w++) {
    const edgePriorScale = 0.75 + rng() * 0.5; // Uniform[0.75, 1.25]
    const ctrlMults = new Map<string, number>();
    for (const cid of allControlIds) {
      ctrlMults.set(cid, 0.75 + rng() * 0.5); // Independent Uniform[0.75, 1.25] shared by baseline & SL5 in world w
    }

    const cyberCompact = applyWorldToEdges(baseEdgesCyber, nodeBitById, ctrlMap, edgePriorScale, ctrlMults);
    const sl5Compact = applyWorldToEdges(baseEdgesSl5, nodeBitById, ctrlMap, edgePriorScale, ctrlMults);

    const pBase = exactReachabilityProb(entryMask, targetBit, cyberCompact) * cyberExfilPass;
    const pSl5 = exactReachabilityProb(entryMask, targetBit, sl5Compact) * sl5ExfilPass;

    basePcts.push(pBase * 100);
    sl5Pcts.push(pSl5 * 100);
    ratios.push(pBase / Math.max(1e-5, pSl5));
  }

  ratios.sort((a, b) => a - b);
  basePcts.sort((a, b) => a - b);
  sl5Pcts.sort((a, b) => a - b);

  return {
    pairedWorlds: worlds,
    medianRiskReduction: Number(quantile(ratios, 0.5).toFixed(1)),
    riskReductionInterval: [
      Math.round(quantile(ratios, 0.05)),
      Math.round(quantile(ratios, 0.95)),
    ],
    optimisticSl5BreachPct: Number(quantile(sl5Pcts, 0.05).toFixed(2)),
    medianSl5BreachPct: Number(quantile(sl5Pcts, 0.5).toFixed(2)),
    pessimisticSl5BreachPct: Number(quantile(sl5Pcts, 0.95).toFixed(2)),
    optimisticBaselineBreachPct: Number(quantile(basePcts, 0.05).toFixed(2)),
    medianBaselineBreachPct: Number(quantile(basePcts, 0.5).toFixed(2)),
    pessimisticBaselineBreachPct: Number(quantile(basePcts, 0.95).toFixed(2)),
  };
}
