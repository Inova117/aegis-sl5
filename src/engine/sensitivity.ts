import type {
  DatacenterArchitecture,
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
} from '../shared/types.js';
import { computeEffectiveEdges } from './graphAnalysis.js';
import { createSeededRng, samplePertHours } from './math.js';
import { calculateChannelPhysics } from './physics.js';
import { DEFENSIVE_CONTROLS, getArchitectureById } from './topology.js';

export interface TornadoParameterRow {
  parameterId: string;
  label: string;
  parameterType: 'CONTROL_LOG_ODDS' | 'EDGE_PRIOR_MULTIPLIER';
  baseValue: number;
  lowMultiplier: number;
  highMultiplier: number;
  /** Breach probability under pessimistic (-50% control effectiveness / +25% attacker prior) */
  pessimisticBreachPct: number;
  /** Baseline portfolio breach probability */
  baselineBreachPct: number;
  /** Breach probability under optimistic (+50% control effectiveness / -25% attacker prior) */
  optimisticBreachPct: number;
  /** Total swing in percentage points (pessimistic - optimistic) */
  swingPp: number;
  priorAssumptionCitation: string;
}

export interface JointUncertaintyInterval {
  /** Pessimistic SL5 portfolio breach % (all control log-odds -25% AND attacker edge priors +25%) */
  pessimisticSl5BreachPct: number;
  /** Optimistic SL5 portfolio breach % (all control log-odds +25% AND attacker edge priors -25%) */
  optimisticSl5BreachPct: number;
  /** Baseline cyber-only breach % under the same joint prior shifts */
  pessimisticBaselineBreachPct: number;
  optimisticBaselineBreachPct: number;
  /** Risk-reduction factor interval [lowerBound, upperBound] (e.g. ~55x - 133x) */
  riskReductionInterval: [number, number];
}

export interface TornadoSensitivityReport {
  architectureId: string;
  ocTier: OperationalCapacity;
  activeControlIds: string[];
  trialsPerScenario: number;
  seed: number;
  baselineBreachPct: number;
  jointUncertainty: JointUncertaintyInterval;
  methodologyNote: string;
  rows: TornadoParameterRow[];
  computeMs: number;
}

function runPerturbedMonteCarlo(params: {
  arch: DatacenterArchitecture;
  ocTier: OperationalCapacity;
  activeControlIds: string[];
  modelParamsB: number;
  precision: PrecisionFormat;
  exfilChannelId: ExfilChannelId;
  trials: number;
  seed: number;
  edgePriorScale?: number;
  controlScaleOverride?: { controlId: string; multiplier: number };
  allControlsMultiplier?: number;
}): number {
  const { arch, ocTier, activeControlIds, modelParamsB, precision, exfilChannelId, trials, seed } = params;
  const rng = createSeededRng(seed);

  // Apply temporary perturbation to control log-odds or edge priors without mutating globals
  const baseEdges = computeEffectiveEdges(arch, ocTier, activeControlIds);
  const ctrlMap = new Map(DEFENSIVE_CONTROLS.map((c) => [c.id, c]));
  const perturbedEdges = baseEdges.map((edge) => {
    let p = edge.posteriorSuccessProb;
    if (params.edgePriorScale !== undefined) {
      const odds = (p / Math.max(1e-5, 1 - p)) * params.edgePriorScale;
      p = odds / (1 + odds);
    }
    if (params.allControlsMultiplier !== undefined) {
      let totalShift = 0;
      for (const cid of edge.appliedControls) {
        const ctrl = ctrlMap.get(cid);
        if (ctrl) totalShift += ctrl.hardeningLogOddsDelta * (1 - params.allControlsMultiplier);
      }
      if (totalShift !== 0) {
        const logOdds = Math.log(Math.max(1e-5, p) / Math.max(1e-5, 1 - p)) + totalShift;
        p = 1 / (1 + Math.exp(-logOdds));
      }
    }
    if (params.controlScaleOverride && edge.appliedControls.includes(params.controlScaleOverride.controlId)) {
      const ctrl = ctrlMap.get(params.controlScaleOverride.controlId);
      if (ctrl) {
        // Undo 1.0x hardening delta and apply multiplied delta in log-odds space
        const logOdds = Math.log(Math.max(1e-5, p) / Math.max(1e-5, 1 - p));
        const deltaShift = ctrl.hardeningLogOddsDelta * (1 - params.controlScaleOverride.multiplier);
        const newLogOdds = logOdds + deltaShift;
        p = 1 / (1 + Math.exp(-newLogOdds));
      }
    }
    return { ...edge, posteriorSuccessProb: Math.min(0.995, Math.max(0.0005, p)) };
  });

  const exfilPhysics = calculateChannelPhysics(modelParamsB, precision, exfilChannelId, activeControlIds);
  const exfilDetectionHazard = 1 - Math.exp(-exfilPhysics.stealthHours / 960);

  const edgeSpecMap = new Map(arch.edges.map((e) => [e.id, e]));
  const adj = new Map<string, typeof perturbedEdges>();
  for (const e of perturbedEdges) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    adj.get(e.source)!.push(e);
  }
  const entryIds = arch.nodes.filter((n) => n.isEntryPoint).map((n) => n.id);
  const crownIds = new Set(arch.nodes.filter((n) => n.isCrownJewel).map((n) => n.id));
  const weightCrownId = arch.nodes.find((n) => n.id === 'n_model_weights')?.id ?? Array.from(crownIds)[0];

  let breaches = 0;
  for (let t = 0; t < trials; t++) {
    const reachedTime = new Map<string, number>();
    const queue: string[] = [];
    for (const eid of entryIds) {
      reachedTime.set(eid, 0);
      queue.push(eid);
    }
    let earliestWeightReach: number | null = null;
    let steps = 0;
    while (queue.length > 0 && steps < 28) {
      const curr = queue.shift()!;
      const currTime = reachedTime.get(curr) ?? 0;
      for (const edge of adj.get(curr) ?? []) {
        steps++;
        const spec = edgeSpecMap.get(edge.edgeId)!;
        if (rng() > edge.posteriorSuccessProb) continue;
        if (rng() < edge.posteriorDetectionProb) continue;
        const arrival = currTime + samplePertHours(spec.dwellHoursPert, rng);
        const prev = reachedTime.get(edge.target);
        if (prev === undefined || arrival < prev) {
          reachedTime.set(edge.target, arrival);
          if (edge.target === weightCrownId) {
            if (earliestWeightReach === null || arrival < earliestWeightReach) earliestWeightReach = arrival;
          } else {
            queue.push(edge.target);
          }
        }
      }
    }
    if (earliestWeightReach !== null && rng() >= exfilDetectionHazard * 0.45) {
      breaches++;
    }
  }
  return Number(((breaches / trials) * 100).toFixed(2));
}

/**
 * Tornado One-Way Sensitivity Analysis over control hardening log-odds priors (±50%)
 * and baseline OC5 attacker edge priors (±25%).
 * Transparently frames all numeric priors as scenario modeling assumptions grounded in
 * RAND RRA2849-1 (Nevo et al., 2024) rather than classified empirical breach rates.
 */
export function runTornadoSensitivity(params: {
  architectureId: string;
  ocTier: OperationalCapacity;
  activeControlIds: string[];
  modelParamsB?: number;
  precision?: PrecisionFormat;
  exfilChannelId?: ExfilChannelId;
  trialsPerScenario?: number;
  seed?: number;
}): TornadoSensitivityReport {
  const started = performance.now();
  const arch = getArchitectureById(params.architectureId);
  const trials = params.trialsPerScenario ?? 5000;
  const seed = params.seed ?? 20261205;
  const modelParamsB = params.modelParamsB ?? 2000;
  const precision = params.precision ?? 'FP8';
  const exfilChannelId = params.exfilChannelId ?? 'CHECKPOINT_CLOUD_MIRROR';

  const baselineBreachPct = runPerturbedMonteCarlo({
    arch,
    ocTier: params.ocTier,
    activeControlIds: params.activeControlIds,
    modelParamsB,
    precision,
    exfilChannelId,
    trials,
    seed,
  });

  const rows: TornadoParameterRow[] = [];

  // 1. Global OC5 attacker edge prior odds perturbation (±25%)
  const priorPessimistic = runPerturbedMonteCarlo({
    arch,
    ocTier: params.ocTier,
    activeControlIds: params.activeControlIds,
    modelParamsB,
    precision,
    exfilChannelId,
    trials,
    seed,
    edgePriorScale: 1.25,
  });
  const priorOptimistic = runPerturbedMonteCarlo({
    arch,
    ocTier: params.ocTier,
    activeControlIds: params.activeControlIds,
    modelParamsB,
    precision,
    exfilChannelId,
    trials,
    seed,
    edgePriorScale: 0.75,
  });
  rows.push({
    parameterId: 'OC_EDGE_PRIORS',
    label: `Baseline ${params.ocTier} Attacker Edge Prior Odds (±25%)`,
    parameterType: 'EDGE_PRIOR_MULTIPLIER',
    baseValue: 1.0,
    lowMultiplier: 0.75,
    highMultiplier: 1.25,
    pessimisticBreachPct: priorPessimistic,
    baselineBreachPct,
    optimisticBreachPct: priorOptimistic,
    swingPp: Number(Math.abs(priorPessimistic - priorOptimistic).toFixed(2)),
    priorAssumptionCitation: 'RAND RRA2849-1 (Nevo et al., 2024) OC1-OC5 capability tier scenario priors (illustrative)',
  });

  // 2. One-way ±50% sensitivity sweep over every active defensive control's log-odds prior
  for (const cid of params.activeControlIds) {
    const ctrl = DEFENSIVE_CONTROLS.find((c) => c.id === cid);
    if (!ctrl) continue;
    const pessimistic = runPerturbedMonteCarlo({
      arch,
      ocTier: params.ocTier,
      activeControlIds: params.activeControlIds,
      modelParamsB,
      precision,
      exfilChannelId,
      trials,
      seed,
      controlScaleOverride: { controlId: cid, multiplier: 0.5 },
    });
    const optimistic = runPerturbedMonteCarlo({
      arch,
      ocTier: params.ocTier,
      activeControlIds: params.activeControlIds,
      modelParamsB,
      precision,
      exfilChannelId,
      trials,
      seed,
      controlScaleOverride: { controlId: cid, multiplier: 1.5 },
    });
    rows.push({
      parameterId: cid,
      label: `${ctrl.name} (±50% log-odds prior)`,
      parameterType: 'CONTROL_LOG_ODDS',
      baseValue: ctrl.hardeningLogOddsDelta,
      lowMultiplier: 0.5,
      highMultiplier: 1.5,
      pessimisticBreachPct: pessimistic,
      baselineBreachPct,
      optimisticBreachPct: optimistic,
      swingPp: Number(Math.abs(pessimistic - optimistic).toFixed(2)),
      priorAssumptionCitation: `RAND RRA2849-1 ${ctrl.targetSecurityLevel} control assumption (Δlog-odds=${ctrl.hardeningLogOddsDelta})`,
    });
  }

  rows.sort((a, b) => b.swingPp - a.swingPp);

  // 3. Joint Monte Carlo Uncertainty Interval: simultaneously vary baseline OC edge priors (±25%)
  //    AND all active control log-odds deltas (±25%) to report an honest risk-reduction interval
  const cyberOnlyIds = ['CTRL_ZERO_TRUST_BASTION', 'CTRL_EBPF_KERNEL_EDR'];
  const pessimisticSl5 = runPerturbedMonteCarlo({
    arch,
    ocTier: params.ocTier,
    activeControlIds: params.activeControlIds,
    modelParamsB,
    precision,
    exfilChannelId,
    trials,
    seed,
    edgePriorScale: 1.25,
    allControlsMultiplier: 0.75,
  });
  const optimisticSl5 = runPerturbedMonteCarlo({
    arch,
    ocTier: params.ocTier,
    activeControlIds: params.activeControlIds,
    modelParamsB,
    precision,
    exfilChannelId,
    trials,
    seed,
    edgePriorScale: 0.75,
    allControlsMultiplier: 1.25,
  });
  const pessimisticBase = runPerturbedMonteCarlo({
    arch,
    ocTier: params.ocTier,
    activeControlIds: cyberOnlyIds,
    modelParamsB,
    precision,
    exfilChannelId,
    trials,
    seed,
    edgePriorScale: 1.25,
    allControlsMultiplier: 0.75,
  });
  const optimisticBase = runPerturbedMonteCarlo({
    arch,
    ocTier: params.ocTier,
    activeControlIds: cyberOnlyIds,
    modelParamsB,
    precision,
    exfilChannelId,
    trials,
    seed,
    edgePriorScale: 0.75,
    allControlsMultiplier: 1.25,
  });

  const rrLow = Math.round(optimisticBase / Math.max(0.1, pessimisticSl5));
  const rrHigh = Math.round(pessimisticBase / Math.max(0.1, optimisticSl5));

  return {
    architectureId: arch.id,
    ocTier: params.ocTier,
    activeControlIds: params.activeControlIds,
    trialsPerScenario: trials,
    seed,
    baselineBreachPct,
    jointUncertainty: {
      pessimisticSl5BreachPct: pessimisticSl5,
      optimisticSl5BreachPct: optimisticSl5,
      pessimisticBaselineBreachPct: pessimisticBase,
      optimisticBaselineBreachPct: optimisticBase,
      riskReductionInterval: [Math.min(rrLow, rrHigh), Math.max(rrLow, rrHigh)],
    },
    methodologyNote:
      'Joint Bayesian scenario & Tornado one-way sensitivity analysis. Edge priors and control log-odds deltas are expert-elicited scenario assumptions grounded in RAND RRA2849-1 (Nevo et al., 2024), NOT measured empirical nation-state breach rates. Both one-way (±50% per control) and joint (±25% edge priors + ±25% all controls) sweeps report an honest risk-reduction interval.',
    rows,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
