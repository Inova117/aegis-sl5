import type {
  EdgeChokepointMetric,
  EffectiveEdgeMetric,
  SimulationRequest,
  SimulationResult,
} from '../shared/types.js';
import {
  buildHistogram,
  classifySecurityLevel,
  createSeededRng,
  expectedPertHours,
  percentile,
  samplePertHours,
  wilsonCi95,
} from './math.js';
import {
  computeEffectiveEdges,
  estimateAnalyticalBreachRisk,
  findTopAttackPaths,
} from './graphAnalysis.js';
import { calculateAllChannelsPhysics, calculateChannelPhysics } from './physics.js';
import { DEFENSIVE_CONTROLS, getArchitectureById } from './topology.js';

export {
  classifySecurityLevel,
  computeEffectiveEdges,
  createSeededRng,
  estimateAnalyticalBreachRisk,
  expectedPertHours,
  findTopAttackPaths,
  samplePertHours,
};

/**
 * Full seeded Monte Carlo Attack-Graph + Exfiltration Physics Simulation.
 */
export function runMonteCarloSimulation(req: SimulationRequest): SimulationResult {
  const started = performance.now();
  const arch = getArchitectureById(req.architectureId);
  const trials = Math.min(25_000, Math.max(200, Math.round(req.trials || 5000)));
  const seed = Number.isFinite(req.seed) ? req.seed : 20261205;
  const rng = createSeededRng(seed);

  const effectiveEdges = computeEffectiveEdges(arch, req.ocTier, req.activeControlIds);
  const topPaths = findTopAttackPaths(arch, effectiveEdges, 6);
  const exfilPhysics = calculateChannelPhysics(req.modelParamsB, req.precision, req.exfilChannelId, req.activeControlIds);
  const allChannelsPhysics = calculateAllChannelsPhysics(req.modelParamsB, req.precision, req.activeControlIds);

  const edgeSpecMap = new Map(arch.edges.map((e) => [e.id, e]));
  const adj = new Map<string, EffectiveEdgeMetric[]>();
  for (const e of effectiveEdges) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    adj.get(e.source)!.push(e);
  }

  const entryIds = arch.nodes.filter((n) => n.isEntryPoint).map((n) => n.id);
  const crownIds = new Set(arch.nodes.filter((n) => n.isCrownJewel).map((n) => n.id));
  const weightCrownId = arch.nodes.find((n) => n.id === 'n_model_weights')?.id ?? Array.from(crownIds)[0];

  const exfilDurationHours = exfilPhysics.stealthHours;
  const exfilDetectionHazard = 1 - Math.exp(-exfilDurationHours / 960);

  let breaches = 0;
  let detections = 0;
  const ttweSamples: number[] = [];

  for (let t = 0; t < trials; t++) {
    const reachedTime = new Map<string, number>();
    const queue: string[] = [];
    for (const eid of entryIds) {
      reachedTime.set(eid, 0);
      queue.push(eid);
    }

    let detectedInCampaign = false;
    let earliestWeightReach: number | null = null;

    let steps = 0;
    while (queue.length > 0 && steps < 28) {
      const curr = queue.shift()!;
      const currTime = reachedTime.get(curr) ?? 0;
      const outgoing = adj.get(curr) ?? [];

      for (const edge of outgoing) {
        steps++;
        const spec = edgeSpecMap.get(edge.edgeId)!;
        if (rng() > edge.posteriorSuccessProb) continue;

        if (rng() < edge.posteriorDetectionProb) {
          detectedInCampaign = true;
          continue;
        }

        const hopHours = samplePertHours(spec.dwellHoursPert, rng);
        const arrival = currTime + hopHours;
        const prevBest = reachedTime.get(edge.target);
        if (prevBest === undefined || arrival < prevBest) {
          reachedTime.set(edge.target, arrival);
          if (edge.target === weightCrownId) {
            if (earliestWeightReach === null || arrival < earliestWeightReach) {
              earliestWeightReach = arrival;
            }
          } else {
            queue.push(edge.target);
          }
        }
      }
    }

    if (earliestWeightReach !== null) {
      if (rng() < exfilDetectionHazard * 0.45) {
        detectedInCampaign = true;
      } else {
        breaches++;
        ttweSamples.push(earliestWeightReach + Math.min(exfilDurationHours, 4320));
      }
    }

    if (detectedInCampaign) {
      detections++;
    }
  }

  ttweSamples.sort((a, b) => a - b);

  const breachProbability = Number((breaches / trials).toFixed(4));
  const breachProbCi95 = wilsonCi95(breaches, trials);
  const detectionProbability = Number((detections / trials).toFixed(4));

  const baselineAnalytical = estimateAnalyticalBreachRisk(arch, req.ocTier, req.activeControlIds);
  const chokepoints: EdgeChokepointMetric[] = effectiveEdges
    .map((e) => {
      const withoutEdge = estimateAnalyticalBreachRisk(arch, req.ocTier, req.activeControlIds, e.edgeId);
      return {
        edgeId: e.edgeId,
        label: e.label,
        source: e.source,
        target: e.target,
        baselineBreachProb: baselineAnalytical,
        breachProbIfCut: withoutEdge,
        marginalRiskReduction: Number(Math.max(0, baselineAnalytical - withoutEdge).toFixed(4)),
      };
    })
    .sort((a, b) => b.marginalRiskReduction - a.marginalRiskReduction)
    .slice(0, 7);

  const sl5ControlCount = DEFENSIVE_CONTROLS.filter(
    (c) => c.targetSecurityLevel === 'SL5' && req.activeControlIds.includes(c.id),
  ).length;
  const totalSl5Controls = DEFENSIVE_CONTROLS.filter((c) => c.targetSecurityLevel === 'SL5').length;
  const slPostureScore = Number(
    Math.min(
      100,
      Math.max(
        0,
        (1 - breachProbability) * 65 + detectionProbability * 15 + (sl5ControlCount / totalSl5Controls) * 20,
      ),
    ).toFixed(1),
  );

  const oc5Analytical =
    req.ocTier === 'OC5'
      ? breachProbability
      : estimateAnalyticalBreachRisk(arch, 'OC5', req.activeControlIds);
  const achievedSecurityLevel = classifySecurityLevel(oc5Analytical, slPostureScore);

  return {
    architectureId: arch.id,
    ocTier: req.ocTier,
    trials,
    seed,
    activeControlIds: req.activeControlIds,
    breachProbability,
    breachProbCi95,
    detectionProbability,
    medianTtweHours: percentile(ttweSamples, 0.5),
    p10TtweHours: percentile(ttweSamples, 0.1),
    p90TtweHours: percentile(ttweSamples, 0.9),
    slPostureScore,
    achievedSecurityLevel,
    exfilPhysics,
    allChannelsPhysics,
    topPaths,
    effectiveEdges,
    chokepoints,
    ttweHistogram: buildHistogram(ttweSamples),
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
