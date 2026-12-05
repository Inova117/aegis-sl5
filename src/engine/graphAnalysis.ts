import type {
  AttackPathResult,
  DatacenterArchitecture,
  EffectiveEdgeMetric,
  OperationalCapacity,
  TopologyEdge,
  TopologyNode,
} from '../shared/types.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { clampProb, expectedPertHours, logit, sigmoid } from './math.js';
import { DEFENSIVE_CONTROLS } from './topology.js';

/**
 * Computes posterior edge probabilities via Bayesian log-odds updating from:
 * 1) RAND OC-tier base prior,
 * 2) Live CISA KEV / AI-DC CVE exposure on target node,
 * 3) Active SL3–SL5 defensive controls.
 */
export function computeEffectiveEdges(
  arch: DatacenterArchitecture,
  ocTier: OperationalCapacity,
  activeControlIds: string[],
): EffectiveEdgeMetric[] {
  const corpus = getIntelCorpusStore();
  const nodeMap = new Map<string, TopologyNode>(arch.nodes.map((n) => [n.id, n]));
  const activeSet = new Set(activeControlIds);
  const activeControls = DEFENSIVE_CONTROLS.filter((c) => activeSet.has(c.id));

  return arch.edges.map((edge: TopologyEdge) => {
    const targetNode = nodeMap.get(edge.target);
    const priorSuccess = clampProb(edge.baseSuccessProb[ocTier]);
    let logOdds = logit(priorSuccess);
    let stealthRemaining = 1 - edge.baseDetectionProb;

    const activeCveBoosts: string[] = [];
    if (targetNode) {
      let cveBoostTotal = 0;
      for (const cveId of targetNode.mappedCveIds) {
        const sig = corpus.getCveRiskSignal(cveId);
        if (sig.known) {
          const lr = sig.inKev ? 0.32 : 0.14 * sig.epssScore;
          cveBoostTotal += lr;
          activeCveBoosts.push(cveId);
        }
      }
      logOdds += Math.min(0.65, cveBoostTotal);
    }

    const appliedControls: string[] = [];
    for (const ctrl of activeControls) {
      const explicitEdgeMatch = ctrl.targetEdgeIds.includes(edge.id);
      const layerFallbackMatch =
        ctrl.targetEdgeIds.length === 0 && targetNode && ctrl.targetLayers.includes(targetNode.layer);
      if (explicitEdgeMatch || layerFallbackMatch) {
        appliedControls.push(ctrl.id);
        logOdds -= ctrl.hardeningLogOddsDelta;
        stealthRemaining *= 1 - ctrl.detectionBoost;
      }
    }

    const posteriorSuccessProb = clampProb(sigmoid(logOdds));
    const posteriorDetectionProb = clampProb(1 - stealthRemaining);
    const stealthTraversalProb = clampProb(posteriorSuccessProb * (1 - posteriorDetectionProb));

    return {
      edgeId: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.label,
      priorSuccessProb: Number(priorSuccess.toFixed(4)),
      posteriorSuccessProb: Number(posteriorSuccessProb.toFixed(4)),
      posteriorDetectionProb: Number(posteriorDetectionProb.toFixed(4)),
      stealthTraversalProb: Number(stealthTraversalProb.toFixed(4)),
      expectedDwellHours: Number(expectedPertHours(edge.dwellHoursPert).toFixed(2)),
      appliedControls,
      activeCveBoosts,
      techniqueIds: edge.techniqueIds,
    };
  });
}

/**
 * Exact bounded DFS enumeration of simple directed paths from entry points to crown jewels,
 * ranked by cumulative stealth breach probability.
 */
export function findTopAttackPaths(
  arch: DatacenterArchitecture,
  effectiveEdges: EffectiveEdgeMetric[],
  topK = 6,
  excludedEdgeId?: string,
): AttackPathResult[] {
  const edgeById = new Map(effectiveEdges.map((e) => [e.edgeId, e]));
  const adj = new Map<string, EffectiveEdgeMetric[]>();
  for (const e of effectiveEdges) {
    if (excludedEdgeId && e.edgeId === excludedEdgeId) continue;
    if (!adj.has(e.source)) adj.set(e.source, []);
    adj.get(e.source)!.push(e);
  }

  const entryNodes = arch.nodes.filter((n) => n.isEntryPoint).map((n) => n.id);
  const crownJewels = new Set(arch.nodes.filter((n) => n.isCrownJewel).map((n) => n.id));
  const candidates: Array<{
    nodeIds: string[];
    edgeIds: string[];
    stealthProb: number;
    successProb: number;
    detectAvoidProb: number;
    dwellHours: number;
    crownJewel: string;
  }> = [];

  const maxDepth = 7;

  const dfs = (
    curr: string,
    visited: Set<string>,
    nodePath: string[],
    edgePath: string[],
    stealthProb: number,
    successProb: number,
    detectAvoidProb: number,
    dwellHours: number,
  ) => {
    if (crownJewels.has(curr) && edgePath.length > 0) {
      candidates.push({
        nodeIds: [...nodePath],
        edgeIds: [...edgePath],
        stealthProb,
        successProb,
        detectAvoidProb,
        dwellHours,
        crownJewel: curr,
      });
    }
    if (edgePath.length >= maxDepth) return;

    const outgoing = adj.get(curr) ?? [];
    for (const edge of outgoing) {
      if (visited.has(edge.target)) continue;
      visited.add(edge.target);
      nodePath.push(edge.target);
      edgePath.push(edge.edgeId);
      dfs(
        edge.target,
        visited,
        nodePath,
        edgePath,
        stealthProb * edge.stealthTraversalProb,
        successProb * edge.posteriorSuccessProb,
        detectAvoidProb * (1 - edge.posteriorDetectionProb),
        dwellHours + edge.expectedDwellHours,
      );
      edgePath.pop();
      nodePath.pop();
      visited.delete(edge.target);
    }
  };

  for (const start of entryNodes) {
    const visited = new Set([start]);
    dfs(start, visited, [start], [], 1, 1, 1, 0);
  }

  candidates.sort((a, b) => b.stealthProb - a.stealthProb);

  return candidates.slice(0, topK).map((c, idx) => {
    const techSet = new Set<string>();
    for (const eid of c.edgeIds) {
      for (const tid of edgeById.get(eid)?.techniqueIds ?? []) {
        techSet.add(tid);
      }
    }
    return {
      rank: idx + 1,
      nodeIds: c.nodeIds,
      edgeIds: c.edgeIds,
      cumulativeStealthProb: Number(c.stealthProb.toFixed(5)),
      cumulativeSuccessProb: Number(c.successProb.toFixed(5)),
      detectionAvoidanceProb: Number(c.detectAvoidProb.toFixed(5)),
      expectedDwellHours: Number(c.dwellHours.toFixed(2)),
      techniquesUsed: Array.from(techSet),
      targetCrownJewel: c.crownJewel,
    };
  });
}

/**
 * Fast analytical noisy-OR risk estimator across top paths
 * (used inside the exact branch-and-bound SL5 defense optimizer before Monte Carlo confirmation).
 */
export function estimateAnalyticalBreachRisk(
  arch: DatacenterArchitecture,
  ocTier: OperationalCapacity,
  activeControlIds: string[],
  excludedEdgeId?: string,
): number {
  const effective = computeEffectiveEdges(arch, ocTier, activeControlIds);
  const paths = findTopAttackPaths(arch, effective, 16, excludedEdgeId);
  if (paths.length === 0) return 0;
  let survival = 1;
  for (const p of paths) {
    survival *= 1 - p.cumulativeStealthProb * 0.72;
  }
  return Number(clampProb(1 - survival).toFixed(5));
}
