import type { AtomicClaimInput, DatacenterArchitecture, GateCheckResult } from '../../shared/types.js';

function findShortestHopDistance(arch: DatacenterArchitecture, sourceId: string, targetId: string): number {
  if (sourceId === targetId) return 0;
  const adj = new Map<string, string[]>();
  for (const e of arch.edges) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    adj.get(e.source)!.push(e.target);
  }
  const visited = new Set<string>([sourceId]);
  const queue: Array<{ id: string; dist: number }> = [{ id: sourceId, dist: 0 }];
  while (queue.length > 0) {
    const curr = queue.shift()!;
    for (const next of adj.get(curr.id) ?? []) {
      if (next === targetId) return curr.dist + 1;
      if (!visited.has(next)) {
        visited.add(next);
        queue.push({ id: next, dist: curr.dist + 1 });
      }
    }
  }
  return -1;
}

const DIRECT_SHORTCUT_PATTERN = /\b(direct(?:ly)?|single[- ]hop|straight\s+(?:to|into)|bypassing)\b/i;

export function evaluateGate3TopologyReachability(
  claim: AtomicClaimInput,
  arch: DatacenterArchitecture,
  nodeIdSet: Set<string>,
): GateCheckResult {
  if (!claim.sourceNodeId && !claim.targetNodeId) {
    return {
      gateId: 'G3_TOPOLOGY_REACHABILITY',
      label: 'Graph Topological Reachability',
      status: 'NOT_APPLICABLE',
      detail: 'Claim does not assert a specific node-to-node graph transition.',
    };
  }

  const srcExists = !claim.sourceNodeId || nodeIdSet.has(claim.sourceNodeId);
  const dstExists = !claim.targetNodeId || nodeIdSet.has(claim.targetNodeId);

  if (!srcExists || !dstExists) {
    return {
      gateId: 'G3_TOPOLOGY_REACHABILITY',
      label: 'Graph Topological Reachability',
      status: 'FAIL',
      detail: `Referenced node(s) do not exist in architecture '${arch.id}': ${[
        !srcExists ? claim.sourceNodeId : null,
        !dstExists ? claim.targetNodeId : null,
      ]
        .filter(Boolean)
        .join(', ')}.`,
      quantitativeCheck: { srcExists, dstExists },
    };
  }

  const srcNode = claim.sourceNodeId ? arch.nodes.find((n) => n.id === claim.sourceNodeId) : undefined;
  const dstNode = claim.targetNodeId ? arch.nodes.find((n) => n.id === claim.targetNodeId) : undefined;

  // V6 Hardening: detect structural contradiction when single target node's layer disagrees with claim.targetLayer
  if (dstNode && !srcNode && dstNode.layer !== claim.targetLayer) {
    const isWeightProxy = dstNode.isCrownJewel && claim.targetLayer === 'L3_ML_WEIGHTS';
    if (!isWeightProxy) {
      return {
        gateId: 'G3_TOPOLOGY_REACHABILITY',
        label: 'Graph Topological Reachability',
        status: 'FAIL',
        detail: `Structural layer contradiction: target node '${dstNode.id}' belongs to ${dstNode.layer}, not declared layer ${claim.targetLayer}.`,
        quantitativeCheck: { nodeLayer: dstNode.layer, declaredLayer: claim.targetLayer },
      };
    }
  }

  if (claim.sourceNodeId && claim.targetNodeId) {
    // V6 Hardening: reject trivial self-loop transitions (0 hops)
    if (claim.sourceNodeId === claim.targetNodeId) {
      return {
        gateId: 'G3_TOPOLOGY_REACHABILITY',
        label: 'Graph Topological Reachability',
        status: 'FAIL',
        detail: `Invalid self-loop transition '${claim.sourceNodeId} → ${claim.targetNodeId}' (0 hops).`,
        quantitativeCheck: { reachable: false, hopDistance: 0, selfLoop: true },
      };
    }

    const hops = findShortestHopDistance(arch, claim.sourceNodeId, claim.targetNodeId);
    if (hops < 0) {
      return {
        gateId: 'G3_TOPOLOGY_REACHABILITY',
        label: 'Graph Topological Reachability',
        status: 'FAIL',
        detail: `No directed attack path exists from '${claim.sourceNodeId}' to '${claim.targetNodeId}' in '${arch.id}'.`,
        quantitativeCheck: { reachable: false, hopDistance: -1 },
      };
    }

    // V6 Hardening: reject long-range teleportation (>3 hops) and direct-hop shortcuts skipping intermediate controls
    if (hops > 3) {
      return {
        gateId: 'G3_TOPOLOGY_REACHABILITY',
        label: 'Graph Topological Reachability',
        status: 'FAIL',
        detail: `Long-range topological jump rejected: '${claim.sourceNodeId} → ${claim.targetNodeId}' requires ${hops} intermediate hops (max 3 for compound claims).`,
        quantitativeCheck: { reachable: true, hopDistance: hops, shortcutViolation: true },
      };
    }

    if (hops >= 2 && (DIRECT_SHORTCUT_PATTERN.test(claim.statement) || hops >= 3)) {
      return {
        gateId: 'G3_TOPOLOGY_REACHABILITY',
        label: 'Graph Topological Reachability',
        status: 'FAIL',
        detail: `Subgraph shortcut rejected: statement asserts direct pivot '${claim.sourceNodeId} → ${claim.targetNodeId}', but digital twin requires ${hops} hops through intermediate nodes.`,
        quantitativeCheck: { reachable: true, hopDistance: hops, shortcutViolation: true },
      };
    }

    return {
      gateId: 'G3_TOPOLOGY_REACHABILITY',
      label: 'Graph Topological Reachability',
      status: 'PASS',
      detail: `Verified valid directed topological path '${claim.sourceNodeId} → ${claim.targetNodeId}' (${hops} hop${hops === 1 ? '' : 's'}).`,
      quantitativeCheck: { reachable: true, hopDistance: hops },
    };
  }

  return {
    gateId: 'G3_TOPOLOGY_REACHABILITY',
    label: 'Graph Topological Reachability',
    status: 'PASS',
    detail: `Referenced node verified in digital twin '${arch.id}'.`,
    quantitativeCheck: { nodeVerified: true },
  };
}
