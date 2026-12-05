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

  if (claim.sourceNodeId && claim.targetNodeId) {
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
    if (hops > 3) {
      return {
        gateId: 'G3_TOPOLOGY_REACHABILITY',
        label: 'Graph Topological Reachability',
        status: 'WARN',
        detail: `Target '${claim.targetNodeId}' is reachable from '${claim.sourceNodeId}' only via ${hops} intermediate hops (non-adjacent pivot).`,
        quantitativeCheck: { reachable: true, hopDistance: hops },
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
