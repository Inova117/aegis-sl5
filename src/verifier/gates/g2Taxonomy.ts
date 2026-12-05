import type {
  AtomicClaimInput,
  DatacenterArchitecture,
  GateCheckResult,
  ResolvedEvidenceItem,
} from '../../shared/types.js';

export function evaluateGate2TaxonomyAlignment(
  claim: AtomicClaimInput,
  resolvedEvidence: ResolvedEvidenceItem[],
  resolvedLayers: Set<string>[],
  arch?: DatacenterArchitecture,
): GateCheckResult {
  if (resolvedEvidence.length === 0) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: 'Cannot verify taxonomy layer alignment because no valid citations resolved.',
    };
  }

  // V6 Hardening: prevent wildcard RAND-SL5/OC5 meta-references from masking mismatched concrete CVEs/techniques
  const concreteIndices: number[] = [];
  for (let i = 0; i < resolvedEvidence.length; i++) {
    if (resolvedEvidence[i].source !== 'rand-sl5') {
      concreteIndices.push(i);
    }
  }
  const evalIndices = concreteIndices.length > 0 ? concreteIndices : resolvedEvidence.map((_, i) => i);

  // V6 Cross-layer transition awareness: if a claim describes a verified edge crossing layers
  // (e.g. L4 CI/CD -> L2 Orchestrator, or an edge explicitly annotated with the cited technique),
  // allow citations grounded on the source node layer or edge technique binding.
  const acceptableLayers = new Set<string>([claim.targetLayer]);
  const edgeTechniqueSet = new Set<string>();
  if (arch && claim.sourceNodeId && claim.targetNodeId) {
    const srcNode = arch.nodes.find((n) => n.id === claim.sourceNodeId);
    const dstNode = arch.nodes.find((n) => n.id === claim.targetNodeId);
    const matchingEdge = arch.edges.find((e) => e.source === claim.sourceNodeId && e.target === claim.targetNodeId);
    if (srcNode && dstNode && matchingEdge) {
      acceptableLayers.add(srcNode.layer);
      for (const tid of matchingEdge.techniqueIds) edgeTechniqueSet.add(tid.toUpperCase());
      for (const ref of matchingEdge.evidenceRefs) edgeTechniqueSet.add(ref.toUpperCase());
    }
  }

  const matchingCount = evalIndices.filter((idx) => {
    const layers = resolvedLayers[idx];
    const evId = resolvedEvidence[idx].id.toUpperCase();
    if (edgeTechniqueSet.has(evId)) return true;
    for (const allowed of acceptableLayers) {
      if (layers.has(allowed)) return true;
    }
    return false;
  }).length;

  const evalTotal = evalIndices.length;
  if (matchingCount === 0) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: `None of the ${evalTotal} concrete cited technique(s)/CVE(s) apply to target datacenter layer ${claim.targetLayer}.`,
      quantitativeCheck: {
        matchingCitations: 0,
        totalEvaluated: evalTotal,
        targetLayer: claim.targetLayer,
      },
    };
  }
  if (matchingCount < evalTotal / 2) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'WARN',
      detail: `Partial layer alignment: ${matchingCount}/${evalTotal} concrete citations directly govern ${claim.targetLayer}.`,
      quantitativeCheck: { matchingCitations: matchingCount, totalEvaluated: evalTotal },
    };
  }
  return {
    gateId: 'G2_TAXONOMY_ALIGNMENT',
    label: 'MITRE Taxonomy Layer Alignment',
    status: 'PASS',
    detail: `${matchingCount}/${evalTotal} concrete citations align cleanly with layer ${claim.targetLayer}.`,
    quantitativeCheck: { matchingCitations: matchingCount, totalEvaluated: evalTotal },
  };
}
