import type { AtomicClaimInput, GateCheckResult, ResolvedEvidenceItem } from '../../shared/types.js';

export function evaluateGate2TaxonomyAlignment(
  claim: AtomicClaimInput,
  resolvedEvidence: ResolvedEvidenceItem[],
  resolvedLayers: Set<string>[],
): GateCheckResult {
  if (resolvedEvidence.length === 0) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: 'Cannot verify taxonomy layer alignment because no valid citations resolved.',
    };
  }

  const matchingCount = resolvedLayers.filter((set) => set.has(claim.targetLayer)).length;
  if (matchingCount === 0) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: `None of the cited techniques/CVEs apply to target datacenter layer ${claim.targetLayer}.`,
      quantitativeCheck: {
        matchingCitations: 0,
        totalResolved: resolvedEvidence.length,
        targetLayer: claim.targetLayer,
      },
    };
  }
  if (matchingCount < resolvedEvidence.length / 2) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'WARN',
      detail: `Partial layer alignment: ${matchingCount}/${resolvedEvidence.length} citations directly govern ${claim.targetLayer}.`,
      quantitativeCheck: { matchingCitations: matchingCount, totalResolved: resolvedEvidence.length },
    };
  }
  return {
    gateId: 'G2_TAXONOMY_ALIGNMENT',
    label: 'MITRE Taxonomy Layer Alignment',
    status: 'PASS',
    detail: `${matchingCount}/${resolvedEvidence.length} resolved citations align cleanly with layer ${claim.targetLayer}.`,
    quantitativeCheck: { matchingCitations: matchingCount, totalResolved: resolvedEvidence.length },
  };
}
