import type {
  AtomicClaimInput,
  DatacenterArchitecture,
  GateCheckResult,
  ResolvedEvidenceItem,
} from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';

type SovereignOrigin = 'RUSSIA' | 'PRC' | 'DPRK' | 'IRAN';

function inferSovereignOrigins(text: string): SovereignOrigin[] {
  const origins = new Set<SovereignOrigin>();
  if (/\b(?:russia|russian|svr|gru|fsb|apt28|apt29|sandworm|turla)\b/i.test(text)) origins.add('RUSSIA');
  if (/\b(?:prc|china|chinese|mss|pla|volt typhoon|salt typhoon|flax typhoon|apt10|apt41)\b/i.test(text)) {
    origins.add('PRC');
  }
  if (/\b(?:dprk|north korea|lazarus|kimsuky|apt38)\b/i.test(text)) origins.add('DPRK');
  if (/\b(?:iran|iranian|irgc|mois)\b/i.test(text)) origins.add('IRAN');
  return Array.from(origins);
}

function checkAptAttributionAndTtpConsistency(
  resolvedEvidence: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): string | null {
  if (!corpus) return null;
  const aptMap = new Map(corpus.getCorpus().aptGroups.map((g) => [g.id.toUpperCase(), g]));
  const citedApts = resolvedEvidence
    .map((ev) => aptMap.get(ev.id.toUpperCase()))
    .filter((g): g is NonNullable<typeof g> => Boolean(g));
  if (citedApts.length === 0) return null;

  const citedAttackTechniques = resolvedEvidence
    .filter((ev) => ev.source === 'mitre-attack' && /^T\d{4}/i.test(ev.id))
    .map((ev) => ev.id.toUpperCase());

  const citedCveEvidence = resolvedEvidence.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');

  for (const apt of citedApts) {
    // 1. Live ATT&CK STIX 2.1 APT <-> TTP link check (allows parent/sub-technique prefix matching)
    if (citedAttackTechniques.length > 0 && apt.techniqueIds.length > 0) {
      const aptTechSet = new Set(apt.techniqueIds.map((t) => t.toUpperCase()));
      const hasAnyLink = citedAttackTechniques.some((tid) => {
        const parent = tid.split('.')[0];
        if (aptTechSet.has(tid) || aptTechSet.has(parent)) return true;
        for (const known of aptTechSet) {
          if (known.startsWith(`${tid}.`)) return true;
        }
        return false;
      });
      if (!hasAnyLink) {
        return `APT-TTP attribution mismatch: live ATT&CK STIX 2.1 group ${apt.id} (${apt.name}) has no documented 'uses' relationship to cited technique(s) ${citedAttackTechniques.join(', ')}.`;
      }
    }

    // 2. Sovereign lineage consistency check against cited CVE campaign attribution
    const aptOrigins = inferSovereignOrigins(`${apt.name} ${apt.description}`);
    if (aptOrigins.length > 0) {
      for (const cve of citedCveEvidence) {
        const cveOrigins = inferSovereignOrigins(`${cve.title} ${cve.excerpt}`);
        if (cveOrigins.length > 0) {
          const overlaps = aptOrigins.some((o) => cveOrigins.includes(o));
          if (!overlaps) {
            return `False APT campaign attribution: ATT&CK STIX group ${apt.id} (${apt.name}, origin ${aptOrigins.join('/')}) contradicts documented attribution of ${cve.id} (${cveOrigins.join('/')}).`;
          }
        }
      }
    }
  }

  return null;
}

export function evaluateGate2TaxonomyAlignment(
  claim: AtomicClaimInput,
  resolvedEvidence: ResolvedEvidenceItem[],
  resolvedLayers: Set<string>[],
  arch?: DatacenterArchitecture,
  corpus?: IntelCorpusStore,
): GateCheckResult {
  if (resolvedEvidence.length === 0) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: 'Cannot verify taxonomy layer alignment because no valid citations resolved.',
    };
  }

  // V7 Hardening: verify live ATT&CK STIX APT <-> TTP and sovereign campaign attribution consistency
  const aptError = checkAptAttributionAndTtpConsistency(resolvedEvidence, corpus);
  if (aptError) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: aptError,
      quantitativeCheck: { aptAttributionMismatch: true },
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
