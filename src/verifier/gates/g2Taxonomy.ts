import type {
  AptGroupRecord,
  AtomicClaimInput,
  DatacenterArchitecture,
  GateCheckResult,
  ResolvedEvidenceItem,
} from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { findMentionedAptGroups } from './corpusLexicon.js';

function checkAptAttributionAndTtpConsistency(
  statement: string,
  resolvedEvidence: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): string | null {
  if (!corpus) return null;
  const aptMap = new Map(corpus.getCorpus().aptGroups.map((g) => [g.id.toUpperCase(), g]));
  const combinedApts = new Map<string, AptGroupRecord>();
  for (const ev of resolvedEvidence) {
    const cited = aptMap.get(ev.id.toUpperCase());
    if (cited) combinedApts.set(cited.id, cited);
  }
  for (const proseApt of findMentionedAptGroups(statement, corpus)) {
    combinedApts.set(proseApt.id, proseApt);
  }
  const activeApts = Array.from(combinedApts.values());
  if (activeApts.length === 0) return null;

  const citedAttackTechniques = resolvedEvidence
    .filter((ev) => ev.source === 'mitre-attack' && /^T\d{4}/i.test(ev.id))
    .map((ev) => ev.id.toUpperCase());

  const citedCveEvidence = resolvedEvidence.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');

  for (const apt of activeApts) {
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
        return `APT_TTP_ATTRIBUTION_MISMATCH: live ATT&CK STIX 2.1 group ${apt.id} (${apt.name}) has no documented 'uses' relationship to cited technique(s) ${citedAttackTechniques.join(', ')}.`;
      }
    }

    // 2. Fail-closed APT-to-CVE attribution check (covers both cited G#### and prose APT mentions):
    // Pairing an APT intrusion set with a CVE requires verifiable linkage in live STIX or verbatim NVD/KEV text.
    if (citedCveEvidence.length > 0) {
      const aptDescLower = `${apt.name} ${apt.aliases.join(' ')} ${apt.description}`.toLowerCase();
      const aptTokens = [apt.name, apt.id, ...apt.aliases]
        .map((s) => s.toLowerCase().trim())
        .filter((s) => s.length >= 4);
      for (const cve of citedCveEvidence) {
        const cveLower = `${cve.id} ${cve.title} ${cve.excerpt}`.toLowerCase();
        const stixMentionsCve = aptDescLower.includes(cve.id.toLowerCase());
        const cveMentionsApt = aptTokens.some((tok) => cveLower.includes(tok));
        if (!stixMentionsCve && !cveMentionsApt) {
          return `UNGROUNDED_APT_ATTRIBUTION: neither live ATT&CK STIX 2.1 for ${apt.id} (${apt.name}) nor verbatim NVD/KEV evidence for ${cve.id} documents this campaign attribution.`;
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

  // V14 Hardening: verify live ATT&CK STIX APT <-> TTP and campaign attribution (both cited G#### & prose mentions)
  const aptError = checkAptAttributionAndTtpConsistency(claim.statement, resolvedEvidence, corpus);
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
