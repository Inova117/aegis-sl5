import type {
  AptGroupRecord,
  AtomicClaimInput,
  DatacenterArchitecture,
  GateCheckResult,
  ResolvedEvidenceItem,
} from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { checkAttackCrossTechniqueMismatch } from './attackCrossCheck.js';
import { findMentionedAptGroups } from './corpusLexicon.js';
import { isPredicateNegated } from './cvssFacts.js';

const SUBTECH_GENERIC_WORDS = new Set([
  'password', 'passwords', 'credential', 'credentials', 'memory', 'file', 'files', 'system',
  'service', 'services', 'account', 'accounts', 'windows', 'linux', 'macos', 'domain',
  'remote', 'local', 'network', 'process', 'script', 'scripts', 'shell', 'command', 'token',
  'tokens', 'access', 'bypass', 'hijack', 'hijacking', 'injection', 'execution', 'discovery',
  'collection', 'exfiltration', 'persistence', 'evasion', 'abuse', 'manipulation', 'spoofing',
  'forging', 'modifying', 'create', 'modify', 'delete', 'cached', 'security', 'manager',
  'secrets', 'secret', 'default', 'valid', 'cloud', 'container', 'kernel', 'driver', 'binary',
  'library', 'archive', 'email', 'web', 'proxy', 'port', 'protocol', 'registry', 'scheduled',
  'task', 'user', 'users', 'group', 'groups', 'policy', 'key', 'keys', 'certificate', 'data',
  'storage', 'transfer', 'channel', 'encrypted', 'external', 'internal', 'standard', 'custom',
  'management', 'desktop', 'console', 'administrative', 'terminal', 'session', 'browser',
  'application', 'software', 'hardware', 'firmware', 'backup', 'configuration', 'profile',
  'endpoint', 'interface', 'gateway', 'tunnel', 'payload', 'message', 'event', 'audit',
  'monitor', 'agent', 'daemon', 'loader', 'handler', 'parser', 'search', 'query', 'update',
  'install', 'deploy', 'launch', 'restore', 'export', 'import', 'upload', 'download',
]);

function stemKeyword(w: string): string {
  if (w.length > 6 && w.endsWith('ing')) return w.slice(0, -3);
  if (w.length > 5 && w.endsWith('ed')) return w.slice(0, -2);
  if (w.length > 5 && w.endsWith('es')) return w.slice(0, -2);
  if (w.length > 4 && w.endsWith('s') && !w.endsWith('ss')) return w.slice(0, -1);
  return w;
}

/**
 * Live STIX 2.1 ATT&CK sub-technique sibling disambiguation:
 * If a claim cites sub-technique Txxxx.yyy (e.g. T1003.006 DCSync or T1110.001 Password Guessing)
 * while affirmatively asserting a sibling sub-technique's distinctive name or core mechanism
 * (e.g. T1003.001 "LSASS" or T1110.002 "Password Cracking" / "cracks ... hashes offline") that
 * does NOT appear in the cited sub-technique's own official STIX record, reject fail-closed.
 */
function checkAttackSubTechniqueConsistency(
  statement: string,
  resolvedEvidence: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): string | null {
  if (!corpus) return null;
  const allAttack = corpus.getCorpus().attackTechniques;
  const attackById = new Map(allAttack.map((t) => [t.id.toUpperCase(), t]));
  const citedSubTechIds = resolvedEvidence
    .filter((ev) => ev.source === 'mitre-attack' && /^T\d{4}\.\d{3}$/i.test(ev.id))
    .map((ev) => ev.id.toUpperCase());
  const allCitedAttackCount = resolvedEvidence.filter((ev) => ev.source === 'mitre-attack' && /^T\d{4}/i.test(ev.id)).length;
  const hasDefinitionalSubTechSubject =
    /\bT\d{4}\.\d{3}\b(?:\s*\([^)]*\))?\s+(?:is|refers|describes|represents|means|involves|dumps?|cracks?|steals?|uses?|abuses?|targets?|performs?)\b/i.test(
      statement,
    );
  // Skip multi-technique operational chains unless a sub-technique ID is explicitly the definitional subject
  if (citedSubTechIds.length === 0 || (allCitedAttackCount > 1 && !hasDefinitionalSubTechSubject)) return null;

  const citedIdSet = new Set(citedSubTechIds);

  for (const tid of citedSubTechIds) {
    const cited = attackById.get(tid);
    if (!cited) continue;
    const parentId = tid.split('.')[0];
    const citedOwnText = `${cited.name} ${cited.description}`.toLowerCase();
    const siblings = allAttack.filter(
      (t) => t.id.toUpperCase().startsWith(`${parentId}.`) && !citedIdSet.has(t.id.toUpperCase()),
    );

    for (const sib of siblings) {
      const sibNameLower = sib.name.trim().toLowerCase();
      // 1. Exact multi-word sibling sub-technique name check (e.g. "lsass memory", "password cracking", "credential stuffing")
      if (sibNameLower.length >= 5 && !citedOwnText.includes(sibNameLower)) {
        const re = new RegExp(`(?<![a-z0-9])${sibNameLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9])`, 'gi');
        for (const m of statement.matchAll(re)) {
          if (m.index !== undefined && !isPredicateNegated(statement, m.index)) {
            return `ATTACK_SUBTECHNIQUE_MISMATCH: claim cites ${cited.id} (${cited.name}) but asserts sibling sub-technique ${sib.id} (${sib.name}) via "${m[0]}".`;
          }
        }
      }

      // 2. Distinctive single-word stem from sibling's official STIX name (e.g. "lsass", "crack" from "Password Cracking", "spray" from "Password Spraying", "kerberoast")
      const sibWords = sibNameLower.replace(/[^a-z0-9-]+/g, ' ').trim().split(/\s+/);
      for (const word of sibWords) {
        if (word.length < 5 || SUBTECH_GENERIC_WORDS.has(word)) continue;
        const stem = stemKeyword(word);
        if (stem.length < 5) continue;
        const stemRe = new RegExp(`(?<![a-z0-9])${stem.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[a-z]{0,4}(?![a-z0-9])`, 'gi');
        if (stemRe.test(citedOwnText)) continue;
        stemRe.lastIndex = 0;
        for (const m of statement.matchAll(stemRe)) {
          if (m.index !== undefined && !isPredicateNegated(statement, m.index)) {
            return `ATTACK_SUBTECHNIQUE_MISMATCH: claim cites ${cited.id} (${cited.name}) but describes sibling sub-technique ${sib.id} (${sib.name}) via "${m[0]}".`;
          }
        }
      }
    }
  }
  return null;
}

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

  // V15 Hardening: verify live ATT&CK STIX APT <-> TTP, campaign attribution, and sub-technique sibling consistency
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

  const subTechError = checkAttackSubTechniqueConsistency(claim.statement, resolvedEvidence, corpus);
  if (subTechError) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: subTechError,
      quantitativeCheck: { attackSubTechniqueMismatch: true },
    };
  }

  const crossTechError = checkAttackCrossTechniqueMismatch(claim.statement, resolvedEvidence, corpus);
  if (crossTechError) {
    return {
      gateId: 'G2_TAXONOMY_ALIGNMENT',
      label: 'MITRE Taxonomy Layer Alignment',
      status: 'FAIL',
      detail: crossTechError,
      quantitativeCheck: { attackCrossTechniqueMismatch: true },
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
