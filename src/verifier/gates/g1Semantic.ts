import type { AtomicClaimInput, ResolvedEvidenceItem } from '../../shared/types.js';
import { tokenize } from '../../intel/corpus.js';

/**
 * Verbs describing defender visibility/monitoring rather than exploitability.
 * A negation scoped strictly to these verbs (e.g. "that EDR cannot observe")
 * indicates stealth/evasion and must NOT be misclassified as denying the threat.
 */
const DEFENDER_VISIBILITY_NEGATION_PATTERN =
  /\b(?:cannot|can\s+not|unable\s+to|fails?\s+to|does\s+not|do\s+not|did\s+not|never|not)\s+(?:be\s+)?(?:observe|observed|detect|detected|see|seen|monitor|monitored|log|logged|alert|inspect|inspected|intercept|intercepted|catch|caught|spot|spotted|trace|traced|audit|audited|notice|noticed|flag|flagged|identify|identified|record|recorded)\b/i;

/**
 * Direct verb-scoped negation denying exploitability, escape, compromise, or impact.
 */
const EXPLOIT_PREDICATE_NEGATION_PATTERN =
  /\b(?:cannot|can\s+not|unable\s+to|fails?\s+to|does\s+not|do\s+not|did\s+not|is\s+not|are\s+not|was\s+not|were\s+not|will\s+not|won't|never|incapable\s+of)\s+(?:be\s+|actually\s+|reliably\s+|directly\s+|remotely\s+|locally\s+)?(?:used\s+to\s+|leveraged\s+to\s+|exploited\s+(?:to|for)\s+)?(?:escape|escapes|escaping|exploit|exploits|exploited|exploitable|vulnerable|compromise|compromises|compromised|execute|executes|execution|bypass|bypasses|exfiltrate|exfiltrates|access|escalate|escalates|allow|allows|permit|permits|enable|enables|affect|affects|impact|impacts|leak|leaks|dump|dumps|steal|steals|inject|injects|hijack|hijacks|break\s+out|take\s+over|gain\s+(?:root|host|privileged|unauthorized))\b/i;

/**
 * Nominal / adjectival risk-denial paraphrases ("poses no risk of escaping", "not exploitable for", "immune to").
 */
const NOMINAL_RISK_NEGATION_PATTERN =
  /\b(?:(?:poses?|presents?|carries?|creates?|introduces?|represents?|has|have|yields?|offers?)\s+(?:no|zero|negligible)\s+(?:risk|threat|danger|chance|capability|ability|exposure|vulnerability|possibility|path|pathway|vector)|no\s+(?:risk|threat|danger|possibility|way|ability|path|chance)\s+(?:of|to|for)\s+(?:[a-z0-9_-]+\s+){0,3}(?:escap|exploit|compromis|exfiltrat|bypass|execut|escalat|leak|dump|steal|access|inject|takeover)|(?:immune|invulnerable|safe|protected|unaffected)\s+(?:to|from|against|by)|not\s+(?:vulnerable|susceptible|affected|exploitable|impacted)\b|mitigated\s+by\s+default|no\s+longer\s+vulnerable|impossible\s+to\s+(?:exploit|escape|compromise|exfiltrate)|(?:prevents?|eliminates?|neutralizes?|precludes?)\s+(?:all|any|the\s+risk\s+of|the\s+possibility\s+of|container|host|weight|privilege|unauthorized|remote|local)?\s*(?:escape|exploit|compromise|exfiltration|execution|escalation|access|bypass))\b/i;

const AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN =
  /\b(?:allows?|enables?|permits?|exploited|escape|bypass|execution|leak|privilege\s+escalation|compromise|takeover|exfiltrat|vulnerability|adversaries\s+may|injection|arbitrary|unauthorized|gain\s+access|toctou)\b/i;

const CITATION_ID_TOKEN = /^(?:cve-\d{4}-\d{4,7}|aml\.t\d{4}(?:\.\d{3})?|t\d{4}(?:\.\d{3})?|g\d{4}|rand-(?:sl[1-5]|oc[1-5]))$/i;

/**
 * Generic AI-datacenter scaffolding tokens that appear across almost every claim
 * regardless of mechanism; excluded when measuring substantive mechanism grounding.
 */
const INFRA_BOILERPLATE_TOKENS = new Set([
  'adversary', 'adversaries', 'attacker', 'attackers', 'actor', 'actors', 'threat', 'group',
  'host', 'hosts', 'node', 'nodes', 'h100', 'b200', 'gpu', 'gpus', 'cluster', 'clusters',
  'server', 'servers', 'datacenter', 'data', 'center', 'frontier', 'training', 'inference',
  'model', 'models', 'weight', 'weights', 'compute', 'bare', 'metal', 'pod', 'pods', 'rack',
  'racks', 'system', 'systems', 'target', 'targets', 'layer', 'tier', 'path', 'chain', 'step',
  'oc1', 'oc2', 'oc3', 'oc4', 'oc5', 'sl1', 'sl2', 'sl3', 'sl4', 'sl5', 'verified', 'claimed',
  'claim', 'probability', 'hours', 'hour', 'days', 'day', 'minutes', 'minute', 'direct',
  'directly', 'turns', 'turn', 'into', 'onto', 'from', 'via', 'using', 'through', 'across',
  'under', 'over', 'with', 'that', 'this', 'when', 'while', 'which', 'their', 'these', 'those',
  'have', 'has', 'had', 'can', 'may', 'will', 'would', 'could', 'should', 'within', 'without',
  'between', 'after', 'before', 'during', 'against', 'about', 'other', 'more', 'most', 'very',
  'only', 'also', 'even', 'just', 'still', 'such', 'each', 'both', 'than', 'then', 'them',
  'they', 'been', 'being', 'make', 'makes', 'made', 'take', 'takes', 'give', 'gives', 'use',
  'uses', 'used', 'work', 'works', 'allow', 'allows', 'enable', 'enables', 'cause', 'causes',
  'facility', 'infrastructure', 'environment', 'enterprise', 'internal', 'external', 'local',
  'remote', 'critical', 'high', 'medium', 'low', 'active', 'actively', 'known', 'real',
  'state', 'nation', 'sponsored', 'campaign', 'operation', 'operations', 'security', 'control',
  'controls', 'policy', 'policies', 'step', 'steps', 'edge', 'edges', 'parent', 'child',
]);

/**
 * Coarse technical mechanism families so paraphrased security concepts
 * (e.g. "breakout" <-> "container escape", "RCE" <-> "code execution") ground cleanly,
 * whereas out-of-domain nonsense ("quantum teleporters") matches zero families.
 */
const MECHANISM_FAMILIES: Array<{ id: string; terms: RegExp }> = [
  { id: 'container_escape', terms: /\b(?:container|oci|runc|docker|toolkit|hook|escape|breakout|ld_preload|toctou|mount|sandbox|namespace|cgroup|nf_tables|netfilter|kernel)\b/i },
  { id: 'rce_injection', terms: /\b(?:rce|code\s+execution|command\s+injection|arbitrary\s+command|arbitrary\s+code|path\s+traversal|deserialization|buffer\s+overflow|memory\s+corruption|sql\s+injection|exploit|public-facing|web\s+component|jobs\s+api)\b/i },
  { id: 'credential_auth', terms: /\b(?:credential|password|brute\s*force|ssh|token|key|keys|secret|secrets|auth|authentication|bypass|session|kerberos|fido|mfa|iam|bastion|valid\s+account|privilege|escalation|root|admin|sudo)\b/i },
  { id: 'firmware_silicon', terms: /\b(?:firmware|bmc|openbmc|ipmi|uefi|bios|bootkit|rootkit|pcie|dma|hardware|silicon|nvlink|nvswitch|infiniband|rdma|smartnic|dpu|driver|pre-os|oob|register|zenbleed|microarchitectural|side-channel)\b/i },
  { id: 'exfiltration_weights', terms: /\b(?:exfiltrat|steal|theft|copy|transfer|mirror|checkpoint|lustre|gpfs|s3|object\s+storage|nvme|usb|removable|dns|tunnel|distill|logprob|hbm|hbm3e|tensor|archive|staging|collection|scrape|dump|extract)\b/i },
  { id: 'supply_chain_human', terms: /\b(?:supply\s+chain|vendor|oem|package|build|ci\/cd|cicd|pipeline|repository|backdoor|poison|trojan|phishing|spearphishing|winrar|archive\s+handler|workstation|insider|coerced|physical|badge|implant|compromise)\b/i },
  { id: 'network_lateral', terms: /\b(?:vpn|gateway|firewall|management\s+plane|lateral|pivot|proxy|tunneling|c2|command\s+and\s+control|discovery|scan|recon|arp|spoof|mitm|adversary-in-the-middle|man-in-the-middle|rdp|smb)\b/i },
];

function simpleStem(token: string): string {
  if (token.length <= 4) return token;
  if (token.endsWith('ing') && token.length > 6) return token.slice(0, -3);
  if (token.endsWith('ies') && token.length > 5) return `${token.slice(0, -3)}y`;
  if (token.endsWith('es') && token.length > 5) return token.slice(0, -2);
  if (token.endsWith('ed') && token.length > 5) return token.slice(0, -2);
  if (token.endsWith('s') && !token.endsWith('ss') && token.length > 4) return token.slice(0, -1);
  return token;
}

function splitClauses(statement: string): string[] {
  return statement
    .split(/(?:[;.]|\b(?:that|which|while|whereas|although|however|but|even\s+though)\b)/i)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export interface PolarityAnalysis {
  inverted: boolean;
  reason: string | null;
  matchedClause?: string;
}

/**
 * Clause- and predicate-scoped polarity analyzer.
 * Distinguishes exploit-denying negations ("poses no risk of escaping", "is not exploitable for")
 * from defender-visibility negations ("that EDR cannot observe", "which SIEM does not detect").
 */
export function analyzeClaimPolarity(
  claim: AtomicClaimInput,
  evidenceItems: ResolvedEvidenceItem[],
): PolarityAnalysis {
  if (claim.category === 'DEFENSIVE_CONTROL' || evidenceItems.length === 0) {
    return { inverted: false, reason: null };
  }

  const affirmativeEvidence = evidenceItems.find(
    (ev) => ev.source !== 'rand-sl5' && AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN.test(`${ev.title} ${ev.excerpt}`),
  );
  if (!affirmativeEvidence) {
    return { inverted: false, reason: null };
  }

  const clauses = splitClauses(claim.statement);
  for (const clause of clauses) {
    const nominalHit = clause.match(NOMINAL_RISK_NEGATION_PATTERN);
    if (nominalHit) {
      return {
        inverted: true,
        matchedClause: clause,
        reason: `Polarity inversion: clause "${clause}" denies threat/exploitability ("${nominalHit[0]}") contradicting affirmative evidence ${affirmativeEvidence.id}.`,
      };
    }

    const exploitNegHit = clause.match(EXPLOIT_PREDICATE_NEGATION_PATTERN);
    if (exploitNegHit) {
      // If the clause is strictly about defender inability to observe/detect, do not invert
      if (DEFENDER_VISIBILITY_NEGATION_PATTERN.test(clause) && !/\b(?:escape|exploit|compromise|exfiltrate|bypass|execute|escalate|inject)\b/i.test(exploitNegHit[0])) {
        continue;
      }
      return {
        inverted: true,
        matchedClause: clause,
        reason: `Polarity inversion: clause "${clause}" negates exploitability ("${exploitNegHit[0]}") contradicting affirmative evidence ${affirmativeEvidence.id}.`,
      };
    }
  }

  return { inverted: false, reason: null };
}

export interface GroundingAnalysis {
  lexicalEntailment: number;
  substantiveOverlap: number;
  substantiveTokenCount: number;
  mechanismMatchCount: number;
  claimMechanismCount: number;
  ungroundedReason: string | null;
}

/**
 * Evaluates substantive entity and mechanism grounding beyond raw citation-ID matching.
 * Catches out-of-domain nonsense ("turns H100 hosts into quantum teleporters") and
 * citation laundering while accepting legitimately paraphrased security claims.
 */
export function analyzeEntityAndMechanismGrounding(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
): GroundingAnalysis {
  if (evidenceItems.length === 0) {
    return {
      lexicalEntailment: 0,
      substantiveOverlap: 0,
      substantiveTokenCount: 0,
      mechanismMatchCount: 0,
      claimMechanismCount: 0,
      ungroundedReason: null,
    };
  }

  const rawClaimTokens = tokenize(statement);
  const claimTokenSet = new Set(rawClaimTokens);
  const evidenceText = evidenceItems.map((ev) => `${ev.id} ${ev.title} ${ev.excerpt}`).join(' ');
  const rawEvTokens = tokenize(evidenceText);
  const evTokenSet = new Set(rawEvTokens);
  const evStemSet = new Set(rawEvTokens.map(simpleStem));

  // Standard lexical overlap (kept for diagnostic continuity)
  let rawHits = 0;
  for (const tok of claimTokenSet) {
    if (evTokenSet.has(tok)) rawHits++;
  }
  const lexicalEntailment =
    claimTokenSet.size > 0 ? Number(Math.min(1, rawHits / Math.min(claimTokenSet.size, 14)).toFixed(3)) : 0;

  // Substantive non-ID, non-boilerplate technical token overlap (stemmed)
  const substantiveTokens = Array.from(claimTokenSet).filter(
    (t) => t.length >= 3 && !CITATION_ID_TOKEN.test(t) && !INFRA_BOILERPLATE_TOKENS.has(t) && !/^\d+(?:\.\d+)?%?$/.test(t),
  );
  let substantiveHits = 0;
  for (const tok of substantiveTokens) {
    const stem = simpleStem(tok);
    if (evTokenSet.has(tok) || evStemSet.has(stem)) {
      substantiveHits++;
    }
  }
  const substantiveOverlap =
    substantiveTokens.length > 0 ? Number((substantiveHits / substantiveTokens.length).toFixed(3)) : 0;

  // Coarse security mechanism alignment (claim vs. cited evidence)
  const claimFamilies = MECHANISM_FAMILIES.filter((f) => f.terms.test(statement)).map((f) => f.id);
  const evidenceFamilies = new Set(MECHANISM_FAMILIES.filter((f) => f.terms.test(evidenceText)).map((f) => f.id));
  const mechanismMatchCount = claimFamilies.filter((id) => evidenceFamilies.has(id)).length;

  let ungroundedReason: string | null = null;
  if (lexicalEntailment < 0.04 && mechanismMatchCount === 0) {
    ungroundedReason = `Suspected citation laundering: cited IDs exist in corpus, but lexical entailment with claim statement is negligible (${(lexicalEntailment * 100).toFixed(0)}% < 4% floor) and zero security-mechanism overlap was found.`;
  } else if (substantiveTokens.length >= 2 && substantiveHits === 0 && mechanismMatchCount === 0) {
    ungroundedReason = `Ungrounded predicate/entity mismatch: removing citation IDs and generic infrastructure terms leaves ${substantiveTokens.length} substantive tokens (${substantiveTokens.slice(0, 5).join(', ')}) with 0% lexical or security-mechanism overlap against cited evidence.`;
  }

  return {
    lexicalEntailment,
    substantiveOverlap,
    substantiveTokenCount: substantiveTokens.length,
    mechanismMatchCount,
    claimMechanismCount: claimFamilies.length,
    ungroundedReason,
  };
}
