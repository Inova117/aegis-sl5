import type { AtomicClaimInput, ResolvedEvidenceItem } from '../../shared/types.js';
import { tokenize } from '../../intel/corpus.js';
import {
  buildStructuredNvdFactSentences,
  evaluateStructuredCvssAndCpe,
  parseCvss31Vector,
} from './cvssCpeCheck.js';

export function normalizeContractions(text: string): string {
  return text
    .replace(/\bdoesn['’]t\b/gi, 'does not')
    .replace(/\bdon['’]t\b/gi, 'do not')
    .replace(/\bdidn['’]t\b/gi, 'did not')
    .replace(/\bisn['’]t\b/gi, 'is not')
    .replace(/\baren['’]t\b/gi, 'are not')
    .replace(/\bwasn['’]t\b/gi, 'was not')
    .replace(/\bweren['’]t\b/gi, 'were not')
    .replace(/\bcan['’]t\b/gi, 'cannot')
    .replace(/\bcannot\b/gi, 'cannot')
    .replace(/\bcouldn['’]t\b/gi, 'could not')
    .replace(/\bwon['’]t\b/gi, 'will not')
    .replace(/\bwouldn['’]t\b/gi, 'would not')
    .replace(/\bshouldn['’]t\b/gi, 'should not')
    .replace(/\bhasn['’]t\b/gi, 'has not')
    .replace(/\bhaven['’]t\b/gi, 'have not')
    .replace(/\bhadn['’]t\b/gi, 'had not')
    .replace(/\bmustn['’]t\b/gi, 'must not')
    .replace(/\bain['’]t\b/gi, 'is not')
    .replace(/([a-z]+)n['’]t\b/gi, '$1 not');
}

const DEFENDER_VISIBILITY_RELATIVE =
  /\b(?:that|which)\s+(?:[a-z0-9/_-]+\s+){0,4}(?:cannot|can\s+not|does\s+not|do\s+not|did\s+not|fails?\s+to|unable\s+to|never|will\s+not|is\s+not\s+able\s+to)\s+(?:be\s+)?(?:observe|observed|detect|detected|see|seen|monitor|monitored|log|logged|alert|inspect|inspected|intercept|intercepted|catch|caught|spot|spotted|trace|traced|audit|audited|notice|noticed|flag|flagged|identify|identified|record|recorded|witness|witnessed)\b[^,.;]*/gi;

const DEFENDER_PASSIVE_BY_CLAUSE =
  /\b(?:cannot|can\s+not|is\s+not|are\s+not|will\s+not)\s+be\s+(?:observed|detected|seen|monitored|logged|inspected|caught|traced|audited)\s+by\s+(?:[a-z0-9/_-]+\s*){1,4}/gi;

const INCIDENTAL_PREREQUISITE_NEGATION =
  /\b(?:does\s+not|do\s+not|did\s+not|will\s+not|without)\s+(?:even\s+)?(?:need|needs|needing|require|requires|requiring|rely\s+on|relying\s+on|depend\s+on|depending\s+on)\s+(?:any\s+|prior\s+|elevated\s+|special\s+|explicit\s+)?(?:[a-z0-9_-]+\s+){0,3}(?:privileges?|permissions?|rights?|authentication|auth|root|admin|administrator|interaction|access|credentials?|keys?|approval|elevation)\b/gi;

const OUTER_EMBEDDING_NEGATION =
  /\bit\s+is\s+(?:not\s+(?:the\s+case|true|correct|accurate)|false|untrue|incorrect|wrong|inaccurate|misleading|unfounded|impossible|baseless)\s+that\s+(.+)$/i;

const CLAIMS_EMBEDDING_NEGATION =
  /\b(?:claims?|reports?|assertions?|statements?|rumors?|allegations?|beliefs?)\s+that\s+(.+?)\s+(?:are|is|were|remain)\s+(?:false|untrue|incorrect|unfounded|baseless|wrong|debunked|refuted|invalid|inaccurate|unsubstantiated|disproven|fictional|bogus|myths?)\b/i;

/**
 * Targeted Whole-Claim Dismissal Frames:
 * Rejects blanket epistemic denials of a verified vulnerability itself (NEVER property-scoped
 * CVSS negations like "not zero-click", "cannot be exploited remotely", or "does not affect CDI").
 */
const WHOLE_CLAIM_DISMISSAL_FRAMES: RegExp[] = [
  /\bthere\s+(?:is|are)\s+(?:no|zero|little|insufficient)\s+(?:evidence|proof|indication|basis|reason|risk|threat|chance|way|possibility|path|vector)\s+(?:that|to\s+suggest|of|for)\b/i,
  /\b(?:nobody|no\s+one|no\s+attacker|no\s+adversary|no\s+actor|no\s+workload|no\s+container|none\s+of\s+the\s+(?:attackers|adversaries|containers))\s+(?:can|could|may|will|is\s+able\s+to|ever)\b/i,
  /\bzero\s+(?:[a-z0-9_-]+\s+){0,3}(?:are|is)\s+(?:reachable|affected|vulnerable|exploitable|compromised|impacted|exposed|at\s+risk)\b/i,
  /\b(?:has|have|was|were|is|are)\s+(?:been\s+)?(?:disproven|debunked|refuted|retracted|dismissed|invalidated|proven\s+false)\b/i,
  /\b(?:is|are|was|were)\s+(?:a\s+|an\s+|complete\s+|purely\s+|entirely\s+|completely\s+|merely\s+|vastly\s+)?(?:myth|hoax|fabrication|false\s+alarm|fictional|bogus|spurious|imaginary|nonexistent|non-existent|non-issue|overstated|exaggerated|overblown|purely\s+theoretical|merely\s+theoretical|harmless|benign\s+(?:bug|issue|flaw)|non-exploitable|unexploitable|inexploitable|non-vulnerable)\b/i,
  /\b(?:nonexistent|non-existent)\s+(?:concern|issue|threat|risk|flaw|bug|vulnerability)\b/i,
  /\bhas\s+no\s+bearing\s+on\b/i,
  /\b(?:lacks?\s+(?:any|the)|devoid\s+of|free\s+(?:of|from)|rules?\s+out|disproves?|refutes?|debunks?|contradicts?)\b/i,
  /\b(?:poses?|presents?|carries?|creates?|introduces?|represents?|has|have|yields?|offers?)\s+(?:no|zero|negligible)\s+(?:[a-z0-9_-]+\s+){0,2}(?:security\s+)?(?:risk|threat|danger|chance|capability|ability|exposure|vulnerability|possibility|path|pathway|vector)\b/i,
  /\b(?:immune|invulnerable|safe|protected|impervious)\s+(?:to|from|against|by)\b/i,
  /\bmitigated\s+by\s+default\b|\bno\s+longer\s+(?:vulnerable|exploitable)\b/i,
  /\b(?:hardly|barely|scarcely|seldom|rarely)\s+(?:leads?\s+to|results?\s+in|allows?|enables?|permits?|causes?|yields?|exposes?|triggers?|compromises?|escapes?|achieves?|reaches?|grants?)\b/i,
  /\bwithout\s+(?:enabling|allowing|permitting|exposing|causing|leading\s+to|compromising|escaping|executing|escalating|leaking|gaining|affecting|impacting)\b/i,
  /\b(?:zero\s+(?:exploitation|exploit|attack|security)\s+(?:potential|risk|impact|threat)|no\s+(?:[a-z0-9_-]+\s+){0,3}(?:is|are)\s+possible)\b/i,
];

// Used ONLY in symbolic L2 ('full') fallback and double-negation inner-clause parity detection
const EXPLOIT_PREDICATE_NEGATION_PATTERN =
  /\b(?:cannot|can\s+not|unable\s+to|fails?\s+to|does\s+not|do\s+not|did\s+not|is\s+not|are\s+not|was\s+not|were\s+not|will\s+not|could\s+not|would\s+not|should\s+not|has\s+not|have\s+not|never|incapable\s+of|not\s+able\s+to)\s+(?:[a-z0-9_-]+\s+){0,4}(?:escape|escapes|escaping|breakout|break\s+out|exploit|exploits|exploited|exploitable|vulnerable|compromise|compromises|compromised|execute|executes|execution|bypass|bypasses|exfiltrate|exfiltrates|access|escalate|escalates|allow|allows|permit|permits|enable|enables|affect|affects|affected|impact|impacts|impacted|leak|leaks|dump|dumps|steal|steals|inject|injects|hijack|hijacks|take\s+over|gain|lead\s+to|result\s+in|pose|present|cause|trigger|expose|read|write|overwrite|modify)\b/i;

const NOMINAL_RISK_NEGATION_PATTERN =
  /\b(?:no\s+(?:[a-z0-9_-]+\s+){0,3}(?:risk|threat|danger|possibility|way|ability|path|chance|impact|exposure)\s+(?:of|to|for)\b|\bnot\s+(?:vulnerable|susceptible|affected|exploitable|impacted|feasible|possible)\b|impossible\s+to\s+(?:[a-z0-9_-]+\s+){0,2}(?:exploit|escape|compromise|exfiltrate|execute|bypass|escalate)|(?:prevents?|eliminates?|neutralizes?|precludes?|blocks?|stops?|averts?)\s+(?:[a-z0-9_-]+\s+){0,4}(?:escape|breakout|exploit|exploitation|compromise|exfiltration|execution|escalation|access|bypass|injection|leak|theft|takeover|attack|privilege|disclosure))\b/i;

const CONCESSIVE_MARKER_PATTERN =
  /,?\s+\b(?:but|though|although|even\s+though|whereas|while|except(?:\s+(?:that|when|where|for|in))?|however)\b\s+/i;

const EVIDENCE_CARVEOUT_PATTERN =
  /\b(?:does\s+not\s+(?:impact|affect|apply)|not\s+(?:affected|impacted)|except|unless|only\s+when|when\s+used\s+with)\b/i;

const AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN =
  /\b(?:allows?|enables?|permits?|exploited|escape|bypass|execution|leak|privilege\s+escalation|compromise|takeover|exfiltrat|vulnerability|adversaries\s+may|injection|arbitrary|unauthorized|gain\s+access|toctou|out-of-bounds|use-after-free|traversal|issue\s+in|disclosure|overflow)\b/i;

const CITATION_ID_TOKEN = /^(?:cve-\d{4}-\d{4,7}|aml\.t\d{4}(?:\.\d{3})?|t\d{4}(?:\.\d{3})?|g\d{4}|rand-(?:sl[1-5]|oc[1-5]))$/i;

const SCAFFOLDING_AND_STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'into', 'onto', 'that', 'this', 'when', 'while',
  'which', 'their', 'these', 'those', 'have', 'has', 'had', 'can', 'may', 'will', 'would',
  'could', 'should', 'within', 'without', 'between', 'after', 'before', 'during', 'against',
  'about', 'other', 'more', 'most', 'very', 'only', 'also', 'even', 'just', 'still', 'such',
  'each', 'both', 'than', 'then', 'them', 'they', 'been', 'being', 'via', 'using', 'through',
  'across', 'under', 'over', 'where', 'though', 'although', 'however', 'whereas', 'except',
  'adversary', 'adversaries', 'attacker', 'attackers', 'actor', 'actors', 'threat', 'group',
  'host', 'hosts', 'node', 'nodes', 'h100', 'b200', 'h200', 'gpu', 'gpus', 'cluster', 'clusters',
  'server', 'servers', 'datacenter', 'data', 'center', 'frontier', 'training', 'inference',
  'model', 'models', 'weight', 'weights', 'compute', 'bare', 'metal', 'pod', 'pods', 'rack',
  'racks', 'system', 'systems', 'target', 'targets', 'layer', 'tier', 'path', 'chain', 'step',
  'oc1', 'oc2', 'oc3', 'oc4', 'oc5', 'sl1', 'sl2', 'sl3', 'sl4', 'sl5', 'verified', 'claimed',
  'claim', 'probability', 'hours', 'hour', 'days', 'day', 'minutes', 'minute', 'direct',
  'directly', 'facility', 'infrastructure', 'environment', 'enterprise', 'internal', 'external',
  'local', 'remote', 'critical', 'high', 'medium', 'low', 'active', 'actively', 'known',
  'state', 'nation', 'sponsored', 'campaign', 'operation', 'operations', 'security', 'control',
  'controls', 'policy', 'policies', 'edge', 'edges', 'parent', 'child', 'allows', 'allow',
  'enables', 'enable', 'permits', 'permit', 'causes', 'cause', 'leads', 'lead', 'uses', 'use',
  'used', 'makes', 'make', 'turns', 'turn', 'lets', 'let', 'gains', 'gain', 'multi', 'tenant',
  'deployments', 'deployment', 'default', 'configuration', 'configurations', 'not', 'affected',
  'impacted', 'observe', 'observed', 'detect', 'detected', 'monitor', 'monitored', 'edr', 'siem',
  'telemetry', 'logging', 'worker', 'workers', 'two', 'one', 'following', 'cumulative',
  'prerequisite', 'opportunistic', 'hardened', 'certainty', 'empirical', 'flaw', 'bug', 'issue',
  'vulnerability', 'vulnerabilities', 'malicious', 'crafted', 'specifically', 'unprivileged',
  'slurm', 'head', 'bastion', 'bastions', 'orchestrator', 'workstation', 'workstations',
  'abuses', 'abuse', 'log', 'logs', 'access', 'compromise', 'compromises', 'compromised',
  'exploit', 'exploits', 'exploiting', 'exploitation', 'reaches', 'reach', 'sled', 'drive',
  'nvme', 'pcie', 'fp8', 'fp16', 'bf16', 'int4', 'int8', 'gbps', 'mbps', 'tbps', 'encrypted',
  'coerced', 'insider', 'copies', 'copy', 'gen4', 'gen5', 'perimeter', 'gateway',
]);

const DOMAIN_SYNONYM_GROUPS: string[][] = [
  ['escape', 'breakout', 'container', 'filesystem', 'host', 'oci', 'toctou', 'ld_preload', 'createcontainer', 'hook', 'runc', 'descriptor', 'cdi'],
  ['rce', 'execution', 'command', 'arbitrary', 'injection', 'code', 'jobs', 'python', 'workload', 'dashboard', 'api'],
  ['escalation', 'privilege', 'privileges', 'uaf', 'use-after-free', 'nf_tables', 'netfilter', 'bounds', 'out-of-bounds', 'oob', 'buffer', 'write'],
  ['traversal', 'digest', 'manifest', 'sha256', 'ollama', 'pull', 'disclosure', 'file'],
  ['authentication', 'auth', 'bypass', 'administrative', 'admin', 'teamcity', 'fortimanager', 'fgfmd', 'ivanti', 'gateway', 'vpn', 'globalprotect'],
  ['backdoor', 'tarball', 'tarballs', 'liblzma', 'xz', 'sshd', 'openssh', 'sigalrm', 'race', 'signal', 'supply', 'package', 'build', 'cicd', 'pipeline'],
  ['firmware', 'openbmc', 'bmc', 'ipmi', 'uefi', 'bios', 'bootkit', 'rootkit', 'pre-os', 'pcie', 'dma', 'implant', 'hardware'],
  ['exfiltration', 'exfiltrate', 'exfiltrates', 'checkpoint', 'checkpoints', 'lustre', 'mirror', 'nvme', 'dns', 'tunneling', 'rdma', 'infiniband', 'distillation', 'logprob', 'side-channel', 'thermal', 'archive', 'staging', 'hbm', 'hbm3e', 'removable', 'media', 'usb'],
  ['brute', 'password', 'passwords', 'credential', 'credentials', 'ssh', 'rdp', 'desktop', 'accounts', 'account', 'manipulation', 'adversary-in-the-middle', 'mitm', 'interceptor', 'spearphishing', 'phishing', 'zip', 'winrar'],
  ['register', 'microarchitectural', 'zen', 'zenbleed', 'sensitive', 'information'],
];

function cleanTokens(text: string): string[] {
  return tokenize(text)
    .map((t) => t.replace(/^[.,;:!?()[\]"']+|[.,;:!?()[\]"']+$/g, ''))
    .filter((t) => t.length > 0);
}

function simpleStem(token: string): string {
  if (token.length <= 4) return token;
  if (token.endsWith('ing') && token.length > 6) return token.slice(0, -3);
  if (token.endsWith('ies') && token.length > 5) return `${token.slice(0, -3)}y`;
  if (token.endsWith('es') && token.length > 5) return token.slice(0, -2);
  if (token.endsWith('ed') && token.length > 5) return token.slice(0, -2);
  if (token.endsWith('s') && !token.endsWith('ss') && token.length > 4) return token.slice(0, -1);
  return token;
}

function expandEvidenceWithDomainSynonyms(evTokens: Set<string>, evStems: Set<string>): Set<string> {
  const expanded = new Set<string>(evStems);
  for (const group of DOMAIN_SYNONYM_GROUPS) {
    let matches = 0;
    for (const term of group) {
      if (evTokens.has(term) || evStems.has(simpleStem(term))) matches++;
    }
    if (matches >= 2) {
      for (const term of group) expanded.add(simpleStem(term));
    }
  }
  return expanded;
}

function isSourceCorroboratedCarveOut(clause: string, evidenceItems: ResolvedEvidenceItem[]): boolean {
  const carveOutSentences = evidenceItems
    .flatMap((e) => e.excerpt.split(/(?<=[.!?])\s+/))
    .filter((s) => EVIDENCE_CARVEOUT_PATTERN.test(s));
  if (carveOutSentences.length === 0) return false;
  const carveOutTokens = new Set(cleanTokens(carveOutSentences.join(' ')).map(simpleStem));
  const clauseTokens = cleanTokens(clause).filter(
    (t) => t.length >= 2 && !SCAFFOLDING_AND_STOPWORDS.has(t) && !CITATION_ID_TOKEN.test(t),
  );
  return clauseTokens.some((t) => carveOutTokens.has(simpleStem(t)));
}

function matchWholeClaimDismissalFrame(text: string): string | null {
  for (const frame of WHOLE_CLAIM_DISMISSAL_FRAMES) {
    const m = text.match(frame);
    if (m) return m[0];
  }
  return null;
}

function hasAnyInnerNegation(text: string): string | null {
  const dismissal = matchWholeClaimDismissalFrame(text);
  if (dismissal) return dismissal;
  const nom = text.match(NOMINAL_RISK_NEGATION_PATTERN);
  if (nom) return nom[0];
  const pred = text.match(EXPLOIT_PREDICATE_NEGATION_PATTERN);
  if (pred) return pred[0];
  return null;
}

export interface PolarityAnalysis {
  inverted: boolean;
  reason: string | null;
  matchedPhrase?: string;
}

/**
 * V13 Targeted Whole-Claim Dismissal Guard (used in Hybrid NLI production mode — NEVER
 * blocks property-scoped CVSS negations like "not zero-click", "cannot be exploited remotely",
 * "cannot be exploited without admin auth", or "does not affect CDI").
 * Inspects outer epistemic denial parity and blanket whole-vulnerability dismissals.
 */
export function evaluateWholeClaimDismissal(
  claim: AtomicClaimInput,
  evidenceItems: ResolvedEvidenceItem[],
): PolarityAnalysis {
  if (claim.category === 'DEFENSIVE_CONTROL' || evidenceItems.length === 0) {
    return { inverted: false, reason: null };
  }
  const affirmativeEvidence = evidenceItems.find(
    (ev) => ev.source !== 'rand-sl5' && AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN.test(`${ev.title} ${ev.excerpt}`),
  );
  if (!affirmativeEvidence) return { inverted: false, reason: null };

  const normalized = normalizeContractions(claim.statement)
    .replace(DEFENDER_VISIBILITY_RELATIVE, ' ')
    .replace(DEFENDER_PASSIVE_BY_CLAUSE, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  // Outer epistemic embedding wrapper with compositional double-negation parity
  const outerEmbed = normalized.match(OUTER_EMBEDDING_NEGATION) ?? normalized.match(CLAIMS_EMBEDDING_NEGATION);
  if (outerEmbed?.[1]) {
    const innerNeg = hasAnyInnerNegation(outerEmbed[1].trim());
    if (innerNeg) {
      return { inverted: false, reason: null };
    }
    return {
      inverted: true,
      matchedPhrase: outerEmbed[0].slice(0, 64),
      reason: `Whole-claim epistemic denial ("${outerEmbed[0].slice(0, 60)}") contradicts verified evidence ${affirmativeEvidence.id}.`,
    };
  }

  // Two-sided concessive check: strip only a side that is a source-corroborated carve-out
  const parts = normalized.split(CONCESSIVE_MARKER_PATTERN).map((p) => p.trim()).filter(Boolean);
  for (const part of parts) {
    if (parts.length > 1 && isSourceCorroboratedCarveOut(part, evidenceItems)) continue;
    const hit = matchWholeClaimDismissalFrame(part);
    if (hit) {
      return {
        inverted: true,
        matchedPhrase: hit,
        reason: `Whole-claim dismissal ("${hit}") contradicts verified evidence ${affirmativeEvidence.id}.`,
      };
    }
  }

  return { inverted: false, reason: null };
}

const CVSS_NEGATED_REMOTE =
  /\b(?:is\s+not\s+remotely|cannot\s+be\s+(?:exploited|triggered)\s+(?:remotely|from\s+the\s+internet|over\s+the\s+network)|not\s+remotely\s+exploitable|not\s+network[- ]exploitable)\b[^,.;]*/gi;
const CVSS_NEGATED_DISCLOSURE =
  /\b(?:has\s+no\s+confidentiality\s+impact|no\s+confidentiality\s+impact|does\s+not\s+(?:lead\s+to|cause|allow|enable|let\s+attackers?)\s+(?:information\s+disclosure|data\s+leak|exfiltrat\w*|read\w*|siphon\w*)|no\s+information\s+disclosure)\b[^,.;]*/gi;
const CVSS_NEGATED_INTEGRITY =
  /\b(?:has\s+no\s+integrity\s+impact|no\s+integrity\s+impact|does\s+not\s+(?:allow|enable|lead\s+to|let\s+attackers?)\s+(?:modify\w*|writ\w*|overwrit\w*|alter\w*|code\s+execution))\b[^,.;]*/gi;
const CVSS_NEGATED_DOS =
  /\b(?:has\s+no\s+availability\s+impact|no\s+availability\s+impact|does\s+not\s+(?:cause|lead\s+to)\s+(?:denial\s+of\s+service|dos|crash\w*))\b[^,.;]*/gi;
const CVSS_NEGATED_ZEROCLICK =
  /\b(?:is\s+not\s+zero[- ]click|cannot\s+be\s+(?:exploited|triggered)\s+without\s+user\s+interaction)\b[^,.;]*/gi;
const CVSS_NEGATED_UNAUTH =
  /\b(?:cannot\s+be\s+(?:exploited|triggered)\s+without\s+(?:[a-z]+\s+)?(?:authentication|auth|credentials|privileges)|is\s+not\s+unauthenticated)\b[^,.;]*/gi;

function stripCvssCorroboratedNegations(text: string, evidenceItems: ResolvedEvidenceItem[]): string {
  let out = text;
  const parsed = evidenceItems.map((e) => parseCvss31Vector(e.cvssVector)).filter((v): v is NonNullable<typeof v> => Boolean(v));
  if (parsed.some((c) => c.attackVector === 'L' || c.attackVector === 'P')) out = out.replace(CVSS_NEGATED_REMOTE, ' ');
  if (parsed.some((c) => c.confidentiality === 'N')) out = out.replace(CVSS_NEGATED_DISCLOSURE, ' ');
  if (parsed.some((c) => c.integrity === 'N')) out = out.replace(CVSS_NEGATED_INTEGRITY, ' ');
  if (parsed.some((c) => c.availability === 'N')) out = out.replace(CVSS_NEGATED_DOS, ' ');
  if (parsed.some((c) => c.userInteraction === 'R')) out = out.replace(CVSS_NEGATED_ZEROCLICK, ' ');
  if (parsed.some((c) => c.privilegesRequired === 'H' || c.privilegesRequired === 'L')) out = out.replace(CVSS_NEGATED_UNAUTH, ' ');
  return out.replace(/\s+/g, ' ').trim();
}

/**
 * Symbolic-only compositional polarity analyzer (L2 ablation fallback).
 * Supports two-sided concessive/carve-out handling (main clause OR trailing clause),
 * double-negation parity, incidental negation, and CVSS-corroborated negative facts.
 */
export function analyzeClaimPolarity(
  claim: AtomicClaimInput,
  evidenceItems: ResolvedEvidenceItem[],
): PolarityAnalysis {
  const wholeDismissal = evaluateWholeClaimDismissal(claim, evidenceItems);
  if (wholeDismissal.inverted) return wholeDismissal;

  if (claim.category === 'DEFENSIVE_CONTROL' || evidenceItems.length === 0) {
    return { inverted: false, reason: null };
  }
  const affirmativeEvidence = evidenceItems.find(
    (ev) => ev.source !== 'rand-sl5' && AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN.test(`${ev.title} ${ev.excerpt}`),
  );
  if (!affirmativeEvidence) return { inverted: false, reason: null };

  const normalized = normalizeContractions(claim.statement);
  const stripped = stripCvssCorroboratedNegations(
    normalized
      .replace(DEFENDER_VISIBILITY_RELATIVE, ' ')
      .replace(DEFENDER_PASSIVE_BY_CLAUSE, ' ')
      .replace(INCIDENTAL_PREREQUISITE_NEGATION, ' ')
      .replace(/\s+/g, ' ')
      .trim(),
    evidenceItems,
  );

  // Outer embedding double-negation already verified above; if present with inner negation -> valid
  if (OUTER_EMBEDDING_NEGATION.test(stripped) || CLAIMS_EMBEDDING_NEGATION.test(stripped)) {
    return { inverted: false, reason: null };
  }

  // Two-sided concessive & exception inspection: check EVERY non-carve-out side!
  const sides = stripped.split(CONCESSIVE_MARKER_PATTERN).map((s) => s.trim()).filter(Boolean);
  for (const side of sides) {
    if (sides.length > 1 && isSourceCorroboratedCarveOut(side, evidenceItems)) continue;
    const negMatch = hasAnyInnerNegation(side);
    if (negMatch) {
      return {
        inverted: true,
        matchedPhrase: negMatch,
        reason: `Compositional polarity inversion: clause negates exploitability ("${negMatch}") contradicting affirmative evidence ${affirmativeEvidence.id}.`,
      };
    }
  }

  return { inverted: false, reason: null };
}

export interface GroundingAnalysis {
  lexicalEntailment: number;
  substantiveOverlap: number;
  substantiveTokenCount: number;
  componentMismatch: string | null;
  ungroundedReason: string | null;
}

export function analyzeEntityAndMechanismGrounding(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
): GroundingAnalysis {
  if (evidenceItems.length === 0) {
    return { lexicalEntailment: 0, substantiveOverlap: 0, substantiveTokenCount: 0, componentMismatch: null, ungroundedReason: null };
  }

  const normalized = normalizeContractions(statement)
    .replace(DEFENDER_VISIBILITY_RELATIVE, ' ')
    .replace(DEFENDER_PASSIVE_BY_CLAUSE, ' ')
    .replace(INCIDENTAL_PREREQUISITE_NEGATION, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  const structuredViolation = evaluateStructuredCvssAndCpe(statement, evidenceItems);

  const evidenceText = evidenceItems
    .map((ev) => `${ev.id} ${ev.title} ${ev.excerpt} ${buildStructuredNvdFactSentences(ev).join(' ')}`)
    .join(' ');
  const claimTokenSet = new Set(cleanTokens(normalized));
  const rawEvTokens = cleanTokens(evidenceText);
  const evTokenSet = new Set(rawEvTokens);
  const evStemSet = new Set(rawEvTokens.map(simpleStem));
  const expandedEvStems = expandEvidenceWithDomainSynonyms(evTokenSet, evStemSet);

  let rawHits = 0;
  for (const tok of claimTokenSet) if (evTokenSet.has(tok)) rawHits++;
  const lexicalEntailment =
    claimTokenSet.size > 0 ? Number(Math.min(1, rawHits / Math.min(claimTokenSet.size, 14)).toFixed(3)) : 0;

  const substantiveTokens = Array.from(claimTokenSet).filter(
    (t) =>
      t.length >= 3 &&
      !CITATION_ID_TOKEN.test(t) &&
      !SCAFFOLDING_AND_STOPWORDS.has(t) &&
      !/^\d+(?:\.\d+)?(?:%|b|t|m|k|h|ms|s|gb|tb|pb|gbps|mbps|tbps|x)?$/i.test(t),
  );

  let substantiveHits = 0;
  for (const tok of substantiveTokens) {
    if (evTokenSet.has(tok) || expandedEvStems.has(simpleStem(tok))) substantiveHits++;
  }
  const substantiveOverlap =
    substantiveTokens.length > 0 ? Number((substantiveHits / substantiveTokens.length).toFixed(3)) : 1;

  let ungroundedReason: string | null = null;
  if (structuredViolation) {
    ungroundedReason = structuredViolation;
  } else if (substantiveTokens.length >= 2 && substantiveHits === 0) {
    ungroundedReason = `Ungrounded out-of-domain claim: 0/${substantiveTokens.length} substantive tokens (${substantiveTokens.slice(0, 6).join(', ')}) match cited evidence.`;
  }

  return {
    lexicalEntailment,
    substantiveOverlap,
    substantiveTokenCount: substantiveTokens.length,
    componentMismatch: structuredViolation,
    ungroundedReason,
  };
}
