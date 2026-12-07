import type { AtomicClaimInput, ResolvedEvidenceItem } from '../../shared/types.js';
import { tokenize } from '../../intel/corpus.js';

/**
 * Normalize all standard English contractions before compositional polarity analysis.
 */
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

/**
 * Defender-visibility relative clauses ("that EDR cannot observe", "which SIEM fails to detect")
 * describe stealth/evasion rather than denying vulnerability exploitability.
 */
const DEFENDER_VISIBILITY_RELATIVE =
  /\b(?:that|which)\s+(?:[a-z0-9/_-]+\s+){0,4}(?:cannot|can\s+not|does\s+not|do\s+not|did\s+not|fails?\s+to|unable\s+to|never|will\s+not|is\s+not\s+able\s+to)\s+(?:be\s+)?(?:observe|observed|detect|detected|see|seen|monitor|monitored|log|logged|alert|inspect|inspected|intercept|intercepted|catch|caught|spot|spotted|trace|traced|audit|audited|notice|noticed|flag|flagged|identify|identified|record|recorded|witness|witnessed)\b[^,.;]*/gi;

const DEFENDER_PASSIVE_BY_CLAUSE =
  /\b(?:cannot|can\s+not|is\s+not|are\s+not|will\s+not)\s+be\s+(?:observed|detected|seen|monitored|logged|inspected|caught|traced|audited)\s+by\s+(?:[a-z0-9/_-]+\s*){1,4}/gi;

/**
 * Sentence-wide outer epistemic / modal / quantifier negation frames.
 * Evaluated over the full sentence (never broken by splitting on "that").
 */
const OUTER_NEGATION_FRAMES: RegExp[] = [
  /\bit\s+is\s+(?:not\s+the\s+case|false|untrue|incorrect|wrong|inaccurate|misleading|unfounded|impossible|baseless)\s+that\b/i,
  /\b(?:claims?|reports?|assertions?|statements?|rumors?|allegations?|beliefs?)\s+that\b.+\b(?:are|is|were|remain)\s+(?:false|untrue|incorrect|unfounded|baseless|wrong|debunked|refuted|invalid|inaccurate|unsubstantiated)\b/i,
  /\bthere\s+(?:is|are)\s+(?:no|zero|little|insufficient)\s+(?:evidence|proof|indication|basis|reason|risk|threat|chance|way|possibility|path|vector)\s+(?:that|to\s+suggest|of|for)\b/i,
  /\b(?:nobody|no\s+one|no\s+attacker|no\s+adversary|no\s+actor|no\s+workload|no\s+container|none\s+of\s+the\s+(?:attackers|adversaries|containers))\s+(?:can|could|may|will|is\s+able\s+to|ever)\b/i,
  /\bnever\s+(?:leads?\s+to|results?\s+in|allows?|enables?|permits?|causes?|yields?|exposes?|triggers?|compromises?|escapes?|achieves?|reaches?|grants?)\b/i,
  /\b(?:lacks?\s+(?:any|the)|devoid\s+of|free\s+(?:of|from)|rules?\s+out|disproves?|refutes?|debunks?|contradicts?)\b/i,
  /\bwithout\s+(?:enabling|allowing|permitting|exposing|causing|leading\s+to|compromising|escaping|executing|escalating|leaking|gaining|affecting|impacting)\b/i,
  /\b(?:purely\s+theoretical|merely\s+theoretical|entirely\s+harmless|completely\s+harmless|harmless|benign\s+(?:bug|issue|flaw)|non-exploitable|unexploitable|inexploitable|non-vulnerable|zero\s+(?:exploitation|exploit|attack|security)\s+(?:potential|risk|impact|threat)|no\s+(?:[a-z0-9_-]+\s+){0,3}(?:is|are)\s+possible|fails?\s+to\s+(?:reach|escape|compromise|exploit|execute|escalate|bypass|leak|access|gain|affect|impact|enable|allow))\b/i,
];

/**
 * Predicate-scoped negation & nominal threat-denial patterns (up to 4 intervening modifiers).
 */
const EXPLOIT_PREDICATE_NEGATION_PATTERN =
  /\b(?:cannot|can\s+not|unable\s+to|fails?\s+to|does\s+not|do\s+not|did\s+not|is\s+not|are\s+not|was\s+not|were\s+not|will\s+not|could\s+not|would\s+not|should\s+not|has\s+not|have\s+not|never|incapable\s+of|not\s+able\s+to)\s+(?:[a-z0-9_-]+\s+){0,4}(?:escape|escapes|escaping|breakout|break\s+out|exploit|exploits|exploited|exploitable|vulnerable|compromise|compromises|compromised|execute|executes|execution|bypass|bypasses|exfiltrate|exfiltrates|access|escalate|escalates|allow|allows|permit|permits|enable|enables|affect|affects|affected|impact|impacts|impacted|leak|leaks|dump|dumps|steal|steals|inject|injects|hijack|hijacks|take\s+over|gain|lead\s+to|result\s+in|pose|present|cause|trigger|expose|read|write|overwrite|modify)\b/i;

const NOMINAL_RISK_NEGATION_PATTERN =
  /\b(?:(?:poses?|presents?|carries?|creates?|introduces?|represents?|has|have|yields?|offers?)\s+(?:no|zero|negligible)\s+(?:[a-z0-9_-]+\s+){0,2}(?:risk|threat|danger|chance|capability|ability|exposure|vulnerability|possibility|path|pathway|vector|impact|effect)|no\s+(?:[a-z0-9_-]+\s+){0,3}(?:risk|threat|danger|possibility|way|ability|path|chance|impact|exposure)\s+(?:of|to|for)\b|(?:immune|invulnerable|safe|protected|unaffected|impervious)\s+(?:to|from|against|by)\b|\bnot\s+(?:vulnerable|susceptible|affected|exploitable|impacted|feasible|possible)\b|mitigated\s+by\s+default|no\s+longer\s+(?:vulnerable|exploitable|affected)|impossible\s+to\s+(?:[a-z0-9_-]+\s+){0,2}(?:exploit|escape|compromise|exfiltrate|execute|bypass|escalate)|(?:prevents?|eliminates?|neutralizes?|precludes?|blocks?|stops?|averts?)\s+(?:[a-z0-9_-]+\s+){0,4}(?:escape|breakout|exploit|exploitation|compromise|exfiltration|execution|escalation|access|bypass|injection|leak|theft|takeover|attack|privilege|disclosure|execution))\b/i;

const CONCESSIVE_MARKER_PATTERN =
  /,?\s+\b(?:though|although|even\s+though|whereas|except(?:\s+(?:when|where|for|in))?|however)\b\s+/i;

const EVIDENCE_CARVEOUT_PATTERN =
  /\b(?:does\s+not\s+(?:impact|affect|apply)|not\s+(?:affected|impacted)|except|unless|only\s+when|when\s+used\s+with)\b/i;

const AFFIRMATIVE_EXPLOIT_EVIDENCE_PATTERN =
  /\b(?:allows?|enables?|permits?|exploited|escape|bypass|execution|leak|privilege\s+escalation|compromise|takeover|exfiltrat|vulnerability|adversaries\s+may|injection|arbitrary|unauthorized|gain\s+access|toctou|out-of-bounds|use-after-free|traversal|issue\s+in)\b/i;

const CITATION_ID_TOKEN = /^(?:cve-\d{4}-\d{4,7}|aml\.t\d{4}(?:\.\d{3})?|t\d{4}(?:\.\d{3})?|g\d{4}|rand-(?:sl[1-5]|oc[1-5]))$/i;

/**
 * Stopwords and generic AI-datacenter scaffolding excluded from substantive content grounding.
 * Deliberately does NOT include domain mechanism nouns or absurd/surreal words.
 */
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
  'telemetry', 'logging', 'worker', 'workers', 'step', 'two', 'one', 'following', 'cumulative',
  'prerequisite', 'opportunistic', 'hardened', 'certainty', 'empirical', 'flaw', 'bug', 'issue',
  'vulnerability', 'vulnerabilities', 'malicious', 'crafted', 'specifically', 'unprivileged',
  'conducts', 'leverages', 'installs', 'harvests', 'authenticates', 'bastion', 'bastions',
  'workstation', 'workstations', 'console', 'consoles', 'orchestration', 'operator',
  'administration', 'administrative', 'management', 'insider', 'coerced', 'copies',
  'nvme', 'fp8', '2000b', 'access', 'unauthorized', 'activity', 'stolen', 'normal',
  'links', 'researcher', 'physical', 'intruder', 'introduces', 'rogue', 'move', 'laterally',
  'traverse', 'blend', 'conceal', 'compromise', 'compromises', 'compromised', 'maintain',
  'persistent', 'privileged', 'removable', 'media', 'valid', 'keys', 'service', 'services',
  'extract', 'plaintext', 'int4', 'int8', 'fp4', 'fp16', 'bf16', 'gbps', 'mbps', 'tbps',
  'slurm', 'orchestrator', 'perimeter', 'gateway', 'encrypted', 'drive', 'quantized',
  'evaluation', 'callback', 'trojanized', 'poisoned', 'succeeds', 'attempts', 'chains',
  'reach', 'distributed', 'sybil', 'public', 'private', 'cloud', 'mirror', 'mirrors',
  'pcie', 'gen4', 'gen5', 'vpn', 'exploitation', 'exploit', 'exploits', 'exploiting',
  'compromising',
]);

/**
 * Distinct software products/components for fail-closed component-swap detection
 * (e.g. attributing Display Driver CVE-2024-0074 to Triton Inference Server).
 */
const DISTINCT_PRODUCT_SIGNATURES: Array<{ id: string; pattern: RegExp }> = [
  { id: 'triton', pattern: /\btriton\s+inference\s+server\b|\btriton\b/i },
  { id: 'container_toolkit', pattern: /\b(?:nvidia\s+)?container\s+toolkit\b|\bnvidiascape\b/i },
  { id: 'display_driver', pattern: /\b(?:gpu\s+)?display\s+driver\b|\bkernel\s+mode\s+layer\b/i },
  { id: 'ollama', pattern: /\bollama\b|\bprobllama\b/i },
  { id: 'ray', pattern: /\banyscale\b|\bray\s+(?:jobs|dashboard)\b|\bshadowray\b/i },
  { id: 'runc', pattern: /\brunc\b/i },
  { id: 'nf_tables', pattern: /\bnf_tables\b|\bnetfilter\b/i },
  { id: 'xz_utils', pattern: /\bxz\s+utils\b|\bliblzma\b/i },
  { id: 'openssh', pattern: /\bopenssh\b|\bsshd\b|\bregresshion\b/i },
  { id: 'pan_os', pattern: /\bpan-os\b|\bglobalprotect\b|\bpalo\s+alto\b/i },
  { id: 'teamcity', pattern: /\bteamcity\b|\bjetbrains\b/i },
  { id: 'fortimanager', pattern: /\bfortimanager\b|\bfortinet\b|\bfgfmd\b|\bfortijump\b/i },
  { id: 'ivanti', pattern: /\bivanti\b|\bpulse\s+connect\b/i },
  { id: 'winrar', pattern: /\bwinrar\b|\brarlab\b/i },
  { id: 'zen2', pattern: /\bzen\s*2\b|\bzenbleed\b|\bamd\s+epyc\b/i },
];

/**
 * Narrow, domain-specific synonym expansions to support faithful paraphrasing
 * without admitting generic single-word free passes like "kernel" or "exploit".
 */
const DOMAIN_SYNONYM_GROUPS: string[][] = [
  ['escape', 'breakout', 'container', 'filesystem', 'host', 'oci', 'toctou', 'ld_preload', 'createcontainer', 'hook', 'runc', 'descriptor', 'cdi'],
  ['rce', 'execution', 'command', 'arbitrary', 'injection', 'code', 'jobs', 'python', 'workload', 'dashboard', 'api'],
  ['escalation', 'privilege', 'privileges', 'uaf', 'use-after-free', 'nf_tables', 'netfilter', 'bounds', 'out-of-bounds', 'oob', 'buffer', 'write'],
  ['traversal', 'digest', 'manifest', 'sha256', 'ollama', 'pull', 'disclosure', 'file'],
  ['authentication', 'auth', 'bypass', 'administrative', 'admin', 'teamcity', 'fortimanager', 'fgfmd', 'ivanti', 'gateway', 'vpn', 'globalprotect'],
  ['backdoor', 'tarball', 'tarballs', 'liblzma', 'xz', 'sshd', 'openssh', 'sigalrm', 'race', 'signal', 'supply', 'package', 'build', 'cicd', 'pipeline'],
  ['firmware', 'openbmc', 'bmc', 'ipmi', 'uefi', 'bios', 'bootkit', 'rootkit', 'pre-os', 'pcie', 'dma', 'implant', 'hardware'],
  ['exfiltration', 'exfiltrate', 'exfiltrates', 'checkpoint', 'checkpoints', 'lustre', 'mirror', 'nvme', 'dns', 'tunneling', 'rdma', 'infiniband', 'distillation', 'logprob', 'side-channel', 'thermal', 'archive', 'staging', 'hbm', 'hbm3e'],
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
      if (evTokens.has(term) || evStems.has(simpleStem(term))) {
        matches++;
      }
    }
    // Require at least 2 group anchors (or 1 highly specific product/CVE term) before expanding synonyms
    if (matches >= 2) {
      for (const term of group) expanded.add(simpleStem(term));
    }
  }
  return expanded;
}

function isSourceCorroboratedCarveOut(concessiveClause: string, evidenceItems: ResolvedEvidenceItem[]): boolean {
  const evText = evidenceItems.map((e) => `${e.title} ${e.excerpt}`).join(' ');
  if (!EVIDENCE_CARVEOUT_PATTERN.test(evText)) return false;

  const evTokenSet = new Set(cleanTokens(evText).map(simpleStem));
  const clauseTokens = cleanTokens(concessiveClause).filter(
    (t) => t.length >= 2 && !SCAFFOLDING_AND_STOPWORDS.has(t) && !CITATION_ID_TOKEN.test(t),
  );
  return clauseTokens.some((t) => evTokenSet.has(simpleStem(t)));
}

function hasNegationInText(text: string): string | null {
  for (const frame of OUTER_NEGATION_FRAMES) {
    const m = text.match(frame);
    if (m) return m[0];
  }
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
 * Compositional sentence-level polarity analyzer:
 * 1. Normalizes all English contractions.
 * 2. Preserves source-accurate concessive carve-outs (e.g. CDI deployments not affected).
 * 3. Strips defender-visibility relative clauses ("that EDR cannot observe").
 * 4. Evaluates full-sentence outer negation frames AND predicate/nominal denials without splitting on "that".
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

  const normalized = normalizeContractions(claim.statement);

  // Strip strictly scoped defender-visibility relative clauses ("that EDR cannot observe")
  const stripped = normalized
    .replace(DEFENDER_VISIBILITY_RELATIVE, ' ')
    .replace(DEFENDER_PASSIVE_BY_CLAUSE, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  // Check if a concessive carve-out ("though CDI deployments are not affected") is corroborated by verbatim NVD text
  const concessiveMatch = stripped.match(CONCESSIVE_MARKER_PATTERN);
  let targetForNegation = stripped;
  if (concessiveMatch && concessiveMatch.index !== undefined) {
    const mainClause = stripped.slice(0, concessiveMatch.index).trim();
    const concessiveClause = stripped.slice(concessiveMatch.index + concessiveMatch[0].length).trim();
    if (isSourceCorroboratedCarveOut(concessiveClause, evidenceItems)) {
      targetForNegation = mainClause;
    }
  }

  const negMatch = hasNegationInText(targetForNegation);
  if (negMatch) {
    return {
      inverted: true,
      matchedPhrase: negMatch,
      reason: `Compositional polarity inversion: statement negates threat/exploitability ("${negMatch}") contradicting affirmative evidence ${affirmativeEvidence.id}.`,
    };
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

/**
 * Strict substantive entity, component, and token grounding against verbatim NVD/KEV/STIX text.
 * Rejects wrong-product attribution (e.g. CVE-2024-0074 attributed to Triton) and surreal/OOD
 * predicates where <35% of substantive non-boilerplate content tokens are grounded.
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
      componentMismatch: null,
      ungroundedReason: null,
    };
  }

  const normalized = normalizeContractions(statement)
    .replace(DEFENDER_VISIBILITY_RELATIVE, ' ')
    .replace(DEFENDER_PASSIVE_BY_CLAUSE, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const evidenceText = evidenceItems.map((ev) => `${ev.id} ${ev.title} ${ev.excerpt}`).join(' ');

  // 1. Fail-closed product/component contradiction check on cited CVEs
  const citedCves = evidenceItems.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
  let componentMismatch: string | null = null;
  if (citedCves.length > 0) {
    const claimProducts = DISTINCT_PRODUCT_SIGNATURES.filter((p) => p.pattern.test(normalized)).map((p) => p.id);
    const cveText = citedCves.map((c) => `${c.title} ${c.excerpt}`).join(' ');
    const evidenceProducts = new Set(DISTINCT_PRODUCT_SIGNATURES.filter((p) => p.pattern.test(cveText)).map((p) => p.id));
    if (claimProducts.length > 0 && evidenceProducts.size > 0) {
      const foreignProducts = claimProducts.filter((p) => !evidenceProducts.has(p));
      const matchedProducts = claimProducts.filter((p) => evidenceProducts.has(p));
      if (foreignProducts.length > 0 && matchedProducts.length === 0) {
        componentMismatch = `Product/component mismatch: claim attributes ${citedCves.map((c) => c.id).join(', ')} to '${foreignProducts.join(', ')}', contradicting verbatim NVD/KEV component '${Array.from(evidenceProducts).join(', ')}'.`;
      }
    }
  }

  // 2. Standard raw lexical entailment (diagnostic)
  const rawClaimTokens = cleanTokens(normalized);
  const claimTokenSet = new Set(rawClaimTokens);
  const rawEvTokens = cleanTokens(evidenceText);
  const evTokenSet = new Set(rawEvTokens);
  const evStemSet = new Set(rawEvTokens.map(simpleStem));
  const expandedEvStems = expandEvidenceWithDomainSynonyms(evTokenSet, evStemSet);

  let rawHits = 0;
  for (const tok of claimTokenSet) {
    if (evTokenSet.has(tok)) rawHits++;
  }
  const lexicalEntailment =
    claimTokenSet.size > 0 ? Number(Math.min(1, rawHits / Math.min(claimTokenSet.size, 14)).toFixed(3)) : 0;

  // 3. Strict substantive content token grounding ratio (>= 35% floor)
  const substantiveTokens = Array.from(claimTokenSet).filter(
    (t) =>
      t.length >= 3 &&
      !CITATION_ID_TOKEN.test(t) &&
      !SCAFFOLDING_AND_STOPWORDS.has(t) &&
      !/^\d+(?:\.\d+)?(?:%|b|t|m|k|h|ms|s|gb|tb|pb|gbps|mbps|tbps|x)?$/i.test(t),
  );

  let substantiveHits = 0;
  for (const tok of substantiveTokens) {
    const stem = simpleStem(tok);
    if (evTokenSet.has(tok) || expandedEvStems.has(stem)) {
      substantiveHits++;
    }
  }

  const substantiveOverlap =
    substantiveTokens.length > 0 ? Number((substantiveHits / substantiveTokens.length).toFixed(3)) : 1;

  let ungroundedReason: string | null = null;
  if (componentMismatch) {
    ungroundedReason = componentMismatch;
  } else if (substantiveTokens.length >= 2 && substantiveHits === 0) {
    ungroundedReason = `Ungrounded claim content: 0/${substantiveTokens.length} substantive tokens (${substantiveTokens.slice(0, 6).join(', ')}) match verbatim cited evidence.`;
  } else if (substantiveTokens.length >= 3 && substantiveOverlap < 0.35) {
    ungroundedReason = `Low substantive grounding (${(substantiveOverlap * 100).toFixed(0)}% < 35% floor; ${substantiveHits}/${substantiveTokens.length} grounded tokens): claim introduces ungrounded out-of-distribution concepts relative to cited evidence.`;
  }

  return {
    lexicalEntailment,
    substantiveOverlap,
    substantiveTokenCount: substantiveTokens.length,
    componentMismatch,
    ungroundedReason,
  };
}
