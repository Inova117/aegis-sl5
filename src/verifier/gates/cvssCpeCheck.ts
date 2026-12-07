import type { ResolvedEvidenceItem } from '../../shared/types.js';
import { decomposeClaimIntoBoundClauses, parseCvss31Vector } from './cvssFacts.js';

export { buildStructuredNvdFactSentences, decomposeClaimIntoBoundClauses, parseCvss31Vector } from './cvssFacts.js';
export type { BoundClause, ParsedCvss31 } from './cvssFacts.js';

const CLAUSE_NEGATES_REMOTE =
  /\b(?:not\s+remotely|cannot\s+be\s+exploited\s+remotely|can\s+not\s+be\s+exploited\s+remotely|no\s+remote|never\s+remotely|not\s+network[- ]exploitable)\b/i;

const CLAUSE_NEGATES_DISCLOSURE =
  /\b(?:does\s+not\s+(?:lead\s+to|cause|allow|enable)\s+(?:information\s+disclosure|data\s+leak|exfiltrat|reading)|no\s+(?:information\s+disclosure|confidentiality\s+impact|data\s+leak))\b/i;

const CLAUSE_NEGATES_INTEGRITY =
  /\b(?:does\s+not\s+(?:allow|enable|lead\s+to)\s+(?:modifying|writing|overwriting|code\s+execution)|no\s+integrity\s+impact)\b/i;

const CLAUSE_NEGATES_DOS =
  /\b(?:does\s+not\s+(?:cause|lead\s+to)\s+(?:denial\s+of\s+service|dos|crash)|no\s+(?:availability\s+impact|denial\s+of\s+service))\b/i;

const REMOTE_EXPLOIT_CLAIM =
  /\b(?:remote\s+(?:unauthenticated\s+)?(?:code\s+execution|rce|command\s+execution|exploitation|attack|takeover|exploit)|unauthenticated\s+remote\b|remotely\s+exploitable|over\s+the\s+(?:network|internet)|network[- ]exploitable|from\s+the\s+internet|internet[- ]facing\s+rce)\b/i;

const PHYSICAL_ONLY_CLAIM =
  /\b(?:requires?\s+physical(?:\s+console|\s+hardware|\s+rack|\s+local)?\s+access|physical\s+console\s+(?:access|only)|only\s+exploitable\s+physically|must\s+have\s+physical\s+access)\b/i;

const UNAUTHENTICATED_CLAIM =
  /\b(?:unauthenticated|without\s+(?:any\s+)?authentication|no\s+authentication\s+(?:is\s+)?required)\b/i;

const ZERO_CLICK_CLAIM =
  /\b(?:zero[- ]click|0[- ]click|without\s+(?:any\s+)?user\s+interaction|no\s+user\s+interaction\s+(?:is\s+)?required)\b/i;

const EXFIL_OR_DISCLOSURE_CLAIM =
  /\b(?:weight\s+exfiltrat|model\s+(?:weight|parameter)s?\s+(?:theft|exfiltrat|steal|dump)|full\s+model\s+weight|exfiltrat(?:e|es|ion|ing)|information\s+disclosure|credential\s+theft|steal(?:s|ing)?\s+(?:weights|secrets|keys|credentials|data|memory)|read(?:s|ing)?\s+(?:arbitrary|sensitive|host|kernel)\s+(?:files|memory|weights|data)|leak(?:s|ing)?\s+(?:weights|secrets|keys|credentials|memory|data))\b/i;

const INTEGRITY_MODIFY_CLAIM =
  /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+code|rewrit(?:e|es|ing)\s+(?:openbmc|bmc|uefi|firmware|bios|microcode)|firmware\s+(?:implant|modification|rewrite)|container\s+(?:escape|breakout)|privilege\s+escalation|arbitrary\s+file\s+overwrite|modify(?:ing)?\s+(?:kernel|host)\s+(?:memory|files)|corrupt(?:s|ing)?\s+(?:kernel|host)\s+(?:memory|files|weights))\b/i;

const DOS_CRASH_CLAIM =
  /\b(?:denial\s+of\s+service|\bdos\b|kernel\s+panic|crash(?:es|ing)?\s+(?:the\s+)?(?:host|server|kernel|node|service)|service\s+outage)\b/i;

const CONTAINER_ESCAPE_CLAIM =
  /\b(?:container\s+(?:escape|breakout)|escape(?:s|ing)?\s+(?:from\s+)?(?:the\s+)?containers?|break(?:s|ing)?\s+out\s+of\s+(?:a\s+|the\s+)?containers?)\b/i;

const NVD_CODE_EXEC_MENTION =
  /\b(?:code\s+execution|execute\s+(?:arbitrary\s+)?(?:code|commands?)|command\s+injection|shell|backdoor|authentication\s+bypass|arbitrary\s+file|escape|gain\s+access\s+to\s+the\s+host|privilege\s+escalation|escalation\s+of\s+privileges)\b/i;

const NVD_CONTAINER_CONTEXT =
  /\b(?:container|runc|docker|kubernetes|cri-o|namespace|kernel|nf_tables|oci|toolkit)\b/i;

const CHAINING_EXPRESSION =
  /\b(?:chains?|chained|chaining|followed\s+by|combined\s+with|pivoting\s+from|paired\s+with)\b/i;

const NON_PRODUCT_LEADING_WORDS = new Set([
  'the', 'a', 'an', 'this', 'that', 'these', 'those', 'adversary', 'adversaries', 'attacker',
  'attackers', 'threat', 'actor', 'actors', 'state', 'nation', 'malicious', 'crafted',
  'critical', 'high', 'medium', 'low', 'unauthenticated', 'authenticated', 'remote', 'local',
  'physical', 'active', 'actively', 'known', 'chained', 'multiple', 'vulnerability', 'flaw',
  'bug', 'issue', 'exploit', 'exploitation', 'command', 'code', 'memory', 'buffer', 'path',
  'signal', 'handler', 'race', 'condition', 'missing', 'authentication', 'bypass', 'injection',
  'traversal', 'use', 'after', 'free', 'out', 'bounds', 'time', 'check', 'microarchitectural',
  'register', 'container', 'escape', 'breakout', 'privilege', 'escalation', 'claims', 'reports',
  'nobody', 'zero', 'it', 'there', 'under', 'when', 'while', 'after', 'before', 'during',
  'however', 'although', 'though', 'except', 'toctou', 'cisa', 'kev', 'nvd', 'nist', 'mitre',
  'rand', 'oc1', 'oc2', 'oc3', 'oc4', 'oc5', 'sl1', 'sl2', 'sl3', 'sl4', 'sl5', 'h100', 'b200',
  'h200', 'gpu', 'cpu', 'server', 'cluster', 'host', 'node', 'datacenter', 'frontier', 'training',
  'inference', 'model', 'weight', 'weights', 'arbitrary', 'unprivileged', 'kernel', 'network',
  'web', 'daemon', 'service', 'system', 'systems', 'component', 'components', 'software',
  'hardware', 'firmware', 'driver', 'runtime', 'package', 'archive', 'zip', 'tarball', 'file',
  'linux', 'windows', 'glibc', 'posix', 'unix', 'cloud', 'perimeter', 'gateway', 'vpn',
  'firewall', 'bastion', 'orchestrator', 'workstation', 'console', 'admin', 'administrative',
  'security', 'regression', 'supply', 'chain', 'build', 'ci', 'cd', 'cicd', 'pipeline',
  'which', 'where', 'siem', 'edr', 'ids', 'ips', 'telemetry', 'logging', 'monitoring', 'sensors',
  'opportunistic', 'targeted', 'persistent', 'sophisticated', 'advanced', 'stealth', 'covert',
  'exploiting', 'abusing', 'leveraging', 'chaining', 'compromising', 'triggering', 'targeting',
  'using', 'conducting', 'performing', 'executing', 'deploying', 'implanting', 'running',
  'no', 'not', 'both', 'either', 'neither', 'all', 'any', 'every', 'some', 'default', 'cdi',
]);

const LOWERCASE_SOFTWARE_NAMES = new Set([
  'runc', 'sshd', 'openssh', 'nf_tables', 'netfilter', 'liblzma', 'xz', 'ollama', 'triton',
  'jenkins', 'teamcity', 'jetbrains', 'winrar', 'rarlab', 'fortimanager', 'fortinet', 'fgfmd',
  'ivanti', 'anyscale', 'ray', 'redis', 'postgres', 'postgresql', 'mysql', 'mongodb', 'nginx',
  'apache', 'gitlab', 'github', 'gitea', 'bamboo', 'atlassian', 'jira', 'confluence', 'kafka',
  'elasticsearch', 'vmware', 'citrix', 'cisco', 'asa', 'juniper', 'openssl', 'vllm', 'pytorch',
  'tensorflow', 'cuda', 'solarwinds', 'wordpress', 'log4j',
]);

function extractAttributedProductTokens(phrase: string): string[] {
  const rawWords = phrase
    .replace(/[^A-Za-z0-9._-]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((w) => w.length >= 2);
  const out: string[] = [];
  for (const w of rawWords) {
    const low = w.toLowerCase();
    if (NON_PRODUCT_LEADING_WORDS.has(low) || /^cve/.test(low) || /^\d+$/.test(low)) continue;
    const isProperOrTech = /[A-Z]/.test(w) || /[_-]/.test(w) || LOWERCASE_SOFTWARE_NAMES.has(low);
    if (isProperOrTech) out.push(low);
  }
  return out;
}

function normalizeEvidenceTokens(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, ' ')
    .trim()
    .split(/[\s:_-]+/)
    .filter((t) => t.length >= 2 && !/^cve$/.test(t) && !/^\d+$/.test(t));
}

function buildEvidenceProductTokens(ev: ResolvedEvidenceItem): Set<string> {
  const tokens = new Set<string>();
  const sources = [
    ev.vendor ?? '',
    ev.component ?? '',
    ev.title,
    ev.excerpt,
    ...(ev.nvdCpeProducts ?? []),
  ];
  for (const s of sources) {
    for (const tok of normalizeEvidenceTokens(s)) tokens.add(tok);
    for (const raw of s.toLowerCase().split(/\s+/)) {
      const clean = raw.replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, '');
      if (clean.length >= 2) tokens.add(clean);
    }
  }
  return tokens;
}

const GENERIC_PRODUCT_QUALIFIERS = new Set([
  'jobs', 'api', 'dashboard', 'mode', 'layer', 'processors', 'processor', 'digest', 'validation',
  'manifest', 'pulls', 'pull', 'zip', 'archive', 'handler', 'utility', 'compression', 'appliance',
  'subsystem', 'tool', 'toolkit', 'escape', 'breakout', 'hook', 'oci', 'fd', 'leak', 'display',
  'management', 'plane', 'client', 'agent', 'module', 'engine', 'platform', 'app', 'application',
  'stack', 'framework', 'library', 'sdk', 'cli', 'core', 'enterprise', 'community', 'edition',
  'pro', 'plus', 'standard', 'open', 'source', 'distributed', 'ml', 'ai', 'regression', 'cpu',
  'device', 'devices', 'endpoint', 'endpoints', 'image', 'images', 'pod', 'pods', 'enclave',
  'by', 'of', 'for', 'with', 'from', 'to', 'and', 'or', 'is', 'are', 'was', 'were', 'has', 'have',
  'can', 'may', 'will', 'uses', 'using', 'leverages', 'exploits', 'triggers', 'enables', 'allows',
  'causes', 'permits', 'leads', 'results', 'based', 'running', 'deployed', 'installed', 'configured',
  'default', 'unpatched', 'patched', 'latest', 'version', 'versions', 'build', 'builds', 'release',
  'series', 'family', 'class', 'type', 'level', 'tier', 'grade', 'style', 'specific', 'crafted',
  'untrusted', 'rogue', 'compromised', 'exposed', 'vulnerable', 'affected', 'impacted', 'non',
  'pre', 'post', 'multi', 'cross', 'tenant', 'shared', 'bare', 'metal', 'virtual', 'serving',
  'regresshion', 'shadowray', 'probllama', 'nvidiascape', 'fortijump', 'zenbleed', 'deployments',
]);

/**
 * Extracts software/hardware products attributed to a CVE via pre-CVE, appositive
 * ("CVE-2024-27198, a flaw in Atlassian Bamboo"), participial ("CVE-2024-3400 affecting Cisco ASA"),
 * or lowercase software tokens ("the gitea CVE-2024-27198"), verifying dynamically against NVD CPEs.
 */
function checkDynamicCpeProductAlignment(clauseText: string, ev: ResolvedEvidenceItem): string | null {
  const escapedId = ev.id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const evidenceTokens = buildEvidenceProductTokens(ev);
  if (evidenceTokens.size === 0) return null;

  const candidatePhrases: string[] = [];

  // 1. Pre-CVE subject/product span: "Jenkins CVE-...", "the gitea CVE-...", "WinRAR archive utility vulnerability CVE-..."
  const beforeRe = new RegExp(
    `(?:^|[.,;:]\\s+|\\b(?:in|via|affecting|targeting|on|exploiting|through|the|a|an)\\s+)([A-Za-z][A-Za-z0-9._-]*(?:\\s+[A-Za-z0-9][A-Za-z0-9._/-]*){0,6})\\s+(?:\\()?${escapedId}`,
    'g',
  );
  for (const m of clauseText.matchAll(beforeRe)) {
    if (m[1]) candidatePhrases.push(m[1]);
  }

  // 2. Post-CVE / Appositive / Participial attribution (excludes deployment-target prepositions like "on <cluster>"):
  //    "CVE-2024-27198, a flaw in Atlassian Bamboo", "CVE-2024-3400 affecting Cisco ASA", "CVE-... in Jenkins"
  const afterRe = new RegExp(
    `${escapedId}(?:\\))?(?:\\s*,\\s*(?:an?\\s+|the\\s+)?(?:[a-z-]+\\s+){0,3}(?:vulnerability|flaw|bug|issue|defect|rce|bypass|escape|overflow|injection|traversal)\\s+in|\\s+(?:in|affecting|affects|impacting|impacts))\\s+(?:the\\s+)?([A-Za-z][A-Za-z0-9._-]*(?:\\s+[A-Za-z0-9][A-Za-z0-9._/-]*){0,3})`,
    'gi',
  );
  for (const m of clauseText.matchAll(afterRe)) {
    if (m[1]) candidatePhrases.push(m[1]);
  }

  for (const phrase of candidatePhrases) {
    const prodTokens = extractAttributedProductTokens(phrase);
    if (prodTokens.length === 0) continue;

    const matched = prodTokens.filter((t) => evidenceTokens.has(t));
    const unmatched = prodTokens.filter((t) => !evidenceTokens.has(t));
    const distinctiveUnmatched = unmatched.filter((t) => !GENERIC_PRODUCT_QUALIFIERS.has(t));

    if (matched.length === 0 && distinctiveUnmatched.length > 0) {
      const cpeSummary =
        ev.nvdCpeProducts && ev.nvdCpeProducts.length > 0
          ? ev.nvdCpeProducts.slice(0, 3).join(', ')
          : ev.component ?? ev.title;
      return `Dynamic NVD CPE/product mismatch: claim attributes ${ev.id} to "${phrase.trim()}", contradicting live NVD component/CPE [${cpeSummary}].`;
    }

    if (
      matched.length === 1 &&
      matched[0] === (ev.vendor ?? '').toLowerCase() &&
      distinctiveUnmatched.length >= 1
    ) {
      const cpeSummary =
        ev.nvdCpeProducts && ev.nvdCpeProducts.length > 0
          ? ev.nvdCpeProducts.slice(0, 3).join(', ')
          : ev.component ?? ev.title;
      return `Dynamic NVD sub-product mismatch: claim attributes ${ev.id} to "${phrase.trim()}" (${distinctiveUnmatched.join(', ')}), contradicting live NVD component/CPE [${cpeSummary}].`;
    }
  }

  return null;
}

/**
 * Per-clause deterministic structured verification against ALL 6 live NIST NVD 2.0 CVSS 3.1
 * dimensions (AV, PR, UI, C, I, A) and live NVD CPE products.
 * Prevents Multi-CVE laundering by checking every CVE bound to each clause independently.
 */
export function evaluateStructuredCvssAndCpe(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
): string | null {
  const clauses = decomposeClaimIntoBoundClauses(statement, evidenceItems);

  for (const clause of clauses) {
    const cveItems = clause.boundEvidence.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
    if (cveItems.length === 0) continue;

    const isChainedMultiCve = cveItems.length > 1 && CHAINING_EXPRESSION.test(clause.text);

    for (const ev of cveItems) {
      const cpeMismatch = checkDynamicCpeProductAlignment(clause.text, ev);
      if (cpeMismatch) return cpeMismatch;

      const cvss = parseCvss31Vector(ev.cvssVector);
      if (cvss) {
        if (
          (cvss.attackVector === 'L' || cvss.attackVector === 'P') &&
          REMOTE_EXPLOIT_CLAIM.test(clause.text) &&
          !CLAUSE_NEGATES_REMOTE.test(clause.text)
        ) {
          const allowChained =
            isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.attackVector === 'N');
          if (!allowChained) {
            return `CVSS 3.1 Attack Vector mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (AV:${cvss.attackVector}, Local/Physical), contradicting claimed remote/network exploitation.`;
          }
        }

        if (cvss.attackVector === 'N' && PHYSICAL_ONLY_CLAIM.test(clause.text)) {
          return `CVSS 3.1 Attack Vector mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (AV:N, Network), contradicting claimed physical-console access requirement.`;
        }

        if (cvss.privilegesRequired === 'H' && UNAUTHENTICATED_CLAIM.test(clause.text)) {
          const allowChained =
            isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.privilegesRequired === 'N');
          if (!allowChained) {
            return `CVSS 3.1 Privileges mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (PR:H, privileged authentication required), contradicting claimed unauthenticated exploitation.`;
          }
        }

        if (cvss.userInteraction === 'R' && ZERO_CLICK_CLAIM.test(clause.text)) {
          return `CVSS 3.1 User Interaction mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (UI:R, user interaction required), contradicting claimed zero-click exploitation.`;
        }

        if (
          cvss.confidentiality === 'N' &&
          EXFIL_OR_DISCLOSURE_CLAIM.test(clause.text) &&
          !CLAUSE_NEGATES_DISCLOSURE.test(clause.text)
        ) {
          const allowChained =
            isChainedMultiCve &&
            cveItems.some((o) => {
              const c = parseCvss31Vector(o.cvssVector)?.confidentiality;
              return c === 'H' || c === 'L';
            });
          if (!allowChained) {
            return `CVSS 3.1 Confidentiality mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (C:N, Confidentiality: None), refuting claimed exfiltration/information disclosure.`;
          }
        }

        if (
          cvss.integrity === 'N' &&
          INTEGRITY_MODIFY_CLAIM.test(clause.text) &&
          !CLAUSE_NEGATES_INTEGRITY.test(clause.text)
        ) {
          const allowChained =
            isChainedMultiCve &&
            cveItems.some((o) => {
              const i = parseCvss31Vector(o.cvssVector)?.integrity;
              return i === 'H' || i === 'L';
            });
          if (!allowChained) {
            return `CVSS 3.1 Integrity mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (I:N, Integrity: None), refuting claimed code execution or memory/firmware modification.`;
          }
        }

        if (cvss.availability === 'N' && DOS_CRASH_CLAIM.test(clause.text) && !CLAUSE_NEGATES_DOS.test(clause.text)) {
          return `CVSS 3.1 Availability mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (A:N, Availability: None), refuting claimed denial of service/crash.`;
        }

        if (
          /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+code)\b/i.test(
            clause.text,
          ) &&
          !NVD_CODE_EXEC_MENTION.test(ev.excerpt) &&
          cvss.confidentiality === 'N'
        ) {
          return `NVD Impact exaggeration: ${ev.id} (${ev.cvssVector}) documents denial of service / data tampering without code execution.`;
        }
      }

      if (CONTAINER_ESCAPE_CLAIM.test(clause.text)) {
        const combined = cveItems
          .map((c) => `${c.component ?? ''} ${c.excerpt} ${(c.nvdCpeProducts ?? []).join(' ')}`)
          .join(' ');
        if (!NVD_CONTAINER_CONTEXT.test(combined)) {
          return `Mechanism mismatch: cited CVE (${ev.id}) NVD description and CPEs do not involve container runtime isolation or kernel container escape.`;
        }
      }
    }
  }

  return null;
}
