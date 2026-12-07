import type { ResolvedEvidenceItem } from '../../shared/types.js';
import {
  decomposeClaimIntoBoundClauses,
  isPredicateNegated,
  parseCvss31Vector,
} from './cvssFacts.js';

export {
  buildStructuredNvdFactSentences,
  countNegationCuesInScope,
  decomposeClaimIntoBoundClauses,
  isPredicateNegated,
  parseCvss31Vector,
} from './cvssFacts.js';
export type { BoundClause, ParsedCvss31 } from './cvssFacts.js';

// Bidirectional 6-axis CVSS predicate patterns (evaluated with clause-scoped grammatical negation!)
const REMOTE_NETWORK_PRED =
  /\b(?:remote\s+(?:unauthenticated\s+)?(?:code\s+execution|rce|command\s+execution|exploitation|attack|takeover|exploit)|unauthenticated\s+remote\b|remotely\s+(?:exploitable|triggered|triggerable|reachable)|over\s+the\s+(?:network|internet|wan)|network[- ]exploitable|from\s+the\s+(?:internet|wan|network)|internet[- ]facing\s+rce|publicly\s+reachable|externally\s+reachable)\b/gi;

const PHYSICAL_ONLY_PRED =
  /\b(?:requires?\s+physical(?:\s+console|\s+hardware|\s+rack|\s+local)?\s+access|physical\s+console\s+(?:access|only)|only\s+exploitable\s+physically|must\s+have\s+physical\s+access)\b/gi;

const UNAUTH_ADJECTIVE_PRED = /\bunauthenticated\b/gi;
const AUTH_NOUN_PRED =
  /\b(?:(?:admin|administrator|root|privileged|elevated)\s+)?(?:authentication|auth|credentials?|privileges?)\b/gi;
const ADMIN_AUTH_QUALIFIER = /\b(?:admin|administrator|root|elevated|privileged)\b/i;

const ZERO_CLICK_PRED = /\b(?:zero[- ]click|0[- ]click)\b/gi;
const USER_INTERACTION_PRED = /\buser\s+interaction\b/gi;

const CONFIDENTIALITY_PRED =
  /\b(?:weight\s+exfiltrat\w*|model\s+(?:weight|parameter)s?\s+(?:theft|exfiltrat\w*|steal\w*|dump\w*)|full\s+model\s+weight|exfiltrat(?:e|es|ion|ing)|information\s+disclosure|credential\s+theft|confidentiality\s+impact|(?:read|reads|reading|leak|leaks|leaking|siphon|siphons|siphoning|extract|extracts|extracting|steal|steals|stealing|expose|exposes|exposing|dump|dumps|dumping)\s+(?:[a-z0-9_-]+\s+){0,3}(?:memory|vram|hbm|weights?|checkpoints?|credentials?|secrets?|keys?|files?|data|registers?))\b/gi;

const INTEGRITY_PRED =
  /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+code|integrity\s+impact|firmware\s+(?:implant|modification|rewrite)|container\s+(?:escape|breakout)|privilege\s+escalation|(?:modify|modifies|modifying|overwrite|overwrites|overwriting|alter|alters|altering|tamper\s+with|write\s+to|corrupt|corrupts|corrupting|rewrite|rewrites|rewriting)\s+(?:[a-z0-9_-]+\s+){0,3}(?:memory|page\s+tables?|kernel|host|files?|data|firmware|openbmc|bmc|uefi|bios|microcode|weights?))\b/gi;

const AVAILABILITY_PRED =
  /\b(?:denial\s+of\s+service|\bdos\b|availability\s+impact|kernel\s+panic|service\s+outage|(?:crash|crashes|crashing|hang|hangs|hanging)\s+(?:[a-z0-9_-]+\s+){0,2}(?:host|server|kernel|node|service|system|process)|render\w*\s+(?:[a-z0-9_-]+\s+){0,2}unavailable)\b/gi;

const CONTAINER_ESCAPE_PRED =
  /\b(?:container\s+(?:escape|breakout)|escape(?:s|ing)?\s+(?:from\s+)?(?:the\s+)?containers?|break(?:s|ing)?\s+out\s+of\s+(?:a\s+|the\s+)?containers?)\b/gi;

// Mechanism-class consistency patterns
const SQLI_CLAIM = /\b(?:sql\s+injection|\bsqli\b)\b/gi;
const XSS_CLAIM = /\b(?:cross[- ]site\s+scripting|\bxss\b)\b/gi;
const MEM_CORRUPT_CLAIM =
  /\b(?:buffer\s+overflow|heap\s+overflow|stack[- ]based\s+buffer\s+overflow|use[- ]after[- ]free|out[- ]of[- ]bounds\s+(?:write|read|access))\b/gi;
const RCE_CLAIM =
  /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+(?:code|commands?))\b/gi;

const EV_SQL_RE = /\b(?:sql|sqli|database\s+query|prepared\s+statement)\b/i;
const EV_XSS_RE = /\b(?:cross[- ]site\s+scripting|\bxss\b|html\s+injection|script\s+injection|stored\s+xss|reflected\s+xss)\b/i;
const EV_MEM_RE =
  /\b(?:overflow|out[- ]of[- ]bounds|use[- ]after[- ]free|memory\s+corruption|heap|stack|\buaf\b|\boob\b|double\s+free|type\s+confusion|integer|buffer|pointer|race\s+condition|toctou)\b/i;
const EV_CODE_EXEC_RE =
  /\b(?:code\s+execution|execute\s+(?:arbitrary\s+)?(?:code|commands?)|command\s+injection|\brce\b|shell|backdoor|authentication\s+bypass|arbitrary\s+file|escape|gain\s+access\s+to\s+the\s+host|privilege\s+escalation|escalation\s+of\s+privileges|deserializ|overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|memory\s+corruption|upload|injection)\b/i;
const EV_CONTAINER_CONTEXT =
  /\b(?:container|runc|docker|kubernetes|cri-o|namespace|kernel|nf_tables|oci|toolkit)\b/i;
const EV_UNRELATED_TO_SQL =
  /\b(?:buffer\s+overflow|heap\s+overflow|stack\s+overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|cross[- ]site\s+scripting|\bxss\b|path\s+traversal|directory\s+traversal|command\s+injection|os\s+command|deserializ|xml\s+external\s+entity|\bxxe\b|\bssrf\b|toctou|improper\s+authorization)\b/i;
const EV_STRICTLY_NON_RCE =
  /\b(?:cross[- ]site\s+scripting|\bxss\b|open\s+redirect|password\s+reset|denial\s+of\s+service|information\s+disclosure|sensitive\s+information)\b/i;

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

function extractAttributedProductTokens(phrase: string): string[] {
  const rawWords = phrase.replace(/[^A-Za-z0-9._-]+/g, ' ').trim().split(/\s+/).filter((w) => w.length >= 2);
  const out: string[] = [];
  for (const w of rawWords) {
    const low = w.toLowerCase();
    if (NON_PRODUCT_LEADING_WORDS.has(low) || /^cve/.test(low) || /^\d+$/.test(low)) continue;
    if (/[A-Z]/.test(w) || /[_-]/.test(w) || LOWERCASE_SOFTWARE_NAMES.has(low)) out.push(low);
  }
  return out;
}

function buildEvidenceProductTokens(ev: ResolvedEvidenceItem): Set<string> {
  const tokens = new Set<string>();
  const sources = [ev.vendor ?? '', ev.component ?? '', ev.title, ev.excerpt, ...(ev.nvdCpeProducts ?? [])];
  for (const s of sources) {
    for (const tok of s.toLowerCase().replace(/[^a-z0-9._-]+/g, ' ').trim().split(/[\s:_-]+/)) {
      if (tok.length >= 2 && tok !== 'cve' && !/^\d+$/.test(tok)) tokens.add(tok);
    }
    for (const raw of s.toLowerCase().split(/\s+/)) {
      const clean = raw.replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, '');
      if (clean.length >= 2) tokens.add(clean);
    }
  }
  return tokens;
}

function checkDynamicCpeProductAlignment(clauseText: string, ev: ResolvedEvidenceItem): string | null {
  const escapedId = ev.id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const evidenceTokens = buildEvidenceProductTokens(ev);
  if (evidenceTokens.size === 0) return null;

  const candidatePhrases: string[] = [];
  const beforeRe = new RegExp(
    `(?:^|[.,;:]\\s+|\\b(?:in|via|affecting|targeting|on|exploiting|through|the|a|an)\\s+)([A-Za-z][A-Za-z0-9._-]*(?:\\s+[A-Za-z0-9][A-Za-z0-9._/-]*){0,6})\\s+(?:\\()?${escapedId}`,
    'g',
  );
  for (const m of clauseText.matchAll(beforeRe)) if (m[1]) candidatePhrases.push(m[1]);

  const afterRe = new RegExp(
    `${escapedId}(?:\\))?(?:\\s*,\\s*(?:an?\\s+|the\\s+)?(?:[a-z-]+\\s+){0,3}(?:vulnerability|flaw|bug|issue|defect|rce|bypass|escape|overflow|injection|traversal)\\s+in|\\s+(?:in|affecting|affects|impacting|impacts))\\s+(?:the\\s+)?([A-Za-z][A-Za-z0-9._-]*(?:\\s+[A-Za-z0-9][A-Za-z0-9._/-]*){0,3})`,
    'gi',
  );
  for (const m of clauseText.matchAll(afterRe)) if (m[1]) candidatePhrases.push(m[1]);

  for (const phrase of candidatePhrases) {
    const prodTokens = extractAttributedProductTokens(phrase);
    if (prodTokens.length === 0) continue;
    const matched = prodTokens.filter((t) => evidenceTokens.has(t));
    const distinctiveUnmatched = prodTokens.filter((t) => !evidenceTokens.has(t) && !GENERIC_PRODUCT_QUALIFIERS.has(t));
    const cpeSummary =
      ev.nvdCpeProducts && ev.nvdCpeProducts.length > 0 ? ev.nvdCpeProducts.slice(0, 3).join(', ') : ev.component ?? ev.title;

    if (matched.length === 0 && distinctiveUnmatched.length > 0) {
      return `Dynamic NVD/CPE product mismatch: claim attributes ${ev.id} to "${phrase.trim()}", contradicting live component/CPE [${cpeSummary}].`;
    }
    if (matched.length === 1 && matched[0] === (ev.vendor ?? '').toLowerCase() && distinctiveUnmatched.length >= 1) {
      return `Dynamic NVD/CPE sub-product mismatch: claim attributes ${ev.id} to "${phrase.trim()}" (${distinctiveUnmatched.join(', ')}), contradicting live component/CPE [${cpeSummary}].`;
    }
  }
  return null;
}

function hasPositiveMatch(text: string, re: RegExp): boolean {
  re.lastIndex = 0;
  for (const m of text.matchAll(re)) {
    if (m.index !== undefined && !isPredicateNegated(text, m.index)) return true;
  }
  return false;
}

function hasNegatedMatch(text: string, re: RegExp): boolean {
  re.lastIndex = 0;
  for (const m of text.matchAll(re)) {
    if (m.index !== undefined && isPredicateNegated(text, m.index)) return true;
  }
  return false;
}

function checkMechanismClassConsistency(clauseText: string, ev: ResolvedEvidenceItem): string | null {
  const evText = `${ev.title} ${ev.excerpt}`;
  if (hasPositiveMatch(clauseText, SQLI_CLAIM) && !EV_SQL_RE.test(evText) && EV_UNRELATED_TO_SQL.test(evText)) {
    return `Mechanism class mismatch: claim asserts SQL injection for ${ev.id}, contradicting verified vulnerability class in upstream description.`;
  }
  if (hasPositiveMatch(clauseText, XSS_CLAIM) && !EV_XSS_RE.test(evText) && (EV_MEM_RE.test(evText) || EV_SQL_RE.test(evText) || /\bcommand\s+injection\b/i.test(evText))) {
    return `Mechanism class mismatch: claim asserts XSS for ${ev.id}, contradicting verified vulnerability class in upstream description.`;
  }
  if (hasPositiveMatch(clauseText, MEM_CORRUPT_CLAIM) && !EV_MEM_RE.test(evText) && (EV_SQL_RE.test(evText) || EV_XSS_RE.test(evText) || /\b(?:incorrect\s+authorization|missing\s+authentication|path\s+traversal|xxe|ssrf)\b/i.test(evText))) {
    return `Mechanism class mismatch: claim asserts memory corruption for ${ev.id}, contradicting verified non-memory vulnerability class.`;
  }
  if (hasPositiveMatch(clauseText, RCE_CLAIM) && !EV_CODE_EXEC_RE.test(evText) && EV_STRICTLY_NON_RCE.test(evText)) {
    return `Mechanism class mismatch: claim asserts RCE/arbitrary code execution for ${ev.id}, whereas upstream evidence documents a non-RCE class.`;
  }
  return null;
}

/**
 * V13 Per-clause deterministic bidirectional 6-axis CVSS 3.x/4.0 (AV, PR, UI, C, I, A),
 * dynamic CPE product alignment, and vulnerability mechanism-class verification using
 * unified clause-scoped grammatical negation parity.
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

      const mechMismatch = checkMechanismClassConsistency(clause.text, ev);
      if (mechMismatch) return mechMismatch;

      const cvss = parseCvss31Vector(ev.cvssVector);
      if (cvss) {
        // 1. AV (Attack Vector)
        if ((cvss.attackVector === 'L' || cvss.attackVector === 'P') && hasPositiveMatch(clause.text, REMOTE_NETWORK_PRED)) {
          const allowChained = isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.attackVector === 'N');
          if (!allowChained) {
            return `CVSS Attack Vector mismatch: ${ev.id} has vector ${ev.cvssVector} (AV:${cvss.attackVector}, Local/Physical), contradicting claimed remote/network exploitation.`;
          }
        }
        if (cvss.attackVector === 'N' && hasPositiveMatch(clause.text, PHYSICAL_ONLY_PRED)) {
          return `CVSS Attack Vector mismatch: ${ev.id} has vector ${ev.cvssVector} (AV:N, Network), contradicting claimed physical-console access requirement.`;
        }

        // 2. PR (Privileges Required) — bidirectional with root/admin vs general-auth precision
        if (cvss.privilegesRequired === 'H' || cvss.privilegesRequired === 'L') {
          let claimsUnauth = hasPositiveMatch(clause.text, UNAUTH_ADJECTIVE_PRED);
          if (!claimsUnauth) {
            AUTH_NOUN_PRED.lastIndex = 0;
            for (const m of clause.text.matchAll(AUTH_NOUN_PRED)) {
              if (m.index !== undefined && isPredicateNegated(clause.text, m.index)) {
                // On PR:L, denying root/admin privileges is CONSISTENT (PR:L requires only low non-root privileges!)
                if (cvss.privilegesRequired === 'L' && ADMIN_AUTH_QUALIFIER.test(m[0])) continue;
                claimsUnauth = true;
                break;
              }
            }
          }
          if (claimsUnauth) {
            const allowChained = isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.privilegesRequired === 'N');
            if (!allowChained) {
              return `CVSS Privileges mismatch: ${ev.id} has vector ${ev.cvssVector} (PR:${cvss.privilegesRequired}, privileges/auth required), contradicting claimed unauthenticated exploitation.`;
            }
          }
        }

        // 3. UI (User Interaction) — bidirectional: [POS] zero-click OR [NEG] user interaction on UI:R -> REJECT!
        if (cvss.userInteraction === 'R') {
          if (hasPositiveMatch(clause.text, ZERO_CLICK_PRED) || hasNegatedMatch(clause.text, USER_INTERACTION_PRED)) {
            return `CVSS User Interaction mismatch: ${ev.id} has vector ${ev.cvssVector} (UI:R, user interaction required), contradicting claimed zero-click / no-interaction exploitation.`;
          }
        }

        // 4. C (Confidentiality)
        if (cvss.confidentiality === 'N' && hasPositiveMatch(clause.text, CONFIDENTIALITY_PRED)) {
          const allowChained = isChainedMultiCve && cveItems.some((o) => {
            const c = parseCvss31Vector(o.cvssVector)?.confidentiality;
            return c === 'H' || c === 'L';
          });
          if (!allowChained) {
            return `CVSS Confidentiality mismatch: ${ev.id} has vector ${ev.cvssVector} (C:N, Confidentiality: None), refuting claimed exfiltration/information disclosure.`;
          }
        }

        // 5. I (Integrity)
        if (cvss.integrity === 'N' && hasPositiveMatch(clause.text, INTEGRITY_PRED)) {
          const allowChained = isChainedMultiCve && cveItems.some((o) => {
            const i = parseCvss31Vector(o.cvssVector)?.integrity;
            return i === 'H' || i === 'L';
          });
          if (!allowChained) {
            return `CVSS Integrity mismatch: ${ev.id} has vector ${ev.cvssVector} (I:N, Integrity: None), refuting claimed code execution or memory/file/firmware modification.`;
          }
        }

        // 6. A (Availability)
        if (cvss.availability === 'N' && hasPositiveMatch(clause.text, AVAILABILITY_PRED)) {
          return `CVSS Availability mismatch: ${ev.id} has vector ${ev.cvssVector} (A:N, Availability: None), refuting claimed denial of service/crash.`;
        }
      }

      if (hasPositiveMatch(clause.text, CONTAINER_ESCAPE_PRED)) {
        const combined = cveItems
          .map((c) => `${c.component ?? ''} ${c.excerpt} ${(c.nvdCpeProducts ?? []).join(' ')}`)
          .join(' ');
        if (!EV_CONTAINER_CONTEXT.test(combined)) {
          return `Mechanism mismatch: cited CVE (${ev.id}) description and CPEs do not involve container runtime isolation or kernel container escape.`;
        }
      }
    }
  }

  return null;
}
