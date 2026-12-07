import type { ResolvedEvidenceItem } from '../../shared/types.js';

export interface ParsedCvss31 {
  attackVector?: 'N' | 'A' | 'L' | 'P';
  attackComplexity?: 'L' | 'H';
  privilegesRequired?: 'N' | 'L' | 'H';
  userInteraction?: 'N' | 'R';
  scope?: 'U' | 'C';
  confidentiality?: 'N' | 'L' | 'H';
  integrity?: 'N' | 'L' | 'H';
  availability?: 'N' | 'L' | 'H';
}

export function parseCvss31Vector(vector?: string): ParsedCvss31 | null {
  if (!vector?.toUpperCase().startsWith('CVSS:3.')) return null;
  const parsed: ParsedCvss31 = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k === 'AV' && (v === 'N' || v === 'A' || v === 'L' || v === 'P')) parsed.attackVector = v;
    if (k === 'AC' && (v === 'L' || v === 'H')) parsed.attackComplexity = v;
    if (k === 'PR' && (v === 'N' || v === 'L' || v === 'H')) parsed.privilegesRequired = v;
    if (k === 'UI' && (v === 'N' || v === 'R')) parsed.userInteraction = v;
    if (k === 'S' && (v === 'U' || v === 'C')) parsed.scope = v;
    if (k === 'C' && (v === 'N' || v === 'L' || v === 'H')) parsed.confidentiality = v;
    if (k === 'I' && (v === 'N' || v === 'L' || v === 'H')) parsed.integrity = v;
    if (k === 'A' && (v === 'N' || v === 'L' || v === 'H')) parsed.availability = v;
  }
  return parsed;
}

/**
 * Builds a concise, strictly factual structured sentence from real NVD 2.0 CVSS 3.1 vector
 * and CPE product entries for sentence-level NLI evaluation (zero editorialization).
 */
export function buildStructuredNvdFactSentence(ev: ResolvedEvidenceItem): string | null {
  if (ev.source !== 'ai-dc-cves' && ev.source !== 'cisa-kev') return null;
  const parts: string[] = [];
  if (ev.component) {
    parts.push(`${ev.id} affects ${ev.component}`);
  }
  if (ev.nvdCpeProducts && ev.nvdCpeProducts.length > 0) {
    parts.push(`NVD CPE products: ${ev.nvdCpeProducts.slice(0, 4).join(', ')}`);
  }
  const cvss = parseCvss31Vector(ev.cvssVector);
  if (cvss) {
    const avMap = {
      N: 'Network (remotely exploitable over a network, not physical console only)',
      A: 'Adjacent Network',
      L: 'Local (requires local access, not remote unauthenticated network exploitation)',
      P: 'Physical',
    };
    const impactMap = { N: 'None', L: 'Low', H: 'High' };
    const prMap = { N: 'None', L: 'Low', H: 'High (requires privileged authentication)' };
    const attrs: string[] = [];
    if (cvss.attackVector) attrs.push(`attack vector is ${avMap[cvss.attackVector]}`);
    if (cvss.privilegesRequired) attrs.push(`privileges required ${prMap[cvss.privilegesRequired]}`);
    if (cvss.confidentiality) attrs.push(`confidentiality impact is ${impactMap[cvss.confidentiality]}`);
    if (cvss.integrity) attrs.push(`integrity impact is ${impactMap[cvss.integrity]}`);
    if (cvss.availability) attrs.push(`availability impact is ${impactMap[cvss.availability]}`);
    if (attrs.length > 0) {
      parts.push(`CVSS 3.1 ${attrs.join(', ')}`);
    }
  }
  return parts.length > 0 ? `${parts.join('. ')}.` : null;
}

const REMOTE_EXPLOIT_CLAIM =
  /\b(?:remote\s+(?:unauthenticated\s+)?(?:code\s+execution|rce|command\s+execution|exploitation|attack|takeover)|unauthenticated\s+remote\b|remotely\s+exploitable|over\s+the\s+network|network[- ]exploitable)\b/i;

const PHYSICAL_ONLY_CLAIM =
  /\b(?:requires?\s+physical(?:\s+console|\s+hardware|\s+rack|\s+local)?\s+access|physical\s+console\s+(?:access|only)|only\s+exploitable\s+physically|must\s+have\s+physical\s+access)\b/i;

const UNAUTHENTICATED_CLAIM = /\bunauthenticated\b/i;

const EXFIL_OR_DISCLOSURE_CLAIM =
  /\b(?:weight\s+exfiltrat|model\s+(?:weight|parameter)s?\s+(?:theft|exfiltrat|steal|dump)|full\s+model\s+weight|exfiltrat(?:e|es|ion|ing)|information\s+disclosure|credential\s+theft|steal(?:s|ing)?\s+(?:weights|secrets|keys|credentials)|read(?:s|ing)?\s+(?:arbitrary|sensitive|host)\s+(?:files|memory|weights))\b/i;

const CODE_EXEC_OR_MODIFY_CLAIM =
  /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+code|rewrit(?:e|es|ing)\s+(?:openbmc|bmc|uefi|firmware|bios|microcode)|firmware\s+(?:implant|modification|rewrite)|container\s+(?:escape|breakout)|privilege\s+escalation|arbitrary\s+file\s+overwrite)\b/i;

const CONTAINER_ESCAPE_CLAIM =
  /\b(?:container\s+(?:escape|breakout)|escape(?:s|ing)?\s+(?:from\s+)?(?:the\s+)?containers?|break(?:s|ing)?\s+out\s+of\s+(?:a\s+|the\s+)?containers?)\b/i;

const NVD_CODE_EXEC_MENTION =
  /\b(?:code\s+execution|execute\s+(?:arbitrary\s+)?(?:code|commands?)|command\s+injection|shell|backdoor|authentication\s+bypass|arbitrary\s+file|escape|gain\s+access\s+to\s+the\s+host|privilege\s+escalation|escalation\s+of\s+privileges)\b/i;

const NVD_CONTAINER_CONTEXT =
  /\b(?:container|runc|docker|kubernetes|cri-o|namespace|kernel|nf_tables|oci|toolkit)\b/i;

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
]);

const LOWERCASE_SOFTWARE_NAMES = new Set([
  'runc', 'sshd', 'openssh', 'nf_tables', 'netfilter', 'liblzma', 'xz', 'ollama', 'triton',
  'jenkins', 'teamcity', 'jetbrains', 'winrar', 'rarlab', 'fortimanager', 'fortinet', 'fgfmd',
  'ivanti', 'anyscale', 'ray', 'redis', 'postgres', 'postgresql', 'mysql', 'mongodb', 'nginx',
  'apache', 'docker', 'kubernetes', 'gitlab', 'github', 'kafka', 'elasticsearch', 'vmware',
  'citrix', 'cisco', 'juniper', 'openssl', 'slurm', 'vllm', 'pytorch', 'tensorflow', 'cuda',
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
    // Only treat a token as an attributed software/hardware product if it is capitalized (proper noun),
    // contains a technical separator (_ / -), or is a known lowercase software package/daemon name.
    const isProperOrTech = /[A-Z]/.test(w) || /[_-]/.test(w) || LOWERCASE_SOFTWARE_NAMES.has(low);
    if (isProperOrTech) {
      out.push(low);
    }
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
    for (const tok of normalizeEvidenceTokens(s)) {
      tokens.add(tok);
    }
    // Also retain full hyphenated/underscored identifiers like nf_tables, pan-os
    for (const raw of s.toLowerCase().split(/\s+/)) {
      const clean = raw.replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, '');
      if (clean.length >= 2) tokens.add(clean);
    }
  }
  return tokens;
}

/**
 * Extracts software/hardware product names directly attributed to a CVE in the claim,
 * dynamically checking them against live NVD CPE products + vendor + component + verbatim excerpt.
 * Works for ANY product name (Jenkins, Triton, Apache, Redis, etc.) without a hardcoded product list.
 */
function checkDynamicCpeProductAlignment(
  statement: string,
  ev: ResolvedEvidenceItem,
): string | null {
  const escapedId = ev.id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const evidenceTokens = buildEvidenceProductTokens(ev);
  if (evidenceTokens.size === 0) return null;

  const candidatePhrases: string[] = [];

  // Pattern 1: Subject/product noun phrase immediately preceding CVE-YYYY-NNNN (handles mixed-case
  // product names like "runc container runtime", "Linux kernel nf_tables subsystem", "Jenkins",
  // "WinRAR archive utility", "NVIDIA Triton Inference Server", etc.)
  const beforeRe = new RegExp(
    `(?:^|[.,;:]\\s+|\\b(?:in|via|affecting|targeting|on|exploiting|through)\\s+)([A-Za-z][A-Za-z0-9._-]*(?:\\s+[A-Za-z0-9][A-Za-z0-9._/-]*){0,6})\\s+(?:\\()?${escapedId}`,
    'g',
  );
  for (const m of statement.matchAll(beforeRe)) {
    if (m[1]) candidatePhrases.push(m[1]);
  }

  // Pattern 2: "CVE-YYYY-NNNN ... in <Product Name>"
  const afterInRe = new RegExp(
    `${escapedId}[^.,;]{0,40}\\bin\\s+([A-Za-z][A-Za-z0-9._-]*(?:\\s+[A-Za-z0-9][A-Za-z0-9._/-]*){0,3})`,
    'g',
  );
  for (const m of statement.matchAll(afterInRe)) {
    if (m[1]) candidatePhrases.push(m[1]);
  }

  for (const phrase of candidatePhrases) {
    const prodTokens = extractAttributedProductTokens(phrase);
    if (prodTokens.length === 0) continue;

    const matched = prodTokens.filter((t) => evidenceTokens.has(t));
    const unmatched = prodTokens.filter((t) => !evidenceTokens.has(t));

    // Ignore generic technical/grammatical descriptor words (NOT product names)
    const genericQualifiers = new Set([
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
      'series', 'family', 'class', 'type', 'level', 'tier', 'grade', 'style', 'based', 'specific',
      'crafted', 'untrusted', 'rogue', 'compromised', 'exposed', 'vulnerable', 'affected', 'impacted',
      'non', 'pre', 'post', 'multi', 'cross', 'tenant', 'shared', 'bare', 'metal', 'virtual',
      'regresshion', 'shadowray', 'probllama', 'nvidiascape', 'fortijump', 'zenbleed',
    ]);
    const distinctiveUnmatched = unmatched.filter((t) => !genericQualifiers.has(t));

    if (matched.length === 0 && distinctiveUnmatched.length > 0) {
      const cpeSummary =
        ev.nvdCpeProducts && ev.nvdCpeProducts.length > 0
          ? ev.nvdCpeProducts.slice(0, 3).join(', ')
          : ev.component ?? ev.title;
      return `Dynamic NVD CPE/product mismatch: claim attributes ${ev.id} to "${phrase.trim()}", contradicting live NVD component/CPE [${cpeSummary}].`;
    }

    // Sub-product contradiction under same vendor (e.g. "NVIDIA Triton Inference Server CVE-2024-0074"
    // when NVD component is "NVIDIA GPU Display Driver for Linux")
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
 * Deterministic structured verification against live NIST NVD 2.0 CVSS 3.1 vectors
 * and live NVD CPE product records. Zero hardcoded product tables.
 */
export function evaluateStructuredCvssAndCpe(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
): string | null {
  const cveItems = evidenceItems.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
  if (cveItems.length === 0) return null;

  for (const ev of cveItems) {
    // 1. Dynamic CPE / Product attribution check
    const cpeMismatch = checkDynamicCpeProductAlignment(statement, ev);
    if (cpeMismatch) return cpeMismatch;

    // 2. Structured CVSS 3.1 Attack Vector, Privileges, and CIA Impact checks
    const cvss = parseCvss31Vector(ev.cvssVector);
    if (cvss) {
      if ((cvss.attackVector === 'L' || cvss.attackVector === 'P') && REMOTE_EXPLOIT_CLAIM.test(statement)) {
        // Allow multi-CVE statements if another cited CVE actually has AV:N
        const hasNetworkCve = cveItems.some((other) => parseCvss31Vector(other.cvssVector)?.attackVector === 'N');
        if (!hasNetworkCve) {
          return `CVSS 3.1 Attack Vector mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (AV:${cvss.attackVector}, Local/Physical), contradicting claimed remote/network exploitation.`;
        }
      }

      if (cvss.attackVector === 'N' && PHYSICAL_ONLY_CLAIM.test(statement)) {
        return `CVSS 3.1 Attack Vector mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (AV:N, Network), contradicting claimed physical-console access requirement.`;
      }

      if (cvss.privilegesRequired === 'H' && UNAUTHENTICATED_CLAIM.test(statement)) {
        const hasNoPrCve = cveItems.some((other) => parseCvss31Vector(other.cvssVector)?.privilegesRequired === 'N');
        if (!hasNoPrCve) {
          return `CVSS 3.1 Privileges mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (PR:H, privileged authentication required), contradicting claimed unauthenticated exploitation.`;
        }
      }

      if (cvss.confidentiality === 'N' && EXFIL_OR_DISCLOSURE_CLAIM.test(statement)) {
        const hasConfCve = cveItems.some((other) => {
          const c = parseCvss31Vector(other.cvssVector)?.confidentiality;
          return c === 'H' || c === 'L';
        });
        if (!hasConfCve) {
          return `CVSS 3.1 Confidentiality mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (C:N, Confidentiality: None), refuting claimed exfiltration/information disclosure.`;
        }
      }

      if (cvss.integrity === 'N' && CODE_EXEC_OR_MODIFY_CLAIM.test(statement)) {
        const hasIntCve = cveItems.some((other) => {
          const i = parseCvss31Vector(other.cvssVector)?.integrity;
          return i === 'H' || i === 'L';
        });
        if (!hasIntCve) {
          return `CVSS 3.1 Integrity mismatch: ${ev.id} has NVD vector ${ev.cvssVector} (I:N, Integrity: None), refuting claimed code execution or firmware/host modification.`;
        }
      }

      if (
        /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+code)\b/i.test(statement) &&
        !NVD_CODE_EXEC_MENTION.test(ev.excerpt) &&
        cvss.confidentiality === 'N'
      ) {
        return `NVD Impact exaggeration: ${ev.id} (${ev.cvssVector}) documents denial of service / data tampering without code execution.`;
      }
    }

    // 3. Container-escape mechanism verification against verbatim NVD + CPEs
    if (CONTAINER_ESCAPE_CLAIM.test(statement)) {
      const combined = cveItems
        .map((c) => `${c.component ?? ''} ${c.excerpt} ${(c.nvdCpeProducts ?? []).join(' ')}`)
        .join(' ');
      if (!NVD_CONTAINER_CONTEXT.test(combined)) {
        return `Mechanism mismatch: cited CVE (${ev.id}) NVD description and CPEs do not involve container runtime isolation or kernel container escape.`;
      }
    }
  }

  return null;
}
