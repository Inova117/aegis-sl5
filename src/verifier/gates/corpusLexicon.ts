import type { AptGroupRecord, ResolvedEvidenceItem } from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { isPredicateNegated } from './cvssFacts.js';

const EXCLUDED_VENDOR_PRODUCT_TOKENS = new Set([
  'researchers', 'researcher', 'vendors', 'vendor', 'attackers', 'attacker', 'adversaries',
  'adversary', 'attempts', 'attempt', 'analysts', 'analyst', 'advisories', 'advisory',
  'security', 'systems', 'system', 'default', 'network', 'networks', 'server', 'servers',
  'service', 'services', 'client', 'clients', 'windows', 'linux', 'macos', 'android', 'ios',
  'ubuntu', 'debian', 'unix', 'posix', 'glibc', 'kubernetes', 'docker', 'slurm', 'lustre',
  'gpfs', 'container', 'containers', 'kernel', 'driver', 'drivers', 'firmware', 'hardware',
  'software', 'multiple', 'products', 'product', 'enterprise', 'cloud', 'gateway', 'router',
  'switch', 'controller', 'conductor', 'manager', 'console', 'portal', 'proxy', 'firewall',
  'backup', 'recovery', 'mail', 'email', 'edge', 'core', 'express', 'standard', 'studio',
  'suite', 'workspace', 'connect', 'secure', 'access', 'control', 'update', 'tools',
  'toolkit', 'utility', 'runtime', 'engine', 'platform', 'framework', 'library', 'plugin',
  'extension', 'module', 'agent', 'daemon', 'host', 'node', 'cluster', 'datacenter',
  'model', 'models', 'weights', 'checkpoint', 'training', 'inference', 'memory', 'buffer',
  'stack', 'heap', 'file', 'files', 'path', 'code', 'command', 'shell', 'script', 'data',
  'database', 'storage', 'archive', 'tarball', 'image', 'images', 'device', 'devices',
  'endpoint', 'appliance', 'series', 'family', 'version', 'release', 'build', 'open',
  'source', 'project', 'foundation', 'corp', 'corporation', 'technologies', 'technology',
  'solutions', 'group', 'team', 'labs', 'global', 'digital', 'smart', 'session', 'broad',
  'works', 'craft', 'array', 'quest', 'chrome', 'firefox', 'safari', 'python', 'java',
  'node', 'ruby', 'perl', 'bash', 'curl', 'html', 'json', 'nvidia', 'cuda', 'github',
  'actions', 'reviewdog', 'progress', 'active', 'directory', 'remote', 'local', 'web',
  'communication', 'video', 'telepresence', 'load', 'balancer', 'application', 'delivery',
  'central', 'unified', 'management', 'monitor', 'monitoring', 'analytics', 'search',
  'identity', 'policy', 'mobile', 'desktop', 'virtual', 'infrastructure', 'automation',
  'integration', 'portal', 'cloud', 'hybrid', 'modern', 'next', 'generation', 'advanced',
  'endpoint', 'protection', 'response', 'detection', 'intelligence', 'operations', 'center',
  'replication', 'recovery', 'orchestration', 'scheduler', 'dashboard', 'serving', 'engine',
  'plugin', 'component', 'components', 'interface', 'protocol', 'handler', 'processor',
  'processors', 'connector', 'bridge', 'adapter', 'broker', 'collector', 'forwarder',
  'scanner', 'crawler', 'parser', 'compiler', 'interpreter', 'debugger', 'profiler',
  'loader', 'installer', 'updater', 'launcher', 'viewer', 'editor', 'player', 'reader',
  'writer', 'printer', 'driver', 'firmware', 'microcode', 'bootloader', 'hypervisor',
  'os', 'cpu', 'gpu', 'nic', 'bmc', 'uefi', 'bios', 'ssh', 'rdp', 'vpn', 'dns', 'http',
  'https', 'tls', 'ssl', 'api', 'cli', 'sdk', 'cms', 'adc', 'esg', 'vcs', 'git', 'ray',
  'arm', 'amd', 'sql', 'xss', 'rce', 'dos', 'cve', 'kev', 'nvd', 'cisa', 'nist', 'mitre',
  'rand', 'erlang', 'apple', 'google', 'microsoft', 'oracle', 'action', 'adaptive',
  'architecture', 'basic', 'bottom', 'builder', 'business', 'camera', 'chromium', 'comfort',
  'common', 'communications', 'community', 'configuration', 'connection', 'critical',
  'crowd', 'defense', 'design', 'desk', 'development', 'director', 'dome', 'edition',
  'editions', 'expandable', 'expedition', 'extendable', 'extended', 'flange', 'flight',
  'fusion', 'gateways', 'help', 'history', 'hygienic', 'innovation', 'installation',
  'intercom', 'license', 'licensing', 'life', 'line', 'live', 'long', 'message', 'mission',
  'modem', 'neurons', 'neutral', 'organization', 'pack', 'page', 'passive', 'pixel',
  'presence', 'recording', 'round', 'routers', 'sentry', 'small', 'some', 'stand',
  'subsystem', 'support', 'telco', 'telecommunications', 'thermal', 'threat', 'traffic',
  'tube', 'unit', 'unity', 'workstation', 'redhat', 'centos', 'rhel', 'inc.',
]);

const STANDARD_ENTERPRISE_PRODUCTS: string[] = [
  'veritas netbackup', 'veritas', 'netbackup', 'palo alto networks', 'palo alto', 'pan-os',
  'panorama', 'globalprotect', 'fortinet', 'fortios', 'fortimanager', 'fortigate',
  'fortiweb', 'fortiproxy', 'fortisiem', 'fortianalyzer', 'ivanti connect secure',
  'ivanti policy secure', 'ivanti', 'pulse secure', 'citrix netscaler', 'netscaler',
  'citrix', 'vmware esxi', 'vmware vcenter', 'vmware aria', 'vmware', 'esxi', 'vcenter',
  'cisco ios xe', 'cisco asa', 'cisco ftd', 'cisco ise', 'cisco broadworks',
  'cisco expressway', 'cisco', 'juniper junos', 'juniper', 'junos', 'solarwinds orion',
  'solarwinds serv-u', 'solarwinds', 'veeam backup', 'veeam', 'commvault', 'acronis',
  'barracuda', 'atlassian confluence', 'atlassian jira', 'atlassian', 'confluence', 'jira',
  'jetbrains teamcity', 'jetbrains', 'teamcity', 'jenkins', 'gitlab', 'github enterprise',
  'apache http server', 'apache tomcat', 'apache struts', 'apache log4j', 'tomcat',
  'struts', 'log4j', 'nginx', 'openssh', 'openssl', 'redis', 'postgresql', 'postgres',
  'mysql', 'mongodb', 'elasticsearch', 'kafka', 'splunk', 'microsoft exchange',
  'microsoft sharepoint', 'microsoft iis', 'microsoft office', 'microsoft outlook',
  'microsoft sql server', 'sharepoint', 'oracle weblogic', 'oracle database',
  'oracle fusion', 'weblogic', 'sap netweaver', 'netweaver', 'zimbra', 'moveit transfer',
  'moveit', 'goanywhere', 'crushftp', 'cleo harmony', 'sonicwall', 'check point',
  'f5 big-ip', 'big-ip', 'zyxel', 'draytek', 'mikrotik', 'ubiquiti', 'hikvision', 'dahua',
  'qlik sense', 'grafana', 'hashicorp vault', 'wordpress', 'drupal', 'joomla', 'typo3',
  'strapi', 'metabase', 'mlflow', 'ollama', 'vllm', 'langflow', 'triton inference server',
  'nvidia container toolkit', 'winrar', 'rarlab', 'runc', 'liblzma', 'xz utils', 'qualcomm',
  'broadcom', 'sangoma', 'freepbx', 'nakivo', 'omnissa', 'manageengine', 'servicenow',
  'okta', 'cyberark', 'beyondtrust', 'crowdstrike', 'sentinelone', 'sophos', 'trend micro',
  'symantec', 'trellix', 'watchguard', 'pfsense', 'supermicro', 'asus', 'adobe coldfusion',
  'coldfusion', 'google chrome', 'google cloud', 'google workspace', 'mozilla firefox',
  'apple safari', 'apple webkit', 'webkit', 'microsoft edge',
  'anyscale ray', 'anyscale', 'gpustack', 'openbmc', 'screenconnect', 'connectwise',
  'teamviewer', 'anydesk', 'kaseya', 'telerik', 'whatsup gold', 'cpanel', 'plesk',
  'litespeed', 'joomshaper', 'joomlack', 'tanstack', 'aquasecurity', 'berriai',
];

/** Parent vendor terms that are satisfied when an evidence item documents any of their known child products. */
const PARENT_VENDOR_CHILD_PREFIXES: Record<string, string[]> = {
  fortinet: ['fortios', 'fortimanager', 'fortigate', 'fortiweb', 'fortiproxy', 'fortisiem', 'fortianalyzer'],
  'palo alto': ['palo alto', 'pan-os', 'globalprotect', 'panorama'],
  'palo alto networks': ['palo alto', 'pan-os', 'globalprotect', 'panorama'],
  broadcom: ['broadcom', 'vmware', 'vcenter', 'esxi', 'symantec'],
  vmware: ['vmware', 'broadcom', 'omnissa', 'vcenter', 'esxi', 'horizon'],
  omnissa: ['omnissa', 'vmware', 'horizon', 'workspace one'],
  hpe: ['hpe', 'hewlett packard', 'juniper', 'aruba'],
  juniper: ['juniper', 'junos', 'session smart'],
  rarlab: ['rarlab', 'winrar'],
  winrar: ['winrar', 'rarlab'],
  tukaani: ['tukaani', 'liblzma', 'xz'],
  anyscale: ['anyscale', 'ray-project', 'ray jobs', 'ray dashboard'],
  ivanti: ['ivanti', 'pulse secure', 'connect secure', 'policy secure'],
  citrix: ['citrix', 'netscaler'],
  atlassian: ['atlassian', 'confluence', 'jira', 'bitbucket', 'bamboo'],
  jetbrains: ['jetbrains', 'teamcity'],
  veritas: ['veritas', 'netbackup'],
  solarwinds: ['solarwinds', 'serv-u', 'orion'],
  sangoma: ['sangoma', 'freepbx'],
  acronis: ['acronis', 'cpanel', 'plesk'],
  apache: ['apache', 'tomcat', 'struts', 'log4j', 'httpd'],
  openssh: ['openssh', 'sshd'],
  'openssh sshd': ['openssh', 'sshd'],
};

const OS_AND_HW_CONTEXT_STRIP =
  /\b(?:on|for|under)\s+(?:microsoft\s+windows|apple\s+(?:macos|ios)|google\s+android|red\s+hat\s+enterprise\s+linux|canonical\s+ubuntu|nvidia\s+(?:h100|h200|b200|a100|gb200|dgx|gpu\w*))\b/gi;

const AMBIGUOUS_SINGLE_WORD_APT_NAMES = new Set([
  'silicon', 'chromium', 'play', 'equation', 'silence', 'tick', 'bitter', 'patchwork',
  'axiom', 'karma', 'mirage', 'monsoon', 'snake', 'cleaver', 'chimera', 'cicada', 'mantis',
  'mercury', 'rancor', 'reaper', 'strider', 'inception', 'leviathan', 'cobalt', 'lead',
  'nickel', 'gold', 'iron', 'silver', 'platinum', 'zinc', 'phosphorus', 'potassium',
  'radium', 'barium', 'gallium', 'thallium', 'gadolinium', 'neodymium', 'americium',
  'plutonium', 'polonium', 'promethium', 'rubidium', 'zirconium', 'holmium', 'curium',
  'bismuth', 'actinium', 'dubnium', 'electrum', 'hexane', 'manganese', 'rtm', 'gref',
  'taal', 'pirpi', 'webmasters', 'group', 'team', 'admin', 'dragon', 'panda', 'bear',
  'storm', 'spider', 'kitten', 'typhoon', 'sleet', 'blizzard', 'sandstorm', 'comment',
  'ajax', 'threat', 'operation',
]);

const CANONICAL_APT_INDUSTRY_ALIASES: Array<{ alias: string; stixId: string }> = [
  { alias: 'midnight blizzard', stixId: 'G0016' },
  { alias: 'cozy bear', stixId: 'G0016' },
  { alias: 'fancy bear', stixId: 'G0007' },
  { alias: 'forest blizzard', stixId: 'G0007' },
  { alias: 'seashell blizzard', stixId: 'G0034' },
  { alias: 'emerald sleet', stixId: 'G0094' },
  { alias: 'diamond sleet', stixId: 'G0032' },
];

interface CachedCorpusLexicons {
  merkleRoot: string;
  vendorProductTerms: string[];
  vendorProductRegexes: Array<{ term: string; re: RegExp }>;
  aptEntries: Array<{ phrase: string; re: RegExp; apt: AptGroupRecord }>;
}

let cachedLexicons: CachedCorpusLexicons | null = null;

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function makeBoundaryRegex(phrase: string): RegExp {
  return new RegExp(`(?<![a-z0-9])${escapeRegExp(phrase)}(?![a-z0-9])`, 'gi');
}

function addCorpusProductCandidates(raw: string | undefined, target: Set<string>, allowSingleWord = true): void {
  if (!raw) return;
  const cleaned = raw
    .replace(/\([^)]*\)/g, ' ')
    .replace(/\band\b/gi, ',')
    .toLowerCase();

  for (const segment of cleaned.split(/[,;/|]/)) {
    const phrase = segment.replace(/[^a-z0-9._-]+/g, ' ').replace(/\s+/g, ' ').trim();
    if (!phrase || phrase.length < 4 || !/[a-z]{3}/.test(phrase)) continue;
    const words = phrase.split(' ').filter((w) => w.length >= 2);
    if (words.length === 1) {
      const w = words[0];
      if (allowSingleWord && w.length >= 4 && !EXCLUDED_VENDOR_PRODUCT_TOKENS.has(w) && !/^\d+$/.test(w) && !/^cve/.test(w)) {
        target.add(w);
      }
    } else if (words.length >= 2 && words.length <= 4) {
      const meaningful = words.filter((w) => !EXCLUDED_VENDOR_PRODUCT_TOKENS.has(w) && /[a-z]{3}/.test(w));
      if (meaningful.length >= 1) {
        target.add(phrase);
      }
    }
  }
}

function getLexicons(corpus?: IntelCorpusStore): CachedCorpusLexicons {
  const root = corpus ? corpus.getCorpusMerkleRoot() : 'static-fallback';
  if (cachedLexicons && cachedLexicons.merkleRoot === root) {
    return cachedLexicons;
  }

  const vpSet = new Set<string>(STANDARD_ENTERPRISE_PRODUCTS);
  if (corpus) {
    const data = corpus.getCorpus();
    for (const k of data.cisaKevs) {
      addCorpusProductCandidates(k.vendorProject, vpSet, true);
      addCorpusProductCandidates(k.product, vpSet, true);
      for (const ap of k.affectedProducts ?? []) addCorpusProductCandidates(ap, vpSet, false);
      for (const cpe of k.nvdCpeProducts ?? []) {
        addCorpusProductCandidates(cpe.replace(/:/g, ' ').replace(/_/g, ' '), vpSet, false);
      }
    }
    for (const c of data.aiDcCves) {
      addCorpusProductCandidates(c.vendor, vpSet, true);
      addCorpusProductCandidates(c.component, vpSet, false);
      for (const cpe of c.nvdCpeProducts ?? []) {
        addCorpusProductCandidates(cpe.replace(/:/g, ' ').replace(/_/g, ' '), vpSet, false);
      }
    }
  }

  // Sort longest multi-word phrases first so specific product swaps match before parent vendor names
  const vendorProductTerms = Array.from(vpSet).sort((a, b) => b.length - a.length);
  const vendorProductRegexes = vendorProductTerms.map((term) => ({ term, re: makeBoundaryRegex(term) }));

  const aptEntries: CachedCorpusLexicons['aptEntries'] = [];
  if (corpus) {
    const seen = new Set<string>();
    const aptById = new Map(corpus.getCorpus().aptGroups.map((g) => [g.id.toUpperCase(), g]));
    const registerAptPhrase = (raw: string, apt: AptGroupRecord): void => {
      const phrase = raw.trim().toLowerCase().replace(/\s+/g, ' ');
      if (!phrase || phrase.length < 4) return;
      const key = `${phrase}|${apt.id}`;
      if (seen.has(key)) return;
      const words = phrase.split(' ');
      if (words.length === 1) {
        const coded = /^(?:apt[\s-]?\d+|apt-[a-z]-\d+|unc\d+|fin\d+|ta\d+|g\d{4}|tag-\d+|tg-\d+|storm-\d+|uac-\d+|dev-\d+|temp\.\w+)$/i.test(phrase);
        if (!coded && (phrase.length < 5 || AMBIGUOUS_SINGLE_WORD_APT_NAMES.has(phrase))) return;
      }
      seen.add(key);
      aptEntries.push({ phrase, re: makeBoundaryRegex(phrase), apt });
    };

    for (const apt of corpus.getCorpus().aptGroups) {
      registerAptPhrase(apt.id, apt);
      for (const candidate of [apt.name, ...apt.aliases]) {
        registerAptPhrase(candidate, apt);
        const groupStem = candidate.trim().match(/^([A-Za-z0-9_-]{6,})\s+(?:Group|Team)$/i);
        if (groupStem?.[1]) registerAptPhrase(groupStem[1], apt);
      }
    }
    for (const { alias, stixId } of CANONICAL_APT_INDUSTRY_ALIASES) {
      const apt = aptById.get(stixId);
      if (apt) registerAptPhrase(alias, apt);
    }
    aptEntries.sort((a, b) => b.phrase.length - a.phrase.length);
  }

  cachedLexicons = { merkleRoot: root, vendorProductTerms, vendorProductRegexes, aptEntries };
  return cachedLexicons;
}

function buildCombinedEvidenceCorpusText(cveItems: ResolvedEvidenceItem[]): string {
  const raw = cveItems
    .map((ev) =>
      [ev.vendor ?? '', ev.component ?? '', ev.title, ev.excerpt, ...(ev.nvdCpeProducts ?? [])].join(' '),
    )
    .join(' ')
    .toLowerCase();
  return `${raw} ${raw.replace(/[_:]/g, ' ')}`;
}

function evidenceSupportsTerm(term: string, evTextLower: string): boolean {
  if (evTextLower.includes(term)) return true;
  const parentAliases = PARENT_VENDOR_CHILD_PREFIXES[term];
  if (parentAliases?.some((a) => evTextLower.includes(a))) return true;
  // Multi-word phrase check: e.g. "cisco ios xe" matched if all meaningful words appear in evidence
  const parts = term.split(/\s+/).filter((p) => p.length >= 2);
  if (parts.length >= 2 && parts.every((p) => evTextLower.includes(p))) return true;
  return false;
}

const DOWNSTREAM_INTERACTION_PREFIX =
  /\b(?:intercept(?:s|ed|ing)?|interfer(?:e|es|ed|ing)\s+with|link(?:s|ed|ing)?\s+(?:against|to|into)|communicating\s+with|behind|alongside|pivoting\s+(?:to|into))\s+(?:the\s+)?$/i;

function clauseExplicitlyNamesOwnProduct(clauseLower: string, cveItems: ResolvedEvidenceItem[]): boolean {
  for (const ev of cveItems) {
    const vendorLower = (ev.vendor ?? '').toLowerCase();
    const productSources = [ev.component ?? '', ...(ev.nvdCpeProducts ?? [])];
    for (const src of productSources) {
      for (const tok of src.toLowerCase().replace(/[:_]/g, ' ').split(/\s+/)) {
        if (tok.length >= 4 && tok !== vendorLower && !EXCLUDED_VENDOR_PRODUCT_TOKENS.has(tok) && clauseLower.includes(tok)) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * V14 Corpus-Derived Vendor/Product Alignment Check:
 * Scans the entire bound clause case-insensitively against the live vendor/product lexicon
 * derived from all 260 KEVs + 16 AI-DC CVEs + enterprise catalog (NEVER grabs arbitrary
 * capitalized words like "Researchers" or "Attempts"). Gated by `!isPredicateNegated`.
 */
export function findVendorProductMismatchInClause(
  clauseText: string,
  cveItems: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): string | null {
  if (cveItems.length === 0) return null;
  const { vendorProductRegexes } = getLexicons(corpus);
  const evTextLower = buildCombinedEvidenceCorpusText(cveItems);
  const sanitizedClause = clauseText.replace(OS_AND_HW_CONTEXT_STRIP, ' ');
  const sanitizedLower = sanitizedClause.toLowerCase();
  const namesOwnProduct = clauseExplicitlyNamesOwnProduct(sanitizedLower, cveItems);

  for (const { term, re } of vendorProductRegexes) {
    re.lastIndex = 0;
    for (const m of sanitizedClause.matchAll(re)) {
      if (m.index === undefined) continue;
      if (isPredicateNegated(sanitizedClause, m.index)) continue;
      if (evidenceSupportsTerm(term, evTextLower)) break;
      if (namesOwnProduct) {
        const before = sanitizedClause.slice(Math.max(0, m.index - 40), m.index);
        const after = sanitizedClause.slice(m.index + m[0].length, m.index + m[0].length + 20);
        if (DOWNSTREAM_INTERACTION_PREFIX.test(before) && !/^\s*\(?cve-\d{4}-/i.test(after)) {
          continue;
        }
      }

      const evIds = cveItems.map((e) => e.id).join(', ');
      const primary = cveItems[0];
      const cpeSummary =
        primary.nvdCpeProducts && primary.nvdCpeProducts.length > 0
          ? primary.nvdCpeProducts.slice(0, 3).join(', ')
          : primary.component ?? primary.title;
      return `CPE_VENDOR_PRODUCT_MISMATCH: claim attributes ${evIds} to "${m[0]}", contradicting live corpus vendor/product [${cpeSummary}].`;
    }
  }
  return null;
}

/**
 * V14 Dynamic STIX APT / Intrusion-Set Detector:
 * Detects any of the 178 live MITRE ATT&CK STIX intrusion sets (by G-ID, name, or alias)
 * mentioned affirmatively in claim prose, even when G#### is omitted from `citedIds`.
 */
export function findMentionedAptGroups(statement: string, corpus?: IntelCorpusStore): AptGroupRecord[] {
  if (!corpus) return [];
  const { aptEntries } = getLexicons(corpus);
  const found = new Map<string, AptGroupRecord>();

  for (const { re, apt } of aptEntries) {
    if (found.has(apt.id)) continue;
    re.lastIndex = 0;
    for (const m of statement.matchAll(re)) {
      if (m.index === undefined) continue;
      if (isPredicateNegated(statement, m.index)) continue;
      found.set(apt.id, apt);
      break;
    }
  }
  return Array.from(found.values());
}
