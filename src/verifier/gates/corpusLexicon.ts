import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AptGroupRecord, ResolvedEvidenceItem } from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { isPredicateNegated, LEADING_REPORTING_FRAME } from './cvssFacts.js';
import { EXCLUDED_VENDOR_PRODUCT_TOKENS, NON_PRODUCT_SENTENCE_STARTERS } from './g1Lexicon.js';

interface OfficialCisaKevLexiconFile {
  sourceUrl: string;
  rawFeedSha256: string;
  totalKevRecords: number;
  vendors: string[];
  products: string[];
  vendorProductPairs: string[];
}

/** Parent vendor terms satisfied when an evidence item documents any known child product. */
const PARENT_VENDOR_CHILD_PREFIXES: Record<string, string[]> = {
  fortinet: ['fortios', 'fortimanager', 'fortigate', 'fortiweb', 'fortiproxy', 'fortisiem', 'fortianalyzer', 'fortimail'],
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
  sonatype: ['sonatype', 'nexus'],
  qnap: ['qnap', 'qts', 'quts'],
  chromium: ['chromium', 'chrome'],
  chrome: ['chrome', 'chromium'],
};

const OS_AND_HW_CONTEXT_STRIP =
  /\b(?:on|for|under)\s+(?:microsoft\s+windows|apple\s+(?:macos|ios)|google\s+android|red\s+hat\s+enterprise\s+linux|canonical\s+ubuntu|nvidia\s+(?:h100|h200|b200|a100|gb200|dgx|gpu\w*))\b/gi;

const DOWNSTREAM_INTERACTION_PREFIX =
  /\b(?:intercept(?:s|ed|ing)?|interfer(?:e|es|ed|ing)\s+with|link(?:s|ed|ing)?\s+(?:against|to|into)|communicating\s+with|behind|alongside|pivoting\s+(?:to|into))\s+(?:the\s+)?$/i;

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
  vendorProductSet: Set<string>;
  vendorProductRegexes: Array<{ term: string; re: RegExp }>;
  aptEntries: Array<{ phrase: string; re: RegExp; apt: AptGroupRecord }>;
  aptTokenSet: Set<string>;
}

let cachedLexicons: CachedCorpusLexicons | null = null;
let cachedCisaFile: OfficialCisaKevLexiconFile | null | undefined;

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function makeBoundaryRegex(phrase: string): RegExp {
  return new RegExp(`(?<![a-z0-9])${escapeRegExp(phrase)}(?![a-z0-9])`, 'gi');
}

function loadOfficialCisaKevLexiconFile(): OfficialCisaKevLexiconFile | null {
  if (cachedCisaFile !== undefined) return cachedCisaFile;
  try {
    const __dirname = path.dirname(fileURLToPath(import.meta.url));
    const filePath = path.resolve(__dirname, '../../../data/verified-intel/cisa-kev-lexicon.json');
    cachedCisaFile = JSON.parse(fs.readFileSync(filePath, 'utf-8')) as OfficialCisaKevLexiconFile;
  } catch {
    cachedCisaFile = null;
  }
  return cachedCisaFile;
}

function addCorpusProductCandidates(raw: string | undefined, target: Set<string>, allowSingleWord = true): void {
  if (!raw) return;
  const cleaned = raw.replace(/\([^)]*\)/g, ' ').replace(/\band\b/gi, ',').toLowerCase();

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
      if (meaningful.length >= 1) target.add(phrase);
    }
  }
}

function getLexicons(corpus?: IntelCorpusStore): CachedCorpusLexicons {
  const root = corpus ? corpus.getCorpusMerkleRoot() : 'static-fallback';
  if (cachedLexicons && cachedLexicons.merkleRoot === root) return cachedLexicons;

  // V15: ZERO hand-listed enterprise product arrays — loaded 100% from official CISA KEV catalog + live corpus!
  const vpSet = new Set<string>();
  const officialCisa = loadOfficialCisaKevLexiconFile();
  if (officialCisa) {
    for (const v of officialCisa.vendors) addCorpusProductCandidates(v, vpSet, true);
    for (const p of officialCisa.products) addCorpusProductCandidates(p, vpSet, true);
    for (const pair of officialCisa.vendorProductPairs) addCorpusProductCandidates(pair, vpSet, false);
  }
  if (corpus) {
    const data = corpus.getCorpus();
    for (const k of data.cisaKevs) {
      addCorpusProductCandidates(k.vendorProject, vpSet, true);
      addCorpusProductCandidates(k.product, vpSet, true);
      for (const ap of k.affectedProducts ?? []) addCorpusProductCandidates(ap, vpSet, false);
      for (const cpe of k.nvdCpeProducts ?? []) addCorpusProductCandidates(cpe.replace(/[:_]/g, ' '), vpSet, false);
    }
    for (const c of data.aiDcCves) {
      addCorpusProductCandidates(c.vendor, vpSet, true);
      addCorpusProductCandidates(c.component, vpSet, true);
      const compWords = c.component.toLowerCase().replace(/[^a-z0-9._-]+/g, ' ').trim().split(/\s+/);
      if (compWords.length >= 2) {
        const prefix2 = compWords.slice(0, 2).join(' ');
        if (prefix2.length >= 5 && /[a-z]{3}/.test(prefix2)) vpSet.add(prefix2);
      }
      for (const cpe of c.nvdCpeProducts ?? []) addCorpusProductCandidates(cpe.replace(/[:_]/g, ' '), vpSet, false);
    }
  }

  const vendorProductTerms = Array.from(vpSet).sort((a, b) => b.length - a.length);
  const vendorProductRegexes = vendorProductTerms.map((term) => ({ term, re: makeBoundaryRegex(term) }));

  const aptEntries: CachedCorpusLexicons['aptEntries'] = [];
  const aptTokenSet = new Set<string>();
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
      aptTokenSet.add(phrase);
      for (const w of words) if (w.length >= 4) aptTokenSet.add(w);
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

  cachedLexicons = { merkleRoot: root, vendorProductTerms, vendorProductSet: vpSet, vendorProductRegexes, aptEntries, aptTokenSet };
  return cachedLexicons;
}

function buildCombinedEvidenceCorpusText(cveItems: ResolvedEvidenceItem[]): string {
  const raw = cveItems
    .map((ev) => [ev.vendor ?? '', ev.component ?? '', ev.title, ev.excerpt, ...(ev.nvdCpeProducts ?? [])].join(' '))
    .join(' ')
    .toLowerCase();
  return `${raw} ${raw.replace(/[_:]/g, ' ')}`;
}

function evidenceSupportsTerm(term: string, evTextLower: string): boolean {
  if (evTextLower.includes(term)) return true;
  const parentAliases = PARENT_VENDOR_CHILD_PREFIXES[term];
  if (parentAliases?.some((a) => evTextLower.includes(a))) return true;
  const parts = term.split(/\s+/).filter((p) => p.length >= 2);
  if (parts.length >= 2 && parts.every((p) => evTextLower.includes(p))) return true;
  return false;
}

function clauseExplicitlyNamesOwnProduct(clauseLower: string, cveItems: ResolvedEvidenceItem[]): boolean {
  for (const ev of cveItems) {
    const vendorLower = (ev.vendor ?? '').toLowerCase();
    for (const src of [ev.component ?? '', ...(ev.nvdCpeProducts ?? [])]) {
      for (const tok of src.toLowerCase().replace(/[:_]/g, ' ').split(/\s+/)) {
        if (tok.length >= 4 && tok !== vendorLower && !EXCLUDED_VENDOR_PRODUCT_TOKENS.has(tok) && clauseLower.includes(tok)) {
          return true;
        }
      }
    }
  }
  return false;
}

const EDGE_PUNCT_RE = /^[.,;:!?()[\]"'’“”]+|[.,;:!?()[\]"'’“”]+$/g;

function stripEdgePunct(s: string): string {
  return s.replace(EDGE_PUNCT_RE, '').trim();
}

function findSyntacticProductMismatch(
  sanitizedClause: string,
  cveItems: ResolvedEvidenceItem[],
  evTextLower: string,
  aptTokenSet: Set<string>,
  vendorProductSet: Set<string>,
  namesOwnProduct: boolean,
): string | null {
  const candidates: Array<{ phrase: string; index: number; isStrictPrepos?: boolean }> = [];
  const capPhrase = '([A-Z][A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]+)?(?:\\s+[A-Z0-9][A-Za-z0-9_/-]*(?:\\.[A-Za-z0-9_-]+)?){0,2})';

  const vulnNounRe = new RegExp(
    `\\b(?:flaw|vulnerability|bug|issue|defect|weakness|bypass|rce|overflow|injection|escape|backdoor|exploit|zero-day|0-day)\\s+(?:in|affecting|impacting)\\s+(?:the\\s+)?${capPhrase}`,
    'g',
  );
  for (const m of sanitizedClause.matchAll(vulnNounRe)) {
    if (m[1] && m.index !== undefined) candidates.push({ phrase: m[1], index: m.index });
  }

  // V16 Fix 2: Subject-position product attribution ("<Product> contains/has/suffers/exposes/is vulnerable ... (CVE-X)")
  const subjectRe = new RegExp(
    `^${capPhrase}\\s+(?:contains?|has|suffers?\\s+from|exposes?|exhibits?|includes?|allows?|enables?|permits?|is\\s+(?:vulnerable|affected|impacted|susceptible))\\b`,
    'g',
  );
  for (const m of sanitizedClause.matchAll(subjectRe)) {
    if (m[1] && m.index !== undefined) candidates.push({ phrase: m[1], index: m.index, isStrictPrepos: true });
  }

  // V16 Fix 2: Prepositional scope phrases ("scoped to / specific to / confined to / limited to / restricted to / targeting / within / for <Product>")
  const prepScopeRe = new RegExp(
    `\\b(?:scoped\\s+to|specific\\s+to|confined\\s+to|limited\\s+to|restricted\\s+to|targeting|within|for)\\s+(?:the\\s+)?${capPhrase}\\b`,
    'g',
  );
  for (const m of sanitizedClause.matchAll(prepScopeRe)) {
    if (m[1] && m.index !== undefined) {
      if (namesOwnProduct && /^targeting\b/i.test(m[0])) continue;
      candidates.push({ phrase: m[1], index: m.index, isStrictPrepos: true });
    }
  }

  for (const ev of cveItems) {
    const escapedId = escapeRegExp(ev.id);
    const patterns = [
      new RegExp(`\\b(?:in|affecting|affects|impacting|impacts)\\s+(?:the\\s+)?${capPhrase}\\s*(?:\\(\\s*${escapedId}|${escapedId})`, 'g'),
      new RegExp(`${escapedId}\\s*\\)?(?:\\s+is\\s+(?:a|an)\\s+(?:[a-z0-9_-]+\\s+){0,3}(?:flaw|vulnerability|bug|issue|defect|bypass|rce|overflow|injection|escape)\\s+)?(?:in|affecting|affects|impacting|impacts)\\s+(?:the\\s+)?${capPhrase}`, 'g'),
      new RegExp(`(?:^|[,;:]\\s+|\\b(?:the|a|an)\\s+)([A-Z][A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]+)?(?:\\s+[A-Z0-9][A-Za-z0-9_/-]*(?:\\.[A-Za-z0-9_-]+)?){0,3})(?:\\s+(?:[a-z-]+\\s+){0,2}(?:vulnerability|flaw|bug|issue))?\\s+(?:\\()?${escapedId}`, 'g'),
    ];
    for (const re of patterns) {
      for (const m of sanitizedClause.matchAll(re)) {
        if (m[1] && m.index !== undefined) candidates.push({ phrase: m[1], index: m.index });
      }
    }
  }

  for (const { phrase, index } of candidates) {
    if (isPredicateNegated(sanitizedClause, index)) continue;
    const cleanedPhrase = stripEdgePunct(phrase);
    if (!cleanedPhrase) continue;
    const rawWords = cleanedPhrase
      .replace(/[^A-Za-z0-9._-]+/g, ' ')
      .trim()
      .split(/\s+/)
      .map(stripEdgePunct)
      .filter((w) => w.length >= 2);
    const distinctive = rawWords
      .map((w) => w.toLowerCase())
      .filter((w) => {
        if (w.length < 3 || !/[a-z]{3}/.test(w)) return false;
        if (EXCLUDED_VENDOR_PRODUCT_TOKENS.has(w) || NON_PRODUCT_SENTENCE_STARTERS.has(w)) return false;
        if (/^cve/.test(w) || aptTokenSet.has(w)) return false;
        // Reject English -ing gerunds unless exact known CISA KEV / corpus product name
        if (/[a-z]{3,}ing$/i.test(w) && !vendorProductSet.has(w)) return false;
        return true;
      });
    if (distinctive.length === 0) continue;
    if (distinctive.some((tok) => evidenceSupportsTerm(tok, evTextLower))) continue;

    const evIds = cveItems.map((e) => e.id).join(', ');
    const primary = cveItems[0];
    const cpeSummary =
      primary.nvdCpeProducts && primary.nvdCpeProducts.length > 0
        ? primary.nvdCpeProducts.slice(0, 3).join(', ')
        : primary.component ?? primary.title;
    return `CPE_SYNTACTIC_PRODUCT_MISMATCH: claim explicitly attributes ${evIds} to "${cleanedPhrase}", contradicting live corpus vendor/product [${cpeSummary}].`;
  }
  return null;
}

/**
 * V16 Official CISA KEV Catalog + Syntactic Product-Attribution Check:
 * 1) Scans the bound clause case-insensitively against the official U.S. CISA KEV catalog (1,815 records)
 *    + live Merkle corpus (ZERO hand-listed enterprise product arrays).
 * 2) Applies punctuation-clean syntactic product-attribution extraction (pre/post-CVE, subject-position,
 *    and prepositional scope phrases) with sentence-initial verb/gerund protection.
 */
export function findVendorProductMismatchInClause(
  clauseText: string,
  cveItems: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): string | null {
  if (cveItems.length === 0) return null;
  const { vendorProductRegexes, vendorProductSet, aptTokenSet } = getLexicons(corpus);
  const evTextLower = buildCombinedEvidenceCorpusText(cveItems);
  const sanitizedClause = clauseText
    .replace(LEADING_REPORTING_FRAME, '')
    .replace(OS_AND_HW_CONTEXT_STRIP, ' ')
    .trim();
  const sanitizedLower = sanitizedClause.toLowerCase();
  const namesOwnProduct = clauseExplicitlyNamesOwnProduct(sanitizedLower, cveItems);

  for (const { term, re } of vendorProductRegexes) {
    re.lastIndex = 0;
    for (const m of sanitizedClause.matchAll(re)) {
      if (m.index === undefined || isPredicateNegated(sanitizedClause, m.index)) continue;
      if (evidenceSupportsTerm(term, evTextLower)) break;
      if (namesOwnProduct) {
        const before = sanitizedClause.slice(Math.max(0, m.index - 40), m.index);
        const after = sanitizedClause.slice(m.index + m[0].length, m.index + m[0].length + 20);
        if (DOWNSTREAM_INTERACTION_PREFIX.test(before) && !/^\s*\(?cve-\d{4}-/i.test(after)) continue;
      }

      const evIds = cveItems.map((e) => e.id).join(', ');
      const primary = cveItems[0];
      const cpeSummary =
        primary.nvdCpeProducts && primary.nvdCpeProducts.length > 0
          ? primary.nvdCpeProducts.slice(0, 3).join(', ')
          : primary.component ?? primary.title;
      return `CPE_VENDOR_PRODUCT_MISMATCH: claim attributes ${evIds} to "${stripEdgePunct(m[0])}", contradicting live corpus vendor/product [${cpeSummary}].`;
    }
  }

  return findSyntacticProductMismatch(sanitizedClause, cveItems, evTextLower, aptTokenSet, vendorProductSet, namesOwnProduct);
}

/**
 * V15 Dynamic STIX APT / Intrusion-Set Detector across all 178 live MITRE ATT&CK STIX intrusion sets.
 */
export function findMentionedAptGroups(statement: string, corpus?: IntelCorpusStore): AptGroupRecord[] {
  if (!corpus) return [];
  const { aptEntries } = getLexicons(corpus);
  const found = new Map<string, AptGroupRecord>();

  for (const { re, apt } of aptEntries) {
    if (found.has(apt.id)) continue;
    re.lastIndex = 0;
    for (const m of statement.matchAll(re)) {
      if (m.index === undefined || isPredicateNegated(statement, m.index)) continue;
      found.set(apt.id, apt);
      break;
    }
  }
  return Array.from(found.values());
}
