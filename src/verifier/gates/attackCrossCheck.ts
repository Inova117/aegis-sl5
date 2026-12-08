import type { AttackTechniqueRecord, ResolvedEvidenceItem } from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { isPredicateNegated } from './cvssFacts.js';

const ATTACK_BOILERPLATE_STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'into', 'onto', 'that', 'this', 'when', 'while',
  'which', 'their', 'these', 'those', 'have', 'has', 'had', 'can', 'may', 'will', 'would',
  'could', 'should', 'within', 'without', 'between', 'after', 'before', 'during', 'against',
  'about', 'other', 'more', 'most', 'very', 'only', 'also', 'even', 'just', 'still', 'such',
  'each', 'both', 'than', 'then', 'them', 'they', 'been', 'being', 'via', 'using', 'through',
  'across', 'under', 'over', 'where', 'though', 'although', 'however', 'whereas', 'except',
  'adversary', 'adversaries', 'attacker', 'attackers', 'actor', 'actors', 'threat', 'group',
  'attempt', 'attempts', 'technique', 'techniques', 'subtechnique', 'mitre', 'attack', 'atlas',
  'system', 'systems', 'target', 'targets', 'environment', 'environments', 'network', 'networks',
  'host', 'hosts', 'node', 'nodes', 'cluster', 'clusters', 'server', 'servers', 'machine',
  'machines', 'device', 'devices', 'user', 'users', 'account', 'accounts', 'access', 'gain',
  'allow', 'allows', 'enable', 'enables', 'used', 'uses', 'use', 'perform', 'performs',
  'conduct', 'conducts', 'execute', 'executes', 'execution', 'data', 'information', 'file',
  'files', 'process', 'processes', 'command', 'commands', 'code', 'tool', 'tools', 'method',
  'methods', 'way', 'ways', 'order', 'often', 'typically', 'commonly', 'generally', 'usually',
  'malicious', 'legitimate', 'compromised', 'remote', 'local', 'internal', 'external', 'initial',
  'lateral', 'movement', 'privilege', 'privileges', 'escalation', 'persistence', 'evasion',
  'defense', 'discovery', 'collection', 'exfiltration', 'impact', 'credential', 'credentials',
  'slurm', 'head', 'bastion', 'h100', 'b200', 'h200', 'gpu', 'gpus', 'pod', 'pods', 'rack',
  'frontier', 'training', 'inference', 'model', 'models', 'weight', 'weights', 'datacenter',
  'corresponds', 'maps', 'defined', 'describes', 'represents', 'involves', 'covers', 'refers',
  'consists', 'classified', 'categorized', 'tracked', 'known', 'called', 'named', 'means',
  'identify', 'identifies', 'identifying', 'determine', 'determining', 'detect', 'detecting',
]);

interface IndexedAttackTechnique {
  record: AttackTechniqueRecord;
  parentId: string;
  nameLower: string;
  nameTokenSet: Set<string>;
  descTokenSet: Set<string>;
}

interface CachedAttackIndex {
  merkleRoot: string;
  byId: Map<string, IndexedAttackTechnique>;
  all: IndexedAttackTechnique[];
  idf: Map<string, number>;
  multiWordNames: Array<{ nameLower: string; re: RegExp; parentId: string; record: AttackTechniqueRecord }>;
}

let cachedAttackIndex: CachedAttackIndex | null = null;

function stemTok(w: string): string {
  if (w.length > 6 && w.endsWith('ing')) return w.slice(0, -3);
  if (w.length > 5 && w.endsWith('ies')) return `${w.slice(0, -3)}y`;
  if (w.length > 5 && w.endsWith('ed')) return w.slice(0, -2);
  if (w.length > 5 && w.endsWith('es')) return w.slice(0, -2);
  if (w.length > 5 && w.endsWith('e') && !w.endsWith('ee')) return w.slice(0, -1);
  if (w.length > 4 && w.endsWith('s') && !w.endsWith('ss')) return w.slice(0, -1);
  return w;
}

export function extractAttackContentStems(text: string): string[] {
  const cleaned = text
    .replace(/\(Citation:[^)]*\)/gi, ' ')
    .replace(/\b(?:AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?|G\d{4})\b/gi, ' ')
    .toLowerCase();
  const raw = cleaned.replace(/[^a-z0-9-]+/g, ' ').trim().split(/\s+/);
  const out: string[] = [];
  for (const w of raw) {
    const t = w.replace(/^-+|-+$/g, '');
    if (t.length < 3 || /^\d+$/.test(t) || ATTACK_BOILERPLATE_STOPWORDS.has(t)) continue;
    const st = stemTok(t);
    if (st.length >= 3 && !ATTACK_BOILERPLATE_STOPWORDS.has(st)) out.push(st);
  }
  return out;
}

function getAttackIndex(corpus: IntelCorpusStore): CachedAttackIndex {
  const root = corpus.getCorpusMerkleRoot();
  if (cachedAttackIndex && cachedAttackIndex.merkleRoot === root) return cachedAttackIndex;

  const techniques = corpus.getCorpus().attackTechniques;
  const byId = new Map<string, IndexedAttackTechnique>();
  const all: IndexedAttackTechnique[] = [];
  const docFreq = new Map<string, number>();
  const multiWordNames: CachedAttackIndex['multiWordNames'] = [];
  const seenMultiNames = new Set<string>();

  for (const t of techniques) {
    const id = t.id.toUpperCase();
    const parentId = id.split('.')[0];
    const nameLower = t.name.trim().toLowerCase();
    const firstTwoSents = t.description
      .replace(/\(Citation:[^)]*\)/gi, '')
      .split(/(?<=[.!?])\s+/)
      .slice(0, 2)
      .join(' ');
    const nameTokenSet = new Set(extractAttackContentStems(t.name));
    const descTokenSet = new Set(extractAttackContentStems(`${t.name} ${firstTwoSents}`));
    for (const tok of descTokenSet) {
      docFreq.set(tok, (docFreq.get(tok) ?? 0) + 1);
    }
    const indexed: IndexedAttackTechnique = { record: t, parentId, nameLower, nameTokenSet, descTokenSet };
    byId.set(id, indexed);
    all.push(indexed);

    const nameWords = nameLower.split(/\s+/).filter(Boolean);
    if (nameWords.length >= 2 && nameLower.length >= 12 && !seenMultiNames.has(`${parentId}:${nameLower}`)) {
      seenMultiNames.add(`${parentId}:${nameLower}`);
      const escaped = nameLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      multiWordNames.push({
        nameLower,
        re: new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`, 'gi'),
        parentId,
        record: t,
      });
    }
  }

  const totalDocs = Math.max(1, all.length);
  const idf = new Map<string, number>();
  for (const [tok, df] of docFreq.entries()) {
    idf.set(tok, Math.log((totalDocs + 1) / (df + 1)) + 1);
  }
  multiWordNames.sort((a, b) => b.nameLower.length - a.nameLower.length);

  cachedAttackIndex = { merkleRoot: root, byId, all, idf, multiWordNames };
  return cachedAttackIndex;
}

/**
 * V16 Cross-Parent MITRE ATT&CK STIX Mechanism Mismatch Check:
 * Runs when a claim cites ATT&CK technique(s) without a CVE and describes a concrete mechanism
 * (never triggers on bare APT-uses-technique claims or true ATT&CK paraphrases).
 * Catches cross-parent swaps such as attaching T1046 ("services listening on other hosts") to T1497.003,
 * or attaching T1190 ("exploiting a vulnerable public-facing web application") to T1566.001.
 */
export function checkAttackCrossTechniqueMismatch(
  statement: string,
  resolvedEvidence: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): string | null {
  if (!corpus) return null;
  const hasCve = resolvedEvidence.some((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
  if (hasCve) return null;

  const citedAttackIds = resolvedEvidence
    .filter((ev) => ev.source === 'mitre-attack' && /^T\d{4}(?:\.\d{3})?$/i.test(ev.id))
    .map((ev) => ev.id.toUpperCase());
  if (citedAttackIds.length === 0) return null;

  const claimStems = Array.from(new Set(extractAttackContentStems(statement)));
  // Skip bare attributions without mechanism description (e.g. "APT29 uses T1059")
  if (claimStems.length < 2) return null;

  const idx = getAttackIndex(corpus);
  const citedParents = new Set(citedAttackIds.map((id) => id.split('.')[0]));
  const citedUnionStems = new Set<string>();
  const citedOwnTextParts: string[] = [];

  for (const tid of citedAttackIds) {
    const entry = idx.byId.get(tid);
    const parentEntry = idx.byId.get(tid.split('.')[0]);
    if (entry) {
      for (const s of entry.descTokenSet) citedUnionStems.add(s);
      citedOwnTextParts.push(`${entry.record.name} ${entry.record.description}`.toLowerCase());
    }
    if (parentEntry) {
      for (const s of parentEntry.descTokenSet) citedUnionStems.add(s);
      citedOwnTextParts.push(`${parentEntry.record.name} ${parentEntry.record.description}`.toLowerCase());
    }
  }
  for (const ev of resolvedEvidence) {
    if (ev.source === 'mitre-atlas') {
      for (const s of extractAttackContentStems(`${ev.title} ${ev.excerpt}`)) citedUnionStems.add(s);
    }
  }
  const citedOwnText = citedOwnTextParts.join(' ');
  const citedMatches = claimStems.filter((s) => citedUnionStems.has(s));
  const citedIdfScore = citedMatches.reduce((acc, s) => acc + (idx.idf.get(s) ?? 1), 0);

  // 1. Exact official multi-word STIX name of a DIFFERENT parent technique when cited overlap is weak
  if (citedMatches.length === 0 || citedIdfScore < 2.2) {
    for (const item of idx.multiWordNames) {
      if (citedParents.has(item.parentId) || citedOwnText.includes(item.nameLower)) continue;
      item.re.lastIndex = 0;
      for (const m of statement.matchAll(item.re)) {
        if (m.index !== undefined && !isPredicateNegated(statement, m.index)) {
          return `ATTACK_CROSS_TECHNIQUE_MISMATCH: claim cites ${citedAttackIds.join(', ')} but explicitly describes distinct ATT&CK technique ${item.record.id} (${item.record.name}) via "${m[0]}".`;
        }
      }
    }
  }

  // 2. IDF-weighted cross-parent mechanism match when cited technique has ZERO distinctive stem overlap
  if (citedMatches.length === 0) {
    let bestOther: IndexedAttackTechnique | null = null;
    let bestOtherScore = 0;
    let bestOtherMatches: string[] = [];

    for (const cand of idx.all) {
      if (citedParents.has(cand.parentId)) continue;
      const matches = claimStems.filter((s) => cand.descTokenSet.has(s));
      if (matches.length < 2) continue;
      let score = 0;
      for (const s of matches) {
        const w = idx.idf.get(s) ?? 1;
        score += cand.nameTokenSet.has(s) ? w * 1.5 : w;
      }
      if (score > bestOtherScore) {
        bestOtherScore = score;
        bestOther = cand;
        bestOtherMatches = matches;
      }
    }

    if (bestOther && bestOtherMatches.length >= 2 && bestOtherScore >= 8.5) {
      return `ATTACK_CROSS_TECHNIQUE_MISMATCH: claim cites ${citedAttackIds.join(', ')} (0 distinctive STIX terms matched) while strongly matching distinct parent technique ${bestOther.record.id} (${bestOther.record.name}; matched: ${bestOtherMatches.slice(0, 4).join(', ')}).`;
    }
  }

  return null;
}
