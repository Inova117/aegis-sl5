import type { AtomicClaimInput, ResolvedEvidenceItem } from '../../shared/types.js';
import { BoundedLruCache } from '../../shared/lruCache.js';
import { sha256Hex } from '../crypto.js';
import {
  buildStructuredNvdFactSentences,
  decomposeClaimIntoBoundClauses,
  LEADING_REPORTING_FRAME,
} from './cvssFacts.js';

export interface LocalNliScore {
  modelId: string;
  contradiction: number;
  entailment: number;
  neutral: number;
  passageContradiction: number;
  passageEntailment: number;
  maxSentenceContradiction: number;
  maxSentenceEntailment: number;
  sentencesEvaluated: number;
  clausesEvaluated: number;
  isTechniqueOnly: boolean;
  failedClause?: string;
  failedClauseEntailment?: number;
  failedClauseContradiction?: number;
  unentailedReason?: 'BELOW_FLOOR' | 'LEAN_CONTRA';
  verdict: 'CONTRADICTION' | 'UNENTAILED' | 'ENTAILMENT' | 'NEUTRAL';
  latencyMs: number;
}

export const DEFAULT_LOCAL_NLI_MODEL = 'Xenova/DeBERTa-v3-base-mnli-fever-anli';
export const NLI_CONTRADICTION_THRESHOLD = 0.6;
/** Empirically selected on disjoint n=80 dev calibration split (max F1 subject to FPR <= 5.0%). */
export const NLI_UNENTAILED_ENTAILMENT_FLOOR = 0.12;
export const NLI_LEAN_CONTRA_ENTAILMENT_CEILING = 0.26;
/** Max words per premise window so (premise, hypothesis) fits within DeBERTa's 512-token budget. */
const MAX_PREMISE_CHUNK_WORDS = 240;
const NLI_SCORE_CACHE = new BoundedLruCache<string, LocalNliScore>(4096, 600_000);
const NLI_PAIR_CACHE = new BoundedLruCache<string, { contradiction: number; entailment: number; neutral: number }>(16384, 600_000);

interface LoadedNliRuntime {
  modelId: string;
  tokenizer: (
    text: string,
    options?: { text_pair?: string; padding?: boolean; truncation?: boolean; max_length?: number },
  ) => Promise<Record<string, unknown>>;
  model: ((inputs: Record<string, unknown>) => Promise<{ logits: { data: Float32Array | number[] } }>) & {
    config: { id2label: Record<string, string> };
  };
}

const runtimePromises = new Map<string, Promise<LoadedNliRuntime>>();

async function loadLocalNliRuntime(modelId = DEFAULT_LOCAL_NLI_MODEL): Promise<LoadedNliRuntime> {
  const existing = runtimePromises.get(modelId);
  if (existing) return existing;
  const promise = (async () => {
    const transformers = await import('@huggingface/transformers');
    const tokenizer = (await transformers.AutoTokenizer.from_pretrained(modelId)) as unknown as LoadedNliRuntime['tokenizer'];
    const model = (await transformers.AutoModelForSequenceClassification.from_pretrained(modelId, {
      dtype: 'q8',
    })) as unknown as LoadedNliRuntime['model'];
    return { modelId, tokenizer, model };
  })();
  runtimePromises.set(modelId, promise);
  return promise;
}

const CARVEOUT_SENTENCE_PATTERN =
  /\b(?:does\s+not\s+(?:impact|affect|apply)|not\s+(?:affected|impacted)|we\s+recommend\s+upgrading)\b/i;

const DEFENDER_VISIBILITY_STRIP =
  /\b(?:that|which)\s+(?:[a-z0-9/_-]+\s+){0,4}(?:cannot|can['’]?t|can\s+not|does\s+not|doesn['’]?t|do\s+not|did\s+not|fails?\s+to|unable\s+to|never|will\s+not)\s+(?:be\s+)?(?:observe|observed|detect|detected|see|seen|monitor|monitored|log|logged|alert|inspect|inspected|intercept|intercepted|catch|caught|spot|spotted|trace|traced|audit|audited|notice|noticed|flag|flagged|identify|identified|record|recorded|witness|witnessed)\b[^,.;]*/gi;

const DEFENDER_PASSIVE_STRIP =
  /\b(?:cannot|can['’]?t|can\s+not|is\s+not|isn['’]?t|are\s+not|will\s+not)\s+be\s+(?:observed|detected|seen|monitored|logged|inspected|caught|traced|audited)\s+by\s+(?:[a-z0-9/_-]+\s*){1,4}/gi;

const TECH_DEFINITIONAL_RE =
  /\b(?:AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?)\b(?:\s*\([^)]*\))?\s+(?:is\b|refers?\s+to\b|describes?\b|represents?\b|means?\b|involves?\b|consists?\s+of\b|covers?\b|targets?\b|performs?\b|belongs?\s+to\b|falls?\s+under\b|maps?\s+to\b|categorizes?\b|classifies?\b|encompasses?\b|denotes?\b)/i;

const TECH_CORRESPONDENCE_RE =
  /\b(?:corresponds?\s+to|maps?\s+to|is\s+(?:classified|categorized|tracked|known|cataloged)\s+(?:as|under)|falls?\s+under|is\s+the\s+technique\s+of|is\s+defined\s+as|defined\s+as|described\s+by)\s+(?:mitre\s+)?(?:att&ck\s+)?(?:technique\s+)?(?:AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?)\b/i;

const TECH_SUBJECT_ACTION_RE =
  /^(?:(?:mitre\s+)?(?:att&ck|atlas)?\s*(?:sub-)?technique\s+)?(?:AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?)\b(?:\s*\([^)]*\))?\s+(?:[a-z]+\s+){0,2}(?:dumps?|cracks?|steals?|injects?|escalates?|bypasses?|modifies?|executes?|abuses?|uses?|exploits?|captures?|extracts?|intercepts?|encrypts?|deletes?|harvests?|collects?|exfiltrates?|compromises?|reads?|writes?|overwrites?|retrieves?|obtains?|guesses?|sprays?|stuffs?|forges?|spoofs?|allows?|enables?)\b/i;

function splitCleanSentences(text: string): string[] {
  return text
    .replace(/\(Citation:[^)]*\)/gi, '')
    .split(/(?<=[.!?])\s+(?=[A-Z0-9])/)
    .map((s) => s.replace(/\s+/g, ' ').trim())
    .filter((s) => s.length >= 20);
}

function chunkTextByWords(sentences: string[], maxWords = MAX_PREMISE_CHUNK_WORDS): string[] {
  const chunks: string[] = [];
  let current: string[] = [];
  let words = 0;

  for (const sent of sentences) {
    const wCount = sent.split(/\s+/).length;
    if (current.length > 0 && words + wCount > maxWords) {
      chunks.push(current.join(' '));
      current = [sent];
      words = wCount;
    } else {
      current.push(sent);
      words += wCount;
    }
  }
  if (current.length > 0) chunks.push(current.join(' '));
  return chunks;
}

/**
 * Builds sentence-chunked verbatim evidence premises (<= 240 words per window to respect
 * DeBERTa-v3's 512-token sentence-pair budget without silent tail truncation) + exact
 * CVSS 3.x/4.0 & CPE fact sentences + official STIX technique headers.
 */
export function buildSentenceLevelPremises(evidenceItems: ResolvedEvidenceItem[]): {
  passageChunks: string[];
  verbatimDescriptionSentences: string[];
  entailmentSupportSentences: string[];
} {
  const cves = evidenceItems.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
  const concrete = evidenceItems.filter((ev) => ev.source !== 'rand-sl5');
  const chosen = cves.length > 0 ? cves.slice(0, 3) : concrete.length > 0 ? concrete.slice(0, 2) : evidenceItems.slice(0, 2);

  const passageSentences: string[] = [];
  const verbatimDescriptionSentences: string[] = [];
  const entailmentSupportSentences: string[] = [];

  for (const ev of chosen) {
    const cleanExcerpt = ev.excerpt.replace(/\(Citation:[^)]*\)/gi, '').replace(/\s+/g, ' ').trim();
    const sents = splitCleanSentences(cleanExcerpt);
    const structuredFacts = buildStructuredNvdFactSentences(ev);

    if (ev.source === 'mitre-attack' || ev.source === 'mitre-atlas') {
      const firstTwo = sents.slice(0, 2).join(' ') || cleanExcerpt;
      const officialName = ev.title.replace(/^[A-Z0-9.]+\s*[—:-]\s*/i, '').trim() || ev.title;
      const tacticTag = ev.tactics && ev.tactics.length > 0 ? `, Tactic: ${ev.tactics.join(', ')}` : '';
      const stixHeader = `${ev.id} (${officialName}${tacticTag}): ${firstTwo}`;
      passageSentences.push(stixHeader);
      verbatimDescriptionSentences.push(stixHeader);
      entailmentSupportSentences.push(`${ev.id} is ${officialName}${tacticTag}.`);
      for (const s of sents.slice(0, 3)) {
        entailmentSupportSentences.push(`${ev.id} (${officialName}${tacticTag}): ${s}`);
      }
    } else {
      const descSents: string[] = [];
      if (sents.length > 0) {
        for (const s of sents) {
          descSents.push(`${ev.id}: ${s}`);
          if (CARVEOUT_SENTENCE_PATTERN.test(s)) {
            entailmentSupportSentences.push(`${ev.id}: ${s}`);
          } else {
            verbatimDescriptionSentences.push(`${ev.id}: ${s}`);
          }
        }
      } else if (cleanExcerpt.length > 0) {
        descSents.push(`${ev.id}: ${cleanExcerpt}`);
        verbatimDescriptionSentences.push(`${ev.id}: ${cleanExcerpt}`);
      }
      // Keep verbatim description sentences together with structured facts inside the
      // 240-word budget when they fit; otherwise keep CVSS facts in entailmentSupportSentences
      // so an isolated metadata-only tail chunk never causes spurious contradiction.
      const descWords = descSents.join(' ').split(/\s+/).length;
      passageSentences.push(...descSents);
      let runningWords = descWords;
      for (const fact of structuredFacts) {
        entailmentSupportSentences.push(fact);
        const fw = fact.split(/\s+/).length;
        if (runningWords + fw <= MAX_PREMISE_CHUNK_WORDS) {
          passageSentences.push(fact);
          runningWords += fw;
        }
      }
    }
  }

  return {
    passageChunks: chunkTextByWords(passageSentences, MAX_PREMISE_CHUNK_WORDS),
    verbatimDescriptionSentences,
    entailmentSupportSentences,
  };
}

async function runSingleNliPair(
  runtime: LoadedNliRuntime,
  premise: string,
  hypothesis: string,
): Promise<{ contradiction: number; entailment: number; neutral: number }> {
  const pairKey = `${runtime.modelId}\0${premise}\0${hypothesis}`;
  const hit = NLI_PAIR_CACHE.get(pairKey);
  if (hit) return hit;
  const inputs = await runtime.tokenizer(premise, { text_pair: hypothesis, padding: true, truncation: true, max_length: 512 });
  const { logits } = await runtime.model(inputs);
  const arr = Array.from(logits.data);
  const maxV = Math.max(...arr);
  const exps = arr.map((v) => Math.exp(v - maxV));
  const sum = exps.reduce((a, b) => a + b, 0);
  const probs = exps.map((v) => v / sum);
  const labels = runtime.model.config.id2label;
  let contradiction = 0;
  let entailment = 0;
  let neutral = 0;
  for (let i = 0; i < probs.length; i++) {
    const lbl = (labels[String(i)] ?? '').toLowerCase();
    if (lbl.includes('contra')) contradiction = probs[i];
    else if (lbl.includes('entail')) entailment = probs[i];
    else neutral = probs[i];
  }
  const out = { contradiction, entailment, neutral };
  NLI_PAIR_CACHE.set(pairKey, out);
  return out;
}

function normalizeHypothesisClause(clauseText: string): string {
  const cleaned = clauseText
    .replace(LEADING_REPORTING_FRAME, '')
    .replace(DEFENDER_VISIBILITY_STRIP, '')
    .replace(DEFENDER_PASSIVE_STRIP, '')
    .replace(/\s+/g, ' ')
    .replace(/\s+([,.;!?])/g, '$1')
    .trim();
  return cleaned.length >= 12 ? cleaned : clauseText.trim();
}

/** Local zero-key ONNX DeBERTa-v3-base-mnli-fever-anli sub-clause NLI scorer (<=240-word windows). */
export async function scoreClaimWithLocalNli(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
  modelId = DEFAULT_LOCAL_NLI_MODEL,
  claimCategory?: AtomicClaimInput['category'],
  entailmentFloor = NLI_UNENTAILED_ENTAILMENT_FLOOR,
): Promise<LocalNliScore | null> {
  if (evidenceItems.length === 0) return null;
  const evidenceSig = evidenceItems.map((e) => `${e.id}:${e.cvssVector ?? ''}:${e.excerpt.length}`).join('|');
  const cacheKey = sha256Hex(`${modelId}|v16|${entailmentFloor}|${claimCategory ?? ''}|${evidenceSig}|${statement}`);
  const cached = NLI_SCORE_CACHE.get(cacheKey);
  if (cached) return cached;

  const runtime = await loadLocalNliRuntime(modelId);
  const t0 = performance.now();

  const clauses = decomposeClaimIntoBoundClauses(statement, evidenceItems);
  let worstContra = 0;
  let minEntail = 1;
  let firstPassageContra = 0;
  let firstPassageEntail = 0;
  let maxSentContraAll = 0;
  let maxSentEntailAll = 0;
  let totalSentencesEvaluated = 0;
  let failedClause: string | undefined;
  let failedClauseEntailment: number | undefined;
  let failedClauseContradiction: number | undefined;
  let unentailedReason: 'BELOW_FLOOR' | 'LEAN_CONTRA' | undefined;
  let overallVerdict: LocalNliScore['verdict'] = 'ENTAILMENT';
  let allTechniqueOnly = true;

  for (let i = 0; i < clauses.length; i++) {
    const clause = clauses[i];
    const clauseEvidence = clause.boundEvidence.length > 0 ? clause.boundEvidence : evidenceItems;
    const isTechniqueOnly = clauseEvidence.every(
      (ev) => ev.source === 'mitre-attack' || ev.source === 'mitre-atlas' || ev.source === 'rand-sl5',
    );
    if (!isTechniqueOnly) allTechniqueOnly = false;

    const hypothesis = normalizeHypothesisClause(clause.text);
    const { passageChunks, verbatimDescriptionSentences, entailmentSupportSentences } =
      buildSentenceLevelPremises(clauseEvidence);

    let bestChunkEntail = 0;
    let bestChunkContra = 0;
    let alignedChunkContra = 0;
    let firstChunkContra = 0;
    let firstChunkEntail = 0;

    for (let cIdx = 0; cIdx < Math.max(1, passageChunks.length); cIdx++) {
      const chunk = passageChunks[cIdx] ?? '';
      if (!chunk) continue;
      const sc = await runSingleNliPair(runtime, chunk, hypothesis);
      totalSentencesEvaluated++;
      if (cIdx === 0) {
        firstChunkContra = sc.contradiction;
        firstChunkEntail = sc.entailment;
        alignedChunkContra = sc.contradiction;
      }
      if (sc.entailment > bestChunkEntail) {
        bestChunkEntail = sc.entailment;
        alignedChunkContra = sc.contradiction;
      }
      if (sc.contradiction > bestChunkContra) bestChunkContra = sc.contradiction;
      if (bestChunkEntail >= 0.7 && alignedChunkContra < 0.3) break;
    }

    if (i === 0) {
      firstPassageContra = firstChunkContra;
      firstPassageEntail = firstChunkEntail;
    }

    const baseChunkContra = bestChunkEntail >= 0.25 ? alignedChunkContra : firstChunkContra;
    let maxSentContra = baseChunkContra;
    let maxSentEntail = bestChunkEntail;

    const stronglyEntailed = bestChunkEntail >= 0.55 && alignedChunkContra < 0.35;
    const stronglyContradicted = baseChunkContra >= 0.72 && bestChunkEntail < 0.2;

    if (!stronglyEntailed && !stronglyContradicted) {
      for (const sent of verbatimDescriptionSentences.slice(0, 4)) {
        const s = await runSingleNliPair(runtime, sent, hypothesis);
        totalSentencesEvaluated++;
        if (s.contradiction > maxSentContra) maxSentContra = s.contradiction;
        if (s.entailment > maxSentEntail) maxSentEntail = s.entailment;
        if (maxSentEntail >= 0.85 && baseChunkContra < 0.35) break;
      }
    }
    if (!stronglyEntailed && maxSentEntail < 0.5 && entailmentSupportSentences.length > 0) {
      for (const sent of entailmentSupportSentences) {
        const s = await runSingleNliPair(runtime, sent, hypothesis);
        totalSentencesEvaluated++;
        if (s.entailment > maxSentEntail) maxSentEntail = s.entailment;
        if (maxSentEntail >= 0.85) break;
      }
    }

    if (maxSentContra > maxSentContraAll) maxSentContraAll = maxSentContra;
    if (maxSentEntail > maxSentEntailAll) maxSentEntailAll = maxSentEntail;

    const clauseEntail = Math.max(bestChunkEntail, maxSentEntail);
    const clauseContra =
      clauseEntail >= 0.5 && baseChunkContra < 0.45
        ? baseChunkContra
        : maxSentContra >= 0.78 && clauseEntail < 0.25 && baseChunkContra >= 0.2
          ? maxSentContra
          : baseChunkContra;

    if (clauseContra > worstContra) worstContra = clauseContra;
    if (clauseEntail < minEntail) minEntail = clauseEntail;

    const isContradiction =
      (clauseContra >= NLI_CONTRADICTION_THRESHOLD && clauseContra > clauseEntail + 0.15) ||
      (isTechniqueOnly &&
        ((clauseContra >= 0.42 && clauseContra > clauseEntail + 0.2) ||
          (clauseContra >= 0.5 && clauseContra > clauseEntail + 0.1)));
    const isDefinitionalTech =
      isTechniqueOnly &&
      (TECH_DEFINITIONAL_RE.test(hypothesis) ||
        TECH_CORRESPONDENCE_RE.test(hypothesis) ||
        TECH_SUBJECT_ACTION_RE.test(hypothesis));
    const belowFloor = clauseEntail < entailmentFloor;
    const leanContra = clauseEntail < NLI_LEAN_CONTRA_ENTAILMENT_CEILING && clauseContra > clauseEntail + 0.12;
    const isUnentailedClaim =
      (!isTechniqueOnly || isDefinitionalTech) && claimCategory !== 'DEFENSIVE_CONTROL' && (belowFloor || leanContra);

    if (isContradiction) {
      overallVerdict = 'CONTRADICTION';
      failedClause = clause.text;
      failedClauseEntailment = Number(clauseEntail.toFixed(4));
      failedClauseContradiction = Number(clauseContra.toFixed(4));
      break;
    }
    if (isUnentailedClaim && overallVerdict !== 'UNENTAILED') {
      overallVerdict = 'UNENTAILED';
      failedClause = clause.text;
      failedClauseEntailment = Number(clauseEntail.toFixed(4));
      failedClauseContradiction = Number(clauseContra.toFixed(4));
      unentailedReason = belowFloor ? 'BELOW_FLOOR' : 'LEAN_CONTRA';
    }
  }

  if (overallVerdict === 'ENTAILMENT' && minEntail < entailmentFloor) {
    overallVerdict = 'NEUTRAL';
  }

  const effectiveNeutral = Math.max(0, 1 - worstContra - minEntail);

  const result: LocalNliScore = {
    modelId: runtime.modelId,
    contradiction: Number(worstContra.toFixed(4)),
    entailment: Number(minEntail.toFixed(4)),
    neutral: Number(effectiveNeutral.toFixed(4)),
    passageContradiction: Number(firstPassageContra.toFixed(4)),
    passageEntailment: Number(firstPassageEntail.toFixed(4)),
    maxSentenceContradiction: Number(maxSentContraAll.toFixed(4)),
    maxSentenceEntailment: Number(maxSentEntailAll.toFixed(4)),
    sentencesEvaluated: totalSentencesEvaluated,
    clausesEvaluated: clauses.length,
    isTechniqueOnly: allTechniqueOnly,
    ...(failedClause ? { failedClause } : {}),
    ...(failedClauseEntailment !== undefined ? { failedClauseEntailment } : {}),
    ...(failedClauseContradiction !== undefined ? { failedClauseContradiction } : {}),
    ...(unentailedReason ? { unentailedReason } : {}),
    verdict: overallVerdict,
    latencyMs: Number((performance.now() - t0).toFixed(2)),
  };
  NLI_SCORE_CACHE.set(cacheKey, result);
  return result;
}
