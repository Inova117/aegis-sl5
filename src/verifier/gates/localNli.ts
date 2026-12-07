import type { AtomicClaimInput, ResolvedEvidenceItem } from '../../shared/types.js';
import { BoundedLruCache } from '../../shared/lruCache.js';
import { sha256Hex } from '../crypto.js';
import { buildStructuredNvdFactSentences, decomposeClaimIntoBoundClauses } from './cvssFacts.js';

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
  verdict: 'CONTRADICTION' | 'UNENTAILED' | 'ENTAILMENT' | 'NEUTRAL';
  latencyMs: number;
}

export const DEFAULT_LOCAL_NLI_MODEL = 'Xenova/DeBERTa-v3-base-mnli-fever-anli';
export const NLI_CONTRADICTION_THRESHOLD = 0.6;
export const NLI_UNENTAILED_ENTAILMENT_FLOOR = 0.1;
const NLI_SCORE_CACHE = new BoundedLruCache<string, LocalNliScore>(4096, 600_000);

interface LoadedNliRuntime {
  modelId: string;
  tokenizer: (
    text: string,
    options?: { text_pair?: string; padding?: boolean; truncation?: boolean },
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

function splitCleanSentences(text: string): string[] {
  return text
    .replace(/\(Citation:[^)]*\)/gi, '')
    .split(/(?<=[.!?])\s+(?=[A-Z0-9])/)
    .map((s) => s.replace(/\s+/g, ' ').trim())
    .filter((s) => s.length >= 20);
}

/**
 * Builds untruncated verbatim evidence premises + exact CVSS 3.1 / CPE fact sentences +
 * official STIX technique definitions ("<TID> is <Official Name>: ...").
 * Prioritizes concrete CVE/KEV records over co-cited generic ATT&CK tags so generic
 * taxonomy text never cross-contradicts specific CVE mechanisms.
 */
export function buildSentenceLevelPremises(evidenceItems: ResolvedEvidenceItem[]): {
  fullPassage: string;
  verbatimDescriptionSentences: string[];
  entailmentSupportSentences: string[];
} {
  const cves = evidenceItems.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
  const concrete = evidenceItems.filter((ev) => ev.source !== 'rand-sl5');
  const chosen = cves.length > 0 ? cves.slice(0, 3) : concrete.length > 0 ? concrete.slice(0, 2) : evidenceItems.slice(0, 2);

  const passageParts: string[] = [];
  const verbatimDescriptionSentences: string[] = [];
  const entailmentSupportSentences: string[] = [];

  for (const ev of chosen) {
    const cleanExcerpt = ev.excerpt.replace(/\(Citation:[^)]*\)/gi, '').replace(/\s+/g, ' ').trim();
    const sents = splitCleanSentences(cleanExcerpt);
    const structuredFacts = buildStructuredNvdFactSentences(ev);

    if (ev.source === 'mitre-attack' || ev.source === 'mitre-atlas') {
      const firstTwo = sents.slice(0, 2).join(' ') || cleanExcerpt;
      const stixHeader = `${ev.id} is ${ev.title}: ${firstTwo}`;
      passageParts.push(stixHeader);
      verbatimDescriptionSentences.push(stixHeader);
      for (const s of sents.slice(0, 3)) {
        entailmentSupportSentences.push(`${ev.id} (${ev.title}): ${s}`);
      }
    } else {
      const factBlock = structuredFacts.length > 0 ? ` ${structuredFacts.join(' ')}` : '';
      passageParts.push(`${ev.id}: ${cleanExcerpt}${factBlock}`);

      for (const s of sents) {
        if (CARVEOUT_SENTENCE_PATTERN.test(s)) {
          entailmentSupportSentences.push(`${ev.id}: ${s}`);
        } else {
          verbatimDescriptionSentences.push(`${ev.id}: ${s}`);
        }
      }
      for (const fact of structuredFacts) {
        entailmentSupportSentences.push(fact);
      }
    }
  }

  return {
    fullPassage: passageParts.join(' '),
    verbatimDescriptionSentences,
    entailmentSupportSentences,
  };
}

async function runSingleNliPair(
  runtime: LoadedNliRuntime,
  premise: string,
  hypothesis: string,
): Promise<{ contradiction: number; entailment: number; neutral: number }> {
  const inputs = await runtime.tokenizer(premise, {
    text_pair: hypothesis,
    padding: true,
    truncation: true,
  });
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
  return { contradiction, entailment, neutral };
}

function normalizeHypothesisClause(clauseText: string): string {
  const cleaned = clauseText
    .replace(DEFENDER_VISIBILITY_STRIP, '')
    .replace(DEFENDER_PASSIVE_STRIP, '')
    .replace(/\s+/g, ' ')
    .replace(/\s+([,.;!?])/g, '$1')
    .trim();
  return cleaned.length >= 12 ? cleaned : clauseText.trim();
}

/**
 * Local zero-key ONNX DeBERTa-v3-base-mnli-fever-anli NLI scorer (FEVER/ANLI fact verification).
 * Decomposes multi-clause claims into entity-bound sub-clauses, evaluates each against untruncated
 * verbatim NVD/KEV/STIX passages + exact CVSS 3.1/CPE fact sentences, and fails closed on both
 * semantic CONTRADICTION and UNENTAILED (NEUTRAL) CVE claims.
 */
export async function scoreClaimWithLocalNli(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
  modelId = DEFAULT_LOCAL_NLI_MODEL,
  claimCategory?: AtomicClaimInput['category'],
): Promise<LocalNliScore | null> {
  if (evidenceItems.length === 0) return null;
  const evidenceSig = evidenceItems.map((e) => `${e.id}:${e.cvssVector ?? ''}:${e.excerpt.length}`).join('|');
  const cacheKey = sha256Hex(`${modelId}|v12b|${claimCategory ?? ''}|${evidenceSig}|${statement}`);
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
    const { fullPassage, verbatimDescriptionSentences, entailmentSupportSentences } =
      buildSentenceLevelPremises(clauseEvidence);

    const fullScore = await runSingleNliPair(runtime, fullPassage, hypothesis);
    totalSentencesEvaluated++;
    if (i === 0) {
      firstPassageContra = fullScore.contradiction;
      firstPassageEntail = fullScore.entailment;
    }

    let maxSentContra = fullScore.contradiction;
    let maxSentEntail = fullScore.entailment;

    const stronglyEntailed = fullScore.entailment >= 0.55 && fullScore.contradiction < 0.35;
    const stronglyContradicted = fullScore.contradiction >= 0.72 && fullScore.entailment < 0.2;

    if (!stronglyEntailed && !stronglyContradicted) {
      // Score verbatim description sentences for both entailment & fine-grained contradiction
      for (const sent of verbatimDescriptionSentences.slice(0, 3)) {
        const s = await runSingleNliPair(runtime, sent, hypothesis);
        totalSentencesEvaluated++;
        if (s.contradiction > maxSentContra) maxSentContra = s.contradiction;
        if (s.entailment > maxSentEntail) maxSentEntail = s.entailment;
        if (maxSentEntail >= 0.85 && fullScore.contradiction < 0.35) break;
      }
      // Score structured CVSS/CPE & carve-out sentences for ENTAILMENT support only
      // (structured CVSS/CPE contradictions are already enforced deterministically by cvssCpeCheck)
      if (maxSentEntail < 0.5 && entailmentSupportSentences.length > 0) {
        for (const sent of entailmentSupportSentences) {
          const s = await runSingleNliPair(runtime, sent, hypothesis);
          totalSentencesEvaluated++;
          if (s.entailment > maxSentEntail) maxSentEntail = s.entailment;
          if (maxSentEntail >= 0.85) break;
        }
      }
    }

    if (maxSentContra > maxSentContraAll) maxSentContraAll = maxSentContra;
    if (maxSentEntail > maxSentEntailAll) maxSentEntailAll = maxSentEntail;

    const clauseEntail = Math.max(fullScore.entailment, maxSentEntail);
    // Require full-passage contradiction signal OR strong verbatim-sentence contradiction (>= 0.78)
    // with low entailment (< 0.25) so a single partial detail sentence never falsely rejects a true claim.
    const clauseContra =
      clauseEntail >= 0.5 && fullScore.contradiction < 0.45
        ? fullScore.contradiction
        : maxSentContra >= 0.78 && clauseEntail < 0.25 && fullScore.contradiction >= 0.2
          ? maxSentContra
          : fullScore.contradiction;

    if (clauseContra > worstContra) worstContra = clauseContra;
    if (clauseEntail < minEntail) minEntail = clauseEntail;

    const isContradiction = clauseContra >= NLI_CONTRADICTION_THRESHOLD && clauseContra > clauseEntail + 0.15;
    const isUnentailedCve =
      !isTechniqueOnly && claimCategory !== 'DEFENSIVE_CONTROL' && clauseEntail < NLI_UNENTAILED_ENTAILMENT_FLOOR;

    if (isContradiction) {
      overallVerdict = 'CONTRADICTION';
      failedClause = clause.text;
      break;
    }
    if (isUnentailedCve && overallVerdict !== 'UNENTAILED') {
      overallVerdict = 'UNENTAILED';
      failedClause = clause.text;
    }
  }

  if (overallVerdict === 'ENTAILMENT' && minEntail < NLI_UNENTAILED_ENTAILMENT_FLOOR) {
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
    verdict: overallVerdict,
    latencyMs: Number((performance.now() - t0).toFixed(2)),
  };
  NLI_SCORE_CACHE.set(cacheKey, result);
  return result;
}
