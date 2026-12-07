import type { ResolvedEvidenceItem } from '../../shared/types.js';
import { BoundedLruCache } from '../../shared/lruCache.js';
import { sha256Hex } from '../crypto.js';
import { buildStructuredNvdFactSentence } from './cvssCpeCheck.js';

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
  verdict: 'CONTRADICTION' | 'ENTAILMENT' | 'NEUTRAL';
  latencyMs: number;
}

export const DEFAULT_LOCAL_NLI_MODEL = 'Xenova/DeBERTa-v3-base-mnli-fever-anli';
const NLI_SCORE_CACHE = new BoundedLruCache<string, LocalNliScore>(2048, 600_000);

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

const CARVEOUT_SENTENCE_PATTERN = /\b(?:does\s+not\s+(?:impact|affect|apply)|not\s+(?:affected|impacted)|we\s+recommend\s+upgrading)\b/i;

function splitCleanSentences(text: string): string[] {
  return text
    .replace(/\(Citation:[^)]*\)/gi, '')
    .split(/(?<=[.!?])\s+(?=[A-Z0-9])/)
    .map((s) => s.replace(/\s+/g, ' ').trim())
    .filter((s) => s.length >= 24);
}

/**
 * Builds clean, non-editorialized verbatim evidence premises + structured NVD CVSS/CPE fact sentence.
 */
export function buildSentenceLevelPremises(evidenceItems: ResolvedEvidenceItem[]): {
  fullPassage: string;
  affirmativeSentences: string[];
} {
  const concrete = evidenceItems.filter((ev) => ev.source !== 'rand-sl5');
  const chosen = concrete.length > 0 ? concrete.slice(0, 2) : evidenceItems.slice(0, 2);

  const passageParts: string[] = [];
  const affirmativeSentences: string[] = [];

  for (const ev of chosen) {
    const cleanExcerpt = ev.excerpt.replace(/\(Citation:[^)]*\)/gi, '').replace(/\s+/g, ' ').trim();
    const structuredFact = buildStructuredNvdFactSentence(ev);

    // Full passage uses strictly verbatim excerpt + factual structured NVD CVSS/CPE sentence (zero editorialized titles)
    const block = structuredFact
      ? `${ev.id}: ${cleanExcerpt} ${structuredFact}`
      : `${ev.id}: ${cleanExcerpt}`;
    passageParts.push(block);

    // Individual sentences for fine-grained sentence-level aggregation (skipping carve-out & upgrade-advice sentences
    // so e.g. "This does not impact CDI" does not falsely contradict affirmative main claims)
    const sents = splitCleanSentences(cleanExcerpt).filter((s) => !CARVEOUT_SENTENCE_PATTERN.test(s));
    for (const s of sents.slice(0, 2)) {
      affirmativeSentences.push(`${ev.id}: ${s}`);
    }
    if (structuredFact) {
      affirmativeSentences.push(structuredFact);
    }
  }

  return {
    fullPassage: passageParts.join(' ').slice(0, 1400),
    affirmativeSentences: affirmativeSentences.slice(0, 4),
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

/**
 * Local zero-key ONNX DeBERTa-v3-base-mnli-fever-anli NLI scorer (FEVER/ANLI fact verification).
 * Runs Dual Passage + Sentence-Level aggregation over verbatim NVD/KEV/STIX evidence and structured
 * NVD CVSS 3.1 / CPE facts. Protects passage-entailed true claims (double negation, incidental negation,
 * CDI carve-outs) while catching fine-grained contradictions against individual evidence sentences.
 */
export async function scoreClaimWithLocalNli(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
  modelId = DEFAULT_LOCAL_NLI_MODEL,
): Promise<LocalNliScore | null> {
  if (evidenceItems.length === 0) return null;
  const { fullPassage, affirmativeSentences } = buildSentenceLevelPremises(evidenceItems);
  const cacheKey = sha256Hex(`${modelId}|${fullPassage}|${statement}`);
  const cached = NLI_SCORE_CACHE.get(cacheKey);
  if (cached) return cached;

  const runtime = await loadLocalNliRuntime(modelId);
  const t0 = performance.now();

  // 1. Score full structured verbatim passage
  const fullScore = await runSingleNliPair(runtime, fullPassage, statement);

  // 2. Score individual affirmative verbatim sentences + structured CVSS/CPE sentence
  //    (skipped if full passage already strongly entails or strongly contradicts to keep latency snappy!)
  let maxSentContra = fullScore.contradiction;
  let maxSentEntail = fullScore.entailment;
  let sentencesEvaluated = 1;

  const passageStronglyEntailed = fullScore.entailment >= 0.45 && fullScore.contradiction < 0.4;
  const passageStronglyContradicted = fullScore.contradiction >= 0.65;

  if (!passageStronglyEntailed && !passageStronglyContradicted && affirmativeSentences.length > 0) {
    for (const sent of affirmativeSentences) {
      const s = await runSingleNliPair(runtime, sent, statement);
      sentencesEvaluated++;
      if (s.contradiction > maxSentContra) maxSentContra = s.contradiction;
      if (s.entailment > maxSentEntail) maxSentEntail = s.entailment;
      if (maxSentContra >= 0.85) break;
    }
  }

  // Aggregation rule:
  // - If the full passage entails the claim (e.g., double negation, incidental negation, CDI carve-out),
  //   use full passage contradiction so partial sentences never cause false positives.
  // - Otherwise, combine passage contradiction with sentence-level contradiction (requiring sentence-level
  //   contradiction >= 0.72 and low entailment < 0.25 to flag contradictions missed in long passages).
  const effectiveContradiction = passageStronglyEntailed
    ? fullScore.contradiction
    : maxSentContra >= 0.72 && fullScore.entailment < 0.25
      ? maxSentContra
      : fullScore.contradiction;

  const effectiveEntailment = Math.max(fullScore.entailment, maxSentEntail);
  const effectiveNeutral = Math.max(0, 1 - effectiveContradiction - effectiveEntailment);

  const verdict: LocalNliScore['verdict'] =
    effectiveContradiction >= 0.65
      ? 'CONTRADICTION'
      : effectiveEntailment >= 0.45
        ? 'ENTAILMENT'
        : 'NEUTRAL';

  const result: LocalNliScore = {
    modelId: runtime.modelId,
    contradiction: Number(effectiveContradiction.toFixed(4)),
    entailment: Number(effectiveEntailment.toFixed(4)),
    neutral: Number(effectiveNeutral.toFixed(4)),
    passageContradiction: Number(fullScore.contradiction.toFixed(4)),
    passageEntailment: Number(fullScore.entailment.toFixed(4)),
    maxSentenceContradiction: Number(maxSentContra.toFixed(4)),
    maxSentenceEntailment: Number(maxSentEntail.toFixed(4)),
    sentencesEvaluated,
    verdict,
    latencyMs: Number((performance.now() - t0).toFixed(2)),
  };
  NLI_SCORE_CACHE.set(cacheKey, result);
  return result;
}
