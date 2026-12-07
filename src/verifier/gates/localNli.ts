import type { ResolvedEvidenceItem } from '../../shared/types.js';
import { BoundedLruCache } from '../../shared/lruCache.js';
import { sha256Hex } from '../crypto.js';

export interface LocalNliScore {
  modelId: string;
  contradiction: number;
  entailment: number;
  neutral: number;
  verdict: 'CONTRADICTION' | 'ENTAILMENT' | 'NEUTRAL';
  latencyMs: number;
}

const DEFAULT_LOCAL_NLI_MODEL = 'Xenova/nli-deberta-v3-xsmall';
const NLI_SCORE_CACHE = new BoundedLruCache<string, LocalNliScore>(1024, 600_000);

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

let runtimePromise: Promise<LoadedNliRuntime> | null = null;

async function loadLocalNliRuntime(modelId = DEFAULT_LOCAL_NLI_MODEL): Promise<LoadedNliRuntime> {
  if (!runtimePromise) {
    runtimePromise = (async () => {
      const transformers = await import('@huggingface/transformers');
      const tokenizer = (await transformers.AutoTokenizer.from_pretrained(modelId)) as unknown as LoadedNliRuntime['tokenizer'];
      const model = (await transformers.AutoModelForSequenceClassification.from_pretrained(modelId, {
        dtype: 'q8',
      })) as unknown as LoadedNliRuntime['model'];
      return { modelId, tokenizer, model };
    })();
  }
  return runtimePromise;
}

export function buildEntityAnchoredPremise(evidenceItems: ResolvedEvidenceItem[]): string {
  const concrete = evidenceItems.filter((ev) => ev.source !== 'rand-sl5');
  const chosen = concrete.length > 0 ? concrete.slice(0, 2) : evidenceItems.slice(0, 2);
  return chosen
    .map((ev) => `${ev.id} (${ev.title}): ${ev.excerpt}`)
    .join(' ')
    .slice(0, 1200);
}

/**
 * Local zero-key ONNX DeBERTa-v3 NLI scorer (`Xenova/nli-deberta-v3-xsmall`, q8, ~13ms/claim).
 * Evaluates (premise = entity-anchored verbatim NVD/KEV/STIX evidence, hypothesis = atomic claim).
 */
export async function scoreClaimWithLocalNli(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
  modelId = DEFAULT_LOCAL_NLI_MODEL,
): Promise<LocalNliScore | null> {
  if (evidenceItems.length === 0) return null;
  const premise = buildEntityAnchoredPremise(evidenceItems);
  const cacheKey = sha256Hex(`${modelId}|${premise}|${statement}`);
  const cached = NLI_SCORE_CACHE.get(cacheKey);
  if (cached) return cached;

  const runtime = await loadLocalNliRuntime(modelId);
  const t0 = performance.now();
  const inputs = await runtime.tokenizer(premise, {
    text_pair: statement,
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

  const verdict: LocalNliScore['verdict'] =
    contradiction >= 0.65 ? 'CONTRADICTION' : entailment >= 0.5 ? 'ENTAILMENT' : 'NEUTRAL';

  const result: LocalNliScore = {
    modelId: runtime.modelId,
    contradiction: Number(contradiction.toFixed(4)),
    entailment: Number(entailment.toFixed(4)),
    neutral: Number(neutral.toFixed(4)),
    verdict,
    latencyMs: Number((performance.now() - t0).toFixed(2)),
  };
  NLI_SCORE_CACHE.set(cacheKey, result);
  return result;
}
