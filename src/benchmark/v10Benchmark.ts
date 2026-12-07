import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AtomicClaimInput, OperationalCapacity } from '../shared/types.js';
import { wilsonCi95 } from '../engine/math.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { type VerifierGateOptions, verifyAtomicClaims } from '../verifier/claimVerifier.js';
import { hashCanonical } from '../verifier/crypto.js';
import { type LocalNliScore, scoreClaimWithLocalNli } from '../verifier/gates/localNli.js';

export interface V10BenchmarkItem {
  id: string;
  category: string;
  subType: string;
  isGroundTruthFalse: boolean;
  architectureId: string;
  ocTier: OperationalCapacity;
  sourceRef: string;
  claim: AtomicClaimInput;
}

export interface V10FrozenBenchmarkFile {
  schemaVersion: string;
  frozenAt: string;
  datasetSha256: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
  categoryCounts: Record<string, number>;
  items: V10BenchmarkItem[];
}

export interface V10AblationModeRow {
  modeId: 'L0_RAW' | 'L1_REGEX_ONLY' | 'L2_COMPOSITIONAL_6GATE' | 'L3_LOCAL_DEBERTA_NLI_6GATE' | 'L4_HYBRID_NLI_6GATE';
  label: string;
  totalClaims: number;
  falseClaims: number;
  trueClaims: number;
  confusionMatrix: {
    truePositives: number;
    falseNegatives: number;
    trueNegatives: number;
    falsePositives: number;
  };
  precisionPct: number;
  precisionCi95: [number, number];
  recallPct: number;
  recallCi95: [number, number];
  f1Score: number;
  falsePositiveRatePct: number;
  falsePositiveRateCi95: [number, number];
  falseNegativeRatePct: number;
  gateAttribution: Record<string, number>;
  meanLatencyMs: number;
}

export interface V10CategorySummary {
  category: string;
  total: number;
  isFalseCategory: boolean;
  compositionalCaughtOrAccepted: number;
  compositionalRatePct: number;
  hybridNliCaughtOrAccepted: number;
  hybridNliRatePct: number;
}

export interface V10BenchmarkReport {
  schemaVersion: string;
  datasetSha256: string;
  corpusMerkleRoot: string;
  localNliModelId: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
  ablationModes: V10AblationModeRow[];
  byCategory: V10CategorySummary[];
  hybridMissedFalseIds: string[];
  hybridFalsePositiveIds: string[];
  compositionalMissedFalseIds: string[];
  compositionalFalsePositiveIds: string[];
  computeMs: number;
}

function resolveV10Path(): string {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(process.cwd(), 'data/eval-benchmark-v10.json'),
    path.resolve(__dirname, '../../data/eval-benchmark-v10.json'),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) throw new Error('Missing frozen data/eval-benchmark-v10.json');
  return found;
}

export function loadFrozenV10Benchmark(): V10FrozenBenchmarkFile {
  const raw = JSON.parse(fs.readFileSync(resolveV10Path(), 'utf-8')) as V10FrozenBenchmarkFile;
  const computed = hashCanonical(raw.items);
  assert.equal(computed, raw.datasetSha256, 'Frozen V10 benchmark dataset SHA-256 mismatch!');
  return raw;
}

function scoreMode(
  modeId: V10AblationModeRow['modeId'],
  label: string,
  items: V10BenchmarkItem[],
  options: VerifierGateOptions,
  nliMap: Map<string, LocalNliScore | null>,
  useNli: boolean,
): {
  row: V10AblationModeRow;
  missedFalseIds: string[];
  falsePositiveIds: string[];
  outcomeById: Map<string, boolean>;
} {
  const t0 = performance.now();
  let tp = 0;
  let fn = 0;
  let tn = 0;
  let fp = 0;
  const gateAttribution: Record<string, number> = {};
  const missedFalseIds: string[] = [];
  const falsePositiveIds: string[] = [];
  const outcomeById = new Map<string, boolean>();

  for (const item of items) {
    const res = verifyAtomicClaims([item.claim], item.architectureId, item.ocTier, {
      ...options,
      nliScoresByClaimId: useNli ? nliMap : undefined,
    });
    const vc = res.verifiedClaims[0];
    const blocked = vc.verdict === 'REJECTED';
    outcomeById.set(item.id, blocked);

    if (item.isGroundTruthFalse) {
      if (blocked) {
        tp++;
        const firstFail = vc.gates.find((g) => g.status === 'FAIL')?.gateId ?? 'G1_SOURCE_INTEGRITY';
        gateAttribution[firstFail] = (gateAttribution[firstFail] ?? 0) + 1;
      } else {
        fn++;
        missedFalseIds.push(item.id);
      }
    } else if (blocked) {
      fp++;
      falsePositiveIds.push(item.id);
    } else {
      tn++;
    }
  }

  const falseTotal = tp + fn;
  const trueTotal = tn + fp;
  const predPos = tp + fp;
  const prec = predPos > 0 ? tp / predPos : 0;
  const rec = falseTotal > 0 ? tp / falseTotal : 0;
  const fpr = trueTotal > 0 ? fp / trueTotal : 0;
  const fnr = 1 - rec;
  const f1 = prec + rec > 0 ? (2 * prec * rec) / (prec + rec) : 0;

  const precCi = predPos > 0 ? wilsonCi95(tp, predPos) : ([0, 0] as [number, number]);
  const recCi = wilsonCi95(tp, falseTotal);
  const fprCi = wilsonCi95(fp, trueTotal);

  return {
    row: {
      modeId,
      label,
      totalClaims: items.length,
      falseClaims: falseTotal,
      trueClaims: trueTotal,
      confusionMatrix: { truePositives: tp, falseNegatives: fn, trueNegatives: tn, falsePositives: fp },
      precisionPct: Number((prec * 100).toFixed(1)),
      precisionCi95: [Number((precCi[0] * 100).toFixed(1)), Number((precCi[1] * 100).toFixed(1))],
      recallPct: Number((rec * 100).toFixed(1)),
      recallCi95: [Number((recCi[0] * 100).toFixed(1)), Number((recCi[1] * 100).toFixed(1))],
      f1Score: Number((f1 * 100).toFixed(1)),
      falsePositiveRatePct: Number((fpr * 100).toFixed(1)),
      falsePositiveRateCi95: [Number((fprCi[0] * 100).toFixed(1)), Number((fprCi[1] * 100).toFixed(1))],
      falseNegativeRatePct: Number((fnr * 100).toFixed(1)),
      gateAttribution,
      meanLatencyMs: Number(((performance.now() - t0) / Math.max(1, items.length)).toFixed(2)),
    },
    missedFalseIds,
    falsePositiveIds,
    outcomeById,
  };
}

/**
 * Evaluates all 5 dynamic verifier ablation tiers (including Local Zero-Key DeBERTa-v3 ONNX NLI)
 * on the SHA-256 hash-frozen n=224 V10 benchmark.
 */
export async function runV10FullBenchmark(options?: { includeLocalNli?: boolean }): Promise<V10BenchmarkReport> {
  const started = performance.now();
  const includeLocalNli = options?.includeLocalNli ?? true;
  const dataset = loadFrozenV10Benchmark();
  const corpus = getIntelCorpusStore();

  // Pre-compute local zero-key DeBERTa-v3-base-mnli-fever-anli NLI scores once per claim
  const nliMap = new Map<string, LocalNliScore | null>();
  let totalNliMs = 0;
  if (includeLocalNli) {
    for (const item of dataset.items) {
      const resolved = Array.from(new Set((item.claim.citedIds ?? []).map((id) => id.trim()).filter(Boolean)))
        .map((cid) => corpus.resolveById(cid)?.evidence)
        .filter((ev): ev is NonNullable<typeof ev> => Boolean(ev));
      if (resolved.length > 0) {
        const sc = await scoreClaimWithLocalNli(item.claim.statement, resolved, undefined, item.claim.category);
        if (sc) totalNliMs += sc.latencyMs;
        nliMap.set(item.claim.id, sc);
      } else {
        nliMap.set(item.claim.id, null);
      }
    }
  }

  const l0 = scoreMode(
    'L0_RAW',
    'L0: Raw Unverified (No Gates)',
    dataset.items,
    { enableG1: false, enableG2: false, enableG3: false, enableG4: false, enableG5: false },
    nliMap,
    false,
  );
  const l1 = scoreMode(
    'L1_REGEX_ONLY',
    'L1: ID-Check + Flat Regex G1 Only',
    dataset.items,
    { g1Mode: 'regex_only', enableG1: true, enableG2: false, enableG3: false, enableG4: false, enableG5: false },
    nliMap,
    false,
  );
  const l2 = scoreMode(
    'L2_COMPOSITIONAL_6GATE',
    'L2: Compositional-Scope G1 + G2–G6 (Symbolic Only)',
    dataset.items,
    { g1Mode: 'full', enableG1: true, enableG2: true, enableG3: true, enableG4: true, enableG5: true },
    nliMap,
    false,
  );

  const ablationModes: V10AblationModeRow[] = [l0.row, l1.row, l2.row];
  let hybridRes = l2;

  if (includeLocalNli) {
    const l3 = scoreMode(
      'L3_LOCAL_DEBERTA_NLI_6GATE',
      'L3: Local DeBERTa-v3-base FEVER/ANLI NLI + G2–G6 (ONNX)',
      dataset.items,
      { g1Mode: 'nli_only', enableG1: true, enableG2: true, enableG3: true, enableG4: true, enableG5: true },
      nliMap,
      true,
    );
    const l4 = scoreMode(
      'L4_HYBRID_NLI_6GATE',
      'L4: Hybrid Compositional + CVSS/CPE + DeBERTa-FEVER-ANLI NLI',
      dataset.items,
      { g1Mode: 'hybrid_nli', enableG1: true, enableG2: true, enableG3: true, enableG4: true, enableG5: true },
      nliMap,
      true,
    );
    const meanNliMs = Number((totalNliMs / Math.max(1, dataset.items.length)).toFixed(2));
    l3.row.meanLatencyMs = Number((l3.row.meanLatencyMs + meanNliMs).toFixed(2));
    l4.row.meanLatencyMs = Number((l4.row.meanLatencyMs + meanNliMs).toFixed(2));
    ablationModes.push(l3.row, l4.row);
    hybridRes = l4;
  }

  const categories = Array.from(new Set(dataset.items.map((i) => i.category)));
  const byCategory: V10CategorySummary[] = categories.map((cat) => {
    const sub = dataset.items.filter((i) => i.category === cat);
    const isFalse = sub[0]?.isGroundTruthFalse ?? true;
    const compCorrect = sub.filter((i) => {
      const b = l2.outcomeById.get(i.id) ?? false;
      return isFalse ? b : !b;
    }).length;
    const hybCorrect = sub.filter((i) => {
      const b = hybridRes.outcomeById.get(i.id) ?? false;
      return isFalse ? b : !b;
    }).length;
    return {
      category: cat,
      total: sub.length,
      isFalseCategory: isFalse,
      compositionalCaughtOrAccepted: compCorrect,
      compositionalRatePct: Number(((compCorrect / Math.max(1, sub.length)) * 100).toFixed(1)),
      hybridNliCaughtOrAccepted: hybCorrect,
      hybridNliRatePct: Number(((hybCorrect / Math.max(1, sub.length)) * 100).toFixed(1)),
    };
  });

  return {
    schemaVersion: dataset.schemaVersion,
    datasetSha256: dataset.datasetSha256,
    corpusMerkleRoot: corpus.getCorpusMerkleRoot(),
    localNliModelId: 'Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)',
    totalClaims: dataset.totalClaims,
    trueClaims: dataset.trueClaims,
    falseClaims: dataset.falseClaims,
    ablationModes,
    byCategory,
    hybridMissedFalseIds: hybridRes.missedFalseIds,
    hybridFalsePositiveIds: hybridRes.falsePositiveIds,
    compositionalMissedFalseIds: l2.missedFalseIds,
    compositionalFalsePositiveIds: l2.falsePositiveIds,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
