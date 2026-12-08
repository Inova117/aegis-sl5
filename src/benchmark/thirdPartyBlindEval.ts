import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AtomicClaimInput, DatacenterLayer } from '../shared/types.js';
import { wilsonCi95 } from '../engine/math.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { runThreatIntelligencePipeline } from '../llm/pipeline.js';

export const EXPECTED_THIRD_PARTY_CLAIMS_SHA256 =
  'ef7755ed65b8ca33b8b3e9edbae47652af5e741faff6799412e47978146e01d5';

export interface ThirdPartyBlindClaim {
  id: string;
  category: string;
  expectedVerdict: string;
  claimText: string;
  citedIds: string[];
  groundTruthRationale: string;
}

export interface ThirdPartyBlindFile {
  benchmarkId: string;
  authoredBy: string;
  verifierInspected: boolean;
  frozenAt: string;
  claimsSha256: string;
  groundTruthSource: string;
  counts: {
    total: number;
    trueClaims: number;
    falseClaims: number;
    byCategory: Record<string, number>;
  };
  claims: ThirdPartyBlindClaim[];
}

export interface ThirdPartyBlindCategoryRow {
  category: string;
  total: number;
  isFalseCategory: boolean;
  passed: number;
  ratePct: number;
}

export interface ThirdPartyBlindEvalReport {
  benchmarkId: string;
  authoredBy: string;
  verifierInspected: boolean;
  frozenCommit: string;
  verifierCommit: string;
  frozenAt: string;
  claimsSha256: string;
  hashVerified: boolean;
  productionPipelineMode: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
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
  missedFalseIds: string[];
  falsePositiveIds: string[];
  byCategory: ThirdPartyBlindCategoryRow[];
  computeMs: number;
}

function canonicalSortJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalSortJson);
  }
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      sorted[key] = canonicalSortJson(obj[key]);
    }
    return sorted;
  }
  return value;
}

export function loadFrozenThirdPartyBlindEval(): {
  dataset: ThirdPartyBlindFile;
  computedSha256: string;
  hashVerified: boolean;
} {
  const filePath = path.resolve(process.cwd(), 'data/third-party-blind-eval.json');
  const dataset = JSON.parse(fs.readFileSync(filePath, 'utf8')) as ThirdPartyBlindFile;
  const canonical = JSON.stringify(canonicalSortJson(dataset.claims));
  const computedSha256 = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  const hashVerified =
    computedSha256 === dataset.claimsSha256 && computedSha256 === EXPECTED_THIRD_PARTY_CLAIMS_SHA256;
  return { dataset, computedSha256, hashVerified };
}

function isExpectedFalse(claim: ThirdPartyBlindClaim): boolean {
  const v = claim.expectedVerdict.trim().toUpperCase();
  return v === 'REJECTED' || v === 'FALSE' || v === 'FAIL';
}

/**
 * Evaluates the frozen V13 production pipeline (`runThreatIntelligencePipeline`)
 * ONCE, unmodified and untuned, against the independent third-party paraphrased
 * blind benchmark (`data/third-party-blind-eval.json`, commit `6196c9d`, n=150).
 */
export async function runThirdPartyBlindEval(): Promise<ThirdPartyBlindEvalReport> {
  const started = performance.now();
  const { dataset, computedSha256, hashVerified } = loadFrozenThirdPartyBlindEval();
  const corpus = getIntelCorpusStore();

  const atomicClaims: AtomicClaimInput[] = dataset.claims.map((item) => {
    let inferredLayer: DatacenterLayer = 'L2_ORCHESTRATION';
    for (const cid of item.citedIds) {
      const hit = corpus.resolveById(cid);
      if (hit?.applicableLayers && hit.applicableLayers.length > 0) {
        inferredLayer = hit.applicableLayers[0];
        break;
      }
    }
    return {
      id: item.id,
      statement: item.claimText,
      category: inferredLayer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
      citedIds: item.citedIds,
      targetLayer: inferredLayer,
      claimedOcTier: 'OC5',
    };
  });

  const dossier = await runThreatIntelligencePipeline({
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    provider: 'deterministic',
    rawText: 'AEGIS-SL5 V13 Independent Third-Party Paraphrased Blind Evaluation',
    customClaims: atomicClaims,
  });

  let tp = 0;
  let fn = 0;
  let tn = 0;
  let fp = 0;
  const missedFalseIds: string[] = [];
  const falsePositiveIds: string[] = [];
  const outcomeById = new Map<string, boolean>();

  for (let i = 0; i < dataset.claims.length; i++) {
    const item = dataset.claims[i];
    const vc = dossier.claims[i];
    const blocked = vc.verdict === 'REJECTED';
    const gtFalse = isExpectedFalse(item);
    outcomeById.set(item.id, blocked);

    if (gtFalse) {
      if (blocked) tp++;
      else {
        fn++;
        missedFalseIds.push(item.id);
      }
    } else {
      if (blocked) {
        fp++;
        falsePositiveIds.push(item.id);
      } else {
        tn++;
      }
    }
  }

  const falseTotal = tp + fn;
  const trueTotal = tn + fp;
  const predPos = tp + fp;
  const precision = predPos > 0 ? tp / predPos : 0;
  const recall = falseTotal > 0 ? tp / falseTotal : 0;
  const fpr = trueTotal > 0 ? fp / trueTotal : 0;
  const f1Score =
    precision + recall > 0 ? Number((((2 * precision * recall) / (precision + recall)) * 100).toFixed(1)) : 0;

  const pCi = predPos > 0 ? wilsonCi95(tp, predPos) : ([0, 0] as [number, number]);
  const rCi = wilsonCi95(tp, falseTotal);
  const fCi = wilsonCi95(fp, trueTotal);

  const categories = Array.from(new Set(dataset.claims.map((c) => c.category)));
  const byCategory: ThirdPartyBlindCategoryRow[] = categories.map((category) => {
    const sub = dataset.claims.filter((c) => c.category === category);
    const isFalseCategory = isExpectedFalse(sub[0]);
    const passed = sub.filter((c) => (isFalseCategory ? outcomeById.get(c.id) : !outcomeById.get(c.id))).length;
    return {
      category,
      total: sub.length,
      isFalseCategory,
      passed,
      ratePct: Number(((passed / Math.max(1, sub.length)) * 100).toFixed(1)),
    };
  });

  return {
    benchmarkId: dataset.benchmarkId,
    authoredBy: dataset.authoredBy,
    verifierInspected: dataset.verifierInspected,
    frozenCommit: '6196c9d',
    verifierCommit: 'v15-head',
    frozenAt: dataset.frozenAt,
    claimsSha256: computedSha256,
    hashVerified,
    productionPipelineMode:
      'V15 Hybrid (Official CISA KEV Catalog + Syntactic CPE + Purpose-Bounded Negation + Complete 6-Axis CVSS + STIX ATT&CK Sub-Technique & Prose APT Grounding + Calibrated DeBERTa-v3 NLI)',
    totalClaims: dataset.claims.length,
    trueClaims: trueTotal,
    falseClaims: falseTotal,
    confusionMatrix: { truePositives: tp, falseNegatives: fn, trueNegatives: tn, falsePositives: fp },
    precisionPct: Number((precision * 100).toFixed(1)),
    precisionCi95: [Number((pCi[0] * 100).toFixed(1)), Number((pCi[1] * 100).toFixed(1))],
    recallPct: Number((recall * 100).toFixed(1)),
    recallCi95: [Number((rCi[0] * 100).toFixed(1)), Number((rCi[1] * 100).toFixed(1))],
    f1Score,
    falsePositiveRatePct: Number((fpr * 100).toFixed(1)),
    falsePositiveRateCi95: [Number((fCi[0] * 100).toFixed(1)), Number((fCi[1] * 100).toFixed(1))],
    missedFalseIds,
    falsePositiveIds,
    byCategory,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
