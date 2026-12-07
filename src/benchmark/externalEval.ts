import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  DynamicAblationRow,
  ExternalAdvisoryEvalItem,
  ExternalAdvisoryEvalReport,
  ExternalAdvisorySplitReport,
} from '../shared/types.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { verifyAtomicClaims } from '../verifier/claimVerifier.js';
import {
  DYNAMIC_ABLATION_PRESETS,
  computeAblationRowFromOutcomes,
} from './adversarialFuzzer.js';

function resolveDatasetPath(): string {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(process.cwd(), 'data/external-advisories-eval.json'),
    path.resolve(__dirname, '../../data/external-advisories-eval.json'),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    throw new Error('Missing data/external-advisories-eval.json evaluation dataset');
  }
  return found;
}

export function loadExternalAdvisoryDataset(): { datasetPath: string; items: ExternalAdvisoryEvalItem[] } {
  const datasetPath = resolveDatasetPath();
  const items = JSON.parse(fs.readFileSync(datasetPath, 'utf-8')) as ExternalAdvisoryEvalItem[];
  return { datasetPath, items };
}

function evaluateSplit(
  split: ExternalAdvisorySplitReport['split'],
  items: ExternalAdvisoryEvalItem[],
): ExternalAdvisorySplitReport {
  const dynamicAblation: DynamicAblationRow[] = DYNAMIC_ABLATION_PRESETS.map((preset) => {
    const outcomes = items.map((item) => {
      const res = verifyAtomicClaims([item.claim], item.architectureId, item.ocTier, preset.options);
      const vc = res.verifiedClaims[0];
      const blocked = vc.verdict === 'REJECTED';
      const firstFail = vc.gates.find((g) => g.status === 'FAIL')?.gateId;
      return {
        isAdversarial: item.isGroundTruthFalse,
        blocked,
        primaryGate: firstFail,
      };
    });
    return computeAblationRowFromOutcomes(preset.levelId, preset.label, outcomes);
  });

  const missedFalseIds: string[] = [];
  const falsePositiveIds: string[] = [];
  for (const item of items) {
    const res = verifyAtomicClaims([item.claim], item.architectureId, item.ocTier);
    const blocked = res.verifiedClaims[0].verdict === 'REJECTED';
    if (item.isGroundTruthFalse && !blocked) missedFalseIds.push(item.id);
    if (!item.isGroundTruthFalse && blocked) falsePositiveIds.push(item.id);
  }

  return {
    split,
    totalClaims: items.length,
    falseClaims: items.filter((i) => i.isGroundTruthFalse).length,
    validClaims: items.filter((i) => !i.isGroundTruthFalse).length,
    dynamicAblation,
    fullVerifierMetrics: dynamicAblation[dynamicAblation.length - 1],
    missedFalseIds,
    falsePositiveIds,
  };
}

export function runExternalAdvisoryEvaluation(): ExternalAdvisoryEvalReport {
  const started = performance.now();
  const { datasetPath, items } = loadExternalAdvisoryDataset();
  const corpusRoot = getIntelCorpusStore().getCorpusMerkleRoot();

  const devItems = items.filter((i) => i.split === 'external_advisory_dev');
  const heldOutItems = items.filter((i) => i.split === 'held_out_eval');

  return {
    datasetPath,
    corpusMerkleRoot: corpusRoot,
    totalClaims: items.length,
    devSplit: evaluateSplit('external_advisory_dev', devItems),
    heldOutSplit: evaluateSplit('held_out_eval', heldOutItems),
    combined: evaluateSplit('combined', items),
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
