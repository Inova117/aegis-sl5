import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { FRONTIER_TRAINING_ARCH } from '../src/engine/architectures/frontierTraining.js';
import { runThreatIntelligencePipeline } from '../src/llm/pipeline.js';
import type { AtomicClaimInput, VerifiedClaim } from '../src/shared/types.js';

interface BlindClaim {
  id: string;
  category: string;
  expectedVerdict: 'VERIFIED' | 'REJECTED';
  claimText: string;
  citedIds: string[];
  groundTruthRationale: string;
}

interface BlindBenchmark {
  benchmarkId: string;
  authoredBy: string;
  verifierInspected: boolean;
  verifierFreezeCommit: string;
  frozenAt: string;
  claimsSha256: string;
  claims: BlindClaim[];
}

type Layer = AtomicClaimInput['targetLayer'];

interface LayerCatalog {
  cisaKevs: Array<{ cveID: string; mappedLayers: Layer[] }>;
  attackTechniques: Array<{ id: string; applicableLayers: Layer[] }>;
}

type Outcome = BlindClaim & {
  actualVerdict: VerifiedClaim['verdict'];
  sourceGate?: Pick<VerifiedClaim['gates'][number], 'status' | 'quantitativeCheck'>;
};

const FROZEN_COMMIT = '2e66af336300b71b982f4d11121d6bb71984b295';
const CLAIMS_SHA256 = '48ce652ae8f219769550b4432a2d43569359bd8b267dd736c913e3cd299c4045';
const root = new URL('../', import.meta.url);
const benchmarkFile = new URL('data/codex-blind-eval-v16.json', root);
const corpusFile = new URL('data/verified-intel/corpus.json', root);
const reportFile = new URL('paper/codex-blind-results-v16.json', root);

function canonicalize(_key: string, value: unknown): unknown {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return value;
  const entries = Object.entries(value as Record<string, unknown>);
  entries.sort(([left], [right]) => (left < right ? -1 : Number(left > right)));
  return Object.fromEntries(entries);
}

function git(...args: string[]): string {
  return execFileSync('git', args, { cwd: fileURLToPath(root), encoding: 'utf8' }).trim();
}

function ratio(numerator: number, denominator: number): number | null {
  return denominator > 0 ? numerator / denominator : null;
}

function wilson95(successes: number, trials: number): [number, number] | null {
  if (trials === 0) return null;
  const proportion = successes / trials;
  const z = 1.959963984540054;
  const correction = z ** 2 / trials;
  const center = proportion + correction / 2;
  const margin = z * Math.sqrt((proportion * (1 - proportion) + correction / 4) / trials);
  return [
    Math.max(0, (center - margin) / (1 + correction)),
    Math.min(1, (center + margin) / (1 + correction)),
  ];
}

function scoringMetrics(tp: number, fp: number, fn: number) {
  // F1 = 2J/(1 + J), where J is TP/(TP + FP + FN).
  const jaccardInterval = wilson95(tp, tp + fp + fn);
  const toF1 = (bound: number) => (2 * bound) / (1 + bound);
  return {
    precision: { value: ratio(tp, tp + fp), ci95: wilson95(tp, tp + fp) },
    recall: { value: ratio(tp, tp + fn), ci95: wilson95(tp, tp + fn) },
    f1: {
      value: ratio(2 * tp, 2 * tp + fp + fn),
      ci95: jaccardInterval && [toF1(jaccardInterval[0]), toF1(jaccardInterval[1])],
    },
  };
}

function summarize(outcomes: Outcome[]) {
  const trueCases = outcomes.filter(({ expectedVerdict }) => expectedVerdict === 'VERIFIED');
  const falseCases = outcomes.filter(({ expectedVerdict }) => expectedVerdict === 'REJECTED');
  const missedIds = trueCases
    .filter(({ actualVerdict }) => actualVerdict !== 'VERIFIED')
    .map(({ id }) => id);
  const falsePositiveIds = falseCases
    .filter(({ actualVerdict }) => actualVerdict === 'VERIFIED')
    .map(({ id }) => id);
  const partialIds = outcomes.filter(({ actualVerdict }) => actualVerdict === 'PARTIAL').map(({ id }) => id);
  const tp = trueCases.length - missedIds.length;
  const fn = missedIds.length;
  const tn = falseCases.length - falsePositiveIds.length;
  const fp = falsePositiveIds.length;
  const strictMatches = outcomes.filter(({ expectedVerdict, actualVerdict }) => expectedVerdict === actualVerdict).length;
  return {
    totalClaims: outcomes.length,
    confusionMatrix: { tp, fp, tn, fn },
    confusionMatrixRates: {
      tp: { value: ratio(tp, tp + fn), ci95: wilson95(tp, tp + fn) },
      fp: { value: ratio(fp, fp + tn), ci95: wilson95(fp, fp + tn) },
      tn: { value: ratio(tn, fp + tn), ci95: wilson95(tn, fp + tn) },
      fn: { value: ratio(fn, tp + fn), ci95: wilson95(fn, tp + fn) },
    },
    hallucinationDetection: {
      confusionMatrix: { tp: tn, fp: fn, tn: tp, fn: fp },
      metrics: scoringMetrics(tn, fn, fp),
    },
    metrics: {
      ...scoringMetrics(tp, fp, fn),
      falseRejectionRate: { value: ratio(fn, tp + fn), ci95: wilson95(fn, tp + fn) },
      accuracy: { value: ratio(tp + tn, outcomes.length), ci95: wilson95(tp + tn, outcomes.length) },
      falsePositiveRate: { value: ratio(fp, fp + tn), ci95: wilson95(fp, fp + tn) },
      exactVerdictAgreement: { value: ratio(strictMatches, outcomes.length), ci95: wilson95(strictMatches, outcomes.length) },
    },
    verdictCounts: { verified: tp + fp, partial: partialIds.length, rejected: outcomes.length - tp - fp - partialIds.length },
    missedIds,
    falsePositiveIds,
    partialIds,
  };
}

async function main(): Promise<void> {
  assert(!existsSync(reportFile), 'A report already exists for this frozen benchmark.');
  const benchmark = JSON.parse(await readFile(benchmarkFile, 'utf8')) as BlindBenchmark;
  const { claims } = benchmark;
  const runCommit = git('rev-parse', 'HEAD');
  assert.equal(benchmark.verifierFreezeCommit, FROZEN_COMMIT);
  const frozenDiff = execFileSync('git', ['diff', FROZEN_COMMIT, 'HEAD', '--', 'src/', 'data/verified-intel/'], {
    cwd: fileURLToPath(root),
  });
  assert.equal(frozenDiff.byteLength, 0);
  git('diff', '--quiet', FROZEN_COMMIT, '--', 'src/', 'data/verified-intel/');
  git('diff', '--quiet', 'HEAD', '--', 'data/codex-blind-eval-v16.json');
  const claimsSha256 = createHash('sha256').update(JSON.stringify(claims, canonicalize)).digest('hex');
  assert.equal(claimsSha256, CLAIMS_SHA256);
  assert.equal(claimsSha256, benchmark.claimsSha256);
  assert.equal(claims.length, 120);
  assert.equal(claims.filter(({ expectedVerdict }) => expectedVerdict === 'VERIFIED').length, 60);
  assert.equal(claims.filter(({ expectedVerdict }) => expectedVerdict === 'REJECTED').length, 60);

  const corpus = JSON.parse(await readFile(corpusFile, 'utf8')) as LayerCatalog;
  const layers = new Map([
    ...corpus.cisaKevs.map(({ cveID, mappedLayers }) => [cveID, mappedLayers] as const),
    ...corpus.attackTechniques.map(({ id, applicableLayers }) => [id, applicableLayers] as const),
  ]);
  const category = 'INITIAL_ACCESS';
  const ocTier = 'OC4';
  const architectureId = FRONTIER_TRAINING_ARCH.id;
  const customClaims = claims.map(({ id, claimText, citedIds }): AtomicClaimInput => {
    const targetLayer = citedIds.flatMap((ref) => layers.get(ref) ?? [])[0];
    assert(targetLayer, `No layer in the frozen corpus for ${id}`);
    return { id, statement: claimText, category, citedIds, targetLayer };
  });

  const evaluatedAt = new Date().toISOString();
  const dossier = await runThreatIntelligencePipeline({
    title: benchmark.benchmarkId,
    rawText: claims.map(({ claimText }) => claimText).join('\n'),
    provider: 'deterministic',
    architectureId,
    ocTier,
    customClaims,
    persist: false,
  });
  assert.equal(dossier.claims.length, claims.length);
  const verified = new Map(dossier.claims.map((result) => [result.claim.id, result]));
  assert.equal(verified.size, claims.length);
  const outcomes = claims.map((claim): Outcome => {
    const result = verified.get(claim.id);
    assert(result, `No production verdict for ${claim.id}`);
    assert.equal(result.claim.statement, claim.claimText);
    assert.deepEqual(result.claim.citedIds, claim.citedIds);
    const sourceGate = result.gates.find(({ gateId }) => gateId === 'G1_SOURCE_INTEGRITY');
    return {
      ...claim,
      actualVerdict: result.verdict,
      sourceGate: sourceGate && { status: sourceGate.status, quantitativeCheck: sourceGate.quantitativeCheck },
    };
  });

  const categories = [...new Set(claims.map(({ category: claimCategory }) => claimCategory))].sort();
  const report = {
    benchmarkId: benchmark.benchmarkId,
    authoredBy: benchmark.authoredBy,
    verifierInspected: benchmark.verifierInspected,
    verifierFreezeCommit: FROZEN_COMMIT,
    runCommit,
    frozenAt: benchmark.frozenAt,
    evaluatedAt,
    claimsSha256,
    hashVerified: true,
    frozenDiffBytes: frozenDiff.byteLength,
    productionPipelineMode: dossier.mode,
    modelUsed: dossier.modelUsed,
    computeMs: dossier.computeMs,
    corpusMerkleRoot: dossier.corpusMerkleRoot,
    settings: {
      architectureId,
      ocTier,
      category,
      targetLayer: 'First mapped layer of the first cited KEV or ATT&CK technique with a mapped layer.',
      scoring: 'VERIFIED is acceptance. REJECTED and PARTIAL are non-acceptance, scored as positive for hallucination detection. Exact verdict agreement and PARTIAL counts are reported separately.',
      intervals: 'Wilson 95% intervals for proportions. The F1 interval transforms the Wilson interval for TP/(TP+FP+FN). Undefined proportions and their intervals are null.',
    },
    ...summarize(outcomes),
    byCategory: categories.map((name) => ({
      category: name,
      ...summarize(outcomes.filter(({ category: claimCategory }) => claimCategory === name)),
    })),
    outcomes: outcomes.map(({ id, category: claimCategory, expectedVerdict, actualVerdict, sourceGate }) => ({
      id,
      category: claimCategory,
      expectedVerdict,
      actualVerdict,
      sourceGate,
    })),
  };
  await writeFile(reportFile, `${JSON.stringify(report, null, 2)}\n`, { flag: 'wx' });
  process.stdout.write(`Recorded ${outcomes.length} verdicts in ${fileURLToPath(reportFile)}\n`);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
  process.exitCode = 1;
});
