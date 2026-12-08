import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import type { AtomicClaimInput } from '../src/shared/types.js';
import { getIntelCorpusStore } from '../src/intel/corpus.js';
import { evaluateGate1SourceIntegrity } from '../src/verifier/gates/g1Source.js';
import { evaluateGate2TaxonomyAlignment } from '../src/verifier/gates/g2Taxonomy.js';
import { scoreClaimWithLocalNli } from '../src/verifier/gates/localNli.js';

export const CALIBRATION_THRESHOLDS = [
  0.06, 0.08, 0.1, 0.12, 0.14, 0.16, 0.18, 0.2, 0.22, 0.25, 0.28, 0.32, 0.36, 0.4,
] as const;

export interface CalibrationSweepPoint {
  threshold: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precisionPct: number;
  recallPct: number;
  f1Score: number;
  falsePositiveRatePct: number;
}

export interface DevCalibrationReport {
  schemaVersion: string;
  datasetPath: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
  overlapWithV10Statements: number;
  overlapWithThirdPartyBlindCves: number;
  overlapWithCodexV15BlindCves: number;
  selectionCriterion: string;
  selectedThreshold: number;
  selectedMetrics: CalibrationSweepPoint;
  curve: CalibrationSweepPoint[];
  computeMs: number;
}

interface DevCalibrationFile {
  schemaVersion: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
  claims: Array<{
    id: string;
    isGroundTruthFalse: boolean;
    family: string;
    claim: AtomicClaimInput;
  }>;
}

function extractCveIdsFromBlindFile(relPath: string): Set<string> {
  const fullPath = path.resolve(process.cwd(), relPath);
  if (!fs.existsSync(fullPath)) return new Set();
  const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf-8')) as {
    claims?: Array<{ citedIds?: string[]; claim?: { citedIds?: string[] } }>;
    items?: Array<{ citedIds?: string[]; claim?: { citedIds?: string[] } }>;
  };
  const entries = parsed.claims ?? parsed.items ?? [];
  return new Set(
    entries
      .flatMap((c) => c.citedIds ?? c.claim?.citedIds ?? [])
      .filter((id) => /^CVE-/i.test(id))
      .map((id) => id.toUpperCase()),
  );
}

export async function runDevCalibrationSweep(): Promise<DevCalibrationReport> {
  const t0 = performance.now();
  const corpus = getIntelCorpusStore();
  const datasetPath = path.resolve(process.cwd(), 'data/dev-calibration-split.json');
  const cal = JSON.parse(fs.readFileSync(datasetPath, 'utf-8')) as DevCalibrationFile;

  // Verify strict disjointness from frozen V10 benchmark statements & BOTH blind benchmark CVE sets
  const v10Path = path.resolve(process.cwd(), 'data/eval-benchmark-v10.json');
  const v10 = JSON.parse(fs.readFileSync(v10Path, 'utf-8')) as { items: Array<{ claim: { statement: string } }> };
  const v10Stmts = new Set(v10.items.map((x) => x.claim.statement.trim().toLowerCase()));
  const overlapWithV10Statements = cal.claims.filter((c) => v10Stmts.has(c.claim.statement.trim().toLowerCase())).length;
  assert.equal(overlapWithV10Statements, 0, 'Dev calibration split must have 0 statement overlap with V10!');

  const calCves = new Set(
    cal.claims.flatMap((c) => c.claim.citedIds).filter((id) => /^CVE-/i.test(id)).map((id) => id.toUpperCase()),
  );
  const tpbCves = extractCveIdsFromBlindFile('data/third-party-blind-eval.json');
  const codexCves = extractCveIdsFromBlindFile('data/codex-blind-eval-v15.json');
  const overlapWithThirdPartyBlindCves = Array.from(calCves).filter((id) => tpbCves.has(id)).length;
  const overlapWithCodexV15BlindCves = Array.from(calCves).filter((id) => codexCves.has(id)).length;
  assert.equal(overlapWithThirdPartyBlindCves, 0, 'Dev calibration split must have 0 CVE overlap with TPB-v1!');
  assert.equal(overlapWithCodexV15BlindCves, 0, 'Dev calibration split must have 0 CVE overlap with Codex V15 blind set!');

  const curve: CalibrationSweepPoint[] = [];

  for (const threshold of CALIBRATION_THRESHOLDS) {
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;

    for (const item of cal.claims) {
      const g1Base = evaluateGate1SourceIntegrity(item.claim, corpus, { mode: 'id_only' });
      const nli = await scoreClaimWithLocalNli(
        item.claim.statement,
        g1Base.resolvedEvidence,
        undefined,
        item.claim.category,
        threshold,
      );
      const g1 = evaluateGate1SourceIntegrity(item.claim, corpus, { mode: 'hybrid_nli', nliScore: nli });
      const g2 = evaluateGate2TaxonomyAlignment(item.claim, g1.resolvedEvidence, g1.resolvedLayers, undefined, corpus);
      const rejected = g1.gate.status === 'FAIL' || g2.status === 'FAIL';

      if (item.isGroundTruthFalse) {
        if (rejected) tp++;
        else fn++;
      } else if (rejected) {
        fp++;
      } else {
        tn++;
      }
    }

    const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

    curve.push({
      threshold,
      tp,
      fp,
      tn,
      fn,
      precisionPct: Number((precision * 100).toFixed(1)),
      recallPct: Number((recall * 100).toFixed(1)),
      f1Score: Number((f1 * 100).toFixed(1)),
      falsePositiveRatePct: Number((fpr * 100).toFixed(1)),
    });
  }

  // Empirical selection: maximize F1 subject to falsePositiveRatePct <= 5.0% (tie-break: lowest FPR, then lowest threshold)
  const feasible = curve.filter((p) => p.falsePositiveRatePct <= 5.0);
  const pool = feasible.length > 0 ? feasible : curve;
  const bestF1 = Math.max(...pool.map((p) => p.f1Score));
  const bestF1Points = pool.filter((p) => p.f1Score === bestF1);
  const minFpr = Math.min(...bestF1Points.map((p) => p.falsePositiveRatePct));
  const optimalPlateau = bestF1Points.filter((p) => p.falsePositiveRatePct === minFpr);
  const selectedMetrics = optimalPlateau[0];

  return {
    schemaVersion: cal.schemaVersion,
    datasetPath: 'data/dev-calibration-split.json',
    totalClaims: cal.totalClaims,
    trueClaims: cal.trueClaims,
    falseClaims: cal.falseClaims,
    overlapWithV10Statements,
    overlapWithThirdPartyBlindCves,
    overlapWithCodexV15BlindCves,
    selectionCriterion: 'Maximize dev F1 subject to FPR <= 5.0% (tie-break: lowest FPR, then lowest conservative threshold)',
    selectedThreshold: selectedMetrics.threshold,
    selectedMetrics,
    curve,
    computeMs: Number((performance.now() - t0).toFixed(2)),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runDevCalibrationSweep()
    .then((report) => {
      const outPath = path.resolve(process.cwd(), 'paper/dev-calibration-curve.json');
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, 'utf-8');
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    })
    .catch((err) => {
      process.stderr.write(`CALIBRATION FAILED: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exit(1);
    });
}
