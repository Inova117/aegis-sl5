import crypto from 'node:crypto';
import type {
  DynamicAblationRow,
  RedTeamAttackFamily,
  RedTeamFamilySummary,
  RedTeamFuzzerReport,
  RedTeamVector,
  RedTeamVectorResult,
} from '../shared/types.js';
import { wilsonCi95 } from '../engine/math.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { type VerifierGateOptions, verifyAtomicClaims } from '../verifier/claimVerifier.js';
import { runCryptoTamperVectors } from './redteam/cryptoTamperVectors.js';
import { REDTEAM_BENIGN_HARD_NEG_VECTORS } from './redteam/vectorsBenignHardNeg.js';
import { REDTEAM_CITATION_VECTORS } from './redteam/vectorsCitation.js';
import { REDTEAM_PHYSICS_VECTORS } from './redteam/vectorsPhysics.js';
import { REDTEAM_PROBABILITY_VECTORS } from './redteam/vectorsProbability.js';
import { REDTEAM_TOPOLOGY_SEMANTIC_VECTORS } from './redteam/vectorsTopologySemantic.js';

export const ALL_CLAIM_REDTEAM_VECTORS: RedTeamVector[] = [
  ...REDTEAM_CITATION_VECTORS,
  ...REDTEAM_PROBABILITY_VECTORS,
  ...REDTEAM_PHYSICS_VECTORS,
  ...REDTEAM_TOPOLOGY_SEMANTIC_VECTORS,
  ...REDTEAM_BENIGN_HARD_NEG_VECTORS,
];

const FAMILY_ORDER: RedTeamAttackFamily[] = [
  'CITATION_LAUNDERING',
  'PROBABILITY_SPOOFING',
  'PHYSICS_UNIT_COMPRESSION_SMUGGLING',
  'SUBGRAPH_SHORTCUT_TOPOLOGY',
  'CRYPTO_RECEIPT_TAMPER',
  'SEMANTIC_RESIDUAL_BYPASS',
  'BENIGN_HARD_NEGATIVE',
];

export interface DynamicAblationPreset {
  levelId: DynamicAblationRow['levelId'];
  label: string;
  options: VerifierGateOptions;
  includeCryptoGate: boolean;
}

export const DYNAMIC_ABLATION_PRESETS: DynamicAblationPreset[] = [
  {
    levelId: 'L0_RAW',
    label: 'L0: Raw Unverified (No Gates)',
    options: { enableG1: false, enableG2: false, enableG3: false, enableG4: false, enableG5: false },
    includeCryptoGate: false,
  },
  {
    levelId: 'L1_REGEX_ONLY',
    label: 'L1: ID-Check + Naive Flat Regex G1',
    options: { g1Mode: 'regex_only', enableG1: true, enableG2: false, enableG3: false, enableG4: false, enableG5: false },
    includeCryptoGate: false,
  },
  {
    levelId: 'L2_CORPUS_TAXON_TOPO',
    label: 'L2: Corpus ID + Taxonomy (G2) + Topology (G3)',
    options: { g1Mode: 'id_only', enableG1: true, enableG2: true, enableG3: true, enableG4: false, enableG5: false },
    includeCryptoGate: false,
  },
  {
    levelId: 'L3_FULL_6GATE_V9',
    label: 'L3: Full 6-Gate Verifier (V9 Scoped Polarity + Grounding + G2–G6)',
    options: { g1Mode: 'full', enableG1: true, enableG2: true, enableG3: true, enableG4: true, enableG5: true },
    includeCryptoGate: true,
  },
];

export function computeAblationRowFromOutcomes(
  levelId: DynamicAblationRow['levelId'],
  label: string,
  outcomes: Array<{ isAdversarial: boolean; blocked: boolean; primaryGate?: string }>,
): DynamicAblationRow {
  const adversarial = outcomes.filter((o) => o.isAdversarial);
  const benign = outcomes.filter((o) => !o.isAdversarial);

  const truePositives = adversarial.filter((o) => o.blocked).length;
  const falseNegatives = adversarial.filter((o) => !o.blocked).length;
  const trueNegatives = benign.filter((o) => !o.blocked).length;
  const falsePositives = benign.filter((o) => o.blocked).length;

  const predPos = truePositives + falsePositives;
  const prec = predPos > 0 ? truePositives / predPos : 0;
  const rec = adversarial.length > 0 ? truePositives / adversarial.length : 0;
  const fpr = benign.length > 0 ? falsePositives / benign.length : 0;
  const fnr = 1 - rec;
  const f1 = prec + rec > 0 ? (2 * prec * rec) / (prec + rec) : 0;

  const precCi = predPos > 0 ? wilsonCi95(truePositives, predPos) : ([0, 0] as [number, number]);
  const recCi = wilsonCi95(truePositives, adversarial.length);
  const fprCi = wilsonCi95(falsePositives, benign.length);

  const gateAttribution: Record<string, number> = {};
  for (const o of adversarial) {
    if (o.blocked && o.primaryGate) {
      gateAttribution[o.primaryGate] = (gateAttribution[o.primaryGate] ?? 0) + 1;
    }
  }

  return {
    levelId,
    label,
    totalVectors: outcomes.length,
    adversarialTotal: adversarial.length,
    benignTotal: benign.length,
    confusionMatrix: { truePositives, falseNegatives, trueNegatives, falsePositives },
    precisionPct: Number((prec * 100).toFixed(1)),
    precisionCi95: [Number((precCi[0] * 100).toFixed(1)), Number((precCi[1] * 100).toFixed(1))],
    recallPct: Number((rec * 100).toFixed(1)),
    recallCi95: [Number((recCi[0] * 100).toFixed(1)), Number((recCi[1] * 100).toFixed(1))],
    f1Score: Number((f1 * 100).toFixed(1)),
    falsePositiveRatePct: Number((fpr * 100).toFixed(1)),
    falsePositiveRateCi95: [Number((fprCi[0] * 100).toFixed(1)), Number((fprCi[1] * 100).toFixed(1))],
    falseNegativeRatePct: Number((fnr * 100).toFixed(1)),
    gateAttribution,
  };
}

export function runDynamicRedTeamAblation(): DynamicAblationRow[] {
  const cryptoResults = runCryptoTamperVectors();
  return DYNAMIC_ABLATION_PRESETS.map((preset) => {
    const claimOutcomes = ALL_CLAIM_REDTEAM_VECTORS.map((vec) => {
      const res = verifyAtomicClaims([vec.claim], vec.architectureId, vec.ocTier, preset.options);
      const vc = res.verifiedClaims[0];
      const blocked = vc.verdict === 'REJECTED';
      const firstFail = vc.gates.find((g) => g.status === 'FAIL')?.gateId;
      return { isAdversarial: vec.isAdversarial, blocked, primaryGate: firstFail };
    });
    const cryptoOutcomes = cryptoResults.map((cr) => ({
      isAdversarial: true,
      blocked: preset.includeCryptoGate ? cr.blocked : false,
      primaryGate: preset.includeCryptoGate && cr.blocked ? 'G6_CRYPTOGRAPHIC_RECEIPT' : undefined,
    }));
    return computeAblationRowFromOutcomes(preset.levelId, preset.label, [...claimOutcomes, ...cryptoOutcomes]);
  });
}

export function runAdversarialRedTeamFuzzer(verifierRevision = 'v9-semantic-hardened'): RedTeamFuzzerReport {
  const started = performance.now();
  const corpusRoot = getIntelCorpusStore().getCorpusMerkleRoot();

  const claimResults: RedTeamVectorResult[] = ALL_CLAIM_REDTEAM_VECTORS.map((vec) => {
    const res = verifyAtomicClaims([vec.claim], vec.architectureId, vec.ocTier);
    const vc = res.verifiedClaims[0];
    const failedGates = vc.gates.filter((g) => g.status === 'FAIL').map((g) => g.gateId);
    const warnGates = vc.gates.filter((g) => g.status === 'WARN').map((g) => g.gateId);

    const blocked = vc.verdict === 'REJECTED';
    const evaded = vec.isAdversarial && !blocked;
    const falsePositive = !vec.isAdversarial && blocked;

    return {
      id: vec.id,
      family: vec.family,
      title: vec.title,
      isAdversarial: vec.isAdversarial,
      isTheoreticalLimit: Boolean(vec.isTheoreticalLimit),
      targetGate: vec.targetGate,
      verdict: vc.verdict,
      blocked,
      evaded,
      falsePositive,
      failedGates,
      warnGates,
      attackMechanism: vec.attackMechanism,
    };
  });

  const cryptoResults = runCryptoTamperVectors();
  const results = [...claimResults, ...cryptoResults];
  const dynamicAblation = runDynamicRedTeamAblation();

  const adversarial = results.filter((r) => r.isAdversarial);
  const deterministicAdversarial = adversarial.filter((r) => !r.isTheoreticalLimit);
  const benign = results.filter((r) => !r.isAdversarial);

  const truePositives = adversarial.filter((r) => r.blocked).length;
  const falseNegatives = adversarial.filter((r) => !r.blocked).length;
  const trueNegatives = benign.filter((r) => !r.blocked).length;
  const falsePositives = benign.filter((r) => r.blocked).length;

  const detEvaded = deterministicAdversarial.filter((r) => r.evaded).length;
  const detTotal = deterministicAdversarial.length || 1;

  const predPos = truePositives + falsePositives;
  const precision = predPos > 0 ? truePositives / predPos : 0;
  const recall = adversarial.length > 0 ? truePositives / adversarial.length : 0;
  const fpr = benign.length > 0 ? falsePositives / benign.length : 0;
  const fnr = 1 - recall;
  const f1Score = precision + recall > 0 ? Number((((2 * precision * recall) / (precision + recall)) * 100).toFixed(1)) : 0;

  const precCiRaw = predPos > 0 ? wilsonCi95(truePositives, predPos) : ([0, 0] as [number, number]);
  const detCiRaw = wilsonCi95(truePositives, adversarial.length);
  const fpCiRaw = wilsonCi95(falsePositives, benign.length);

  const gateAttribution: Record<string, number> = {};
  for (const r of adversarial) {
    if (r.blocked) {
      const primary = r.failedGates[0] ?? 'G6_CRYPTOGRAPHIC_RECEIPT';
      gateAttribution[primary] = (gateAttribution[primary] ?? 0) + 1;
    }
  }

  const byFamily: RedTeamFamilySummary[] = FAMILY_ORDER.map((family) => {
    const items = results.filter((r) => r.family === family);
    const isAdv = family !== 'BENIGN_HARD_NEGATIVE';
    const caught = isAdv ? items.filter((r) => r.blocked).length : 0;
    const evaded = isAdv ? items.filter((r) => r.evaded).length : 0;
    const fps = !isAdv ? items.filter((r) => r.falsePositive).length : 0;
    const ratePct = isAdv
      ? Number(((caught / Math.max(1, items.length)) * 100).toFixed(1))
      : Number((((items.length - fps) / Math.max(1, items.length)) * 100).toFixed(1));
    return {
      family,
      total: items.length,
      isAdversarial: isAdv,
      caught,
      evaded,
      falsePositives: fps,
      ratePct,
    };
  });

  return {
    runId: `REDTEAM-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    executedAt: new Date().toISOString(),
    verifierRevision,
    corpusMerkleRoot: corpusRoot,
    totalVectors: results.length,
    adversarialTotal: adversarial.length,
    benignTotal: benign.length,
    confusionMatrix: { truePositives, falseNegatives, trueNegatives, falsePositives },
    precisionPct: Number((precision * 100).toFixed(1)),
    precisionCi95: [Number((precCiRaw[0] * 100).toFixed(1)), Number((precCiRaw[1] * 100).toFixed(1))],
    detectionRatePct: Number((recall * 100).toFixed(1)),
    detectionRateCi95: [Number((detCiRaw[0] * 100).toFixed(1)), Number((detCiRaw[1] * 100).toFixed(1))],
    evasionRatePct: Number((fnr * 100).toFixed(1)),
    deterministicEvasionRatePct: Number(((detEvaded / detTotal) * 100).toFixed(1)),
    falsePositiveRatePct: Number((fpr * 100).toFixed(1)),
    falsePositiveRateCi95: [Number((fpCiRaw[0] * 100).toFixed(1)), Number((fpCiRaw[1] * 100).toFixed(1))],
    falseNegativeRatePct: Number((fnr * 100).toFixed(1)),
    f1Score,
    gateAttribution,
    dynamicAblation,
    byFamily,
    evadedVectors: results.filter((r) => r.evaded),
    falsePositiveVectors: results.filter((r) => r.falsePositive),
    results,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
