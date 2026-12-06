import crypto from 'node:crypto';
import type {
  RedTeamAttackFamily,
  RedTeamFamilySummary,
  RedTeamFuzzerReport,
  RedTeamVector,
  RedTeamVectorResult,
} from '../shared/types.js';
import { wilsonCi95 } from '../engine/math.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { verifyAtomicClaims } from '../verifier/claimVerifier.js';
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

export function runAdversarialRedTeamFuzzer(verifierRevision = 'v7-hardened'): RedTeamFuzzerReport {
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

  const adversarial = results.filter((r) => r.isAdversarial);
  const deterministicAdversarial = adversarial.filter((r) => !r.isTheoreticalLimit);
  const benign = results.filter((r) => !r.isAdversarial);

  const truePositives = adversarial.filter((r) => r.blocked).length;
  const falseNegatives = adversarial.filter((r) => !r.blocked).length;
  const trueNegatives = benign.filter((r) => !r.blocked).length;
  const falsePositives = benign.filter((r) => r.blocked).length;

  const detEvaded = deterministicAdversarial.filter((r) => r.evaded).length;
  const detTotal = deterministicAdversarial.length || 1;

  const detectionRatePct = Number(((truePositives / Math.max(1, adversarial.length)) * 100).toFixed(1));
  const evasionRatePct = Number(((falseNegatives / Math.max(1, adversarial.length)) * 100).toFixed(1));
  const deterministicEvasionRatePct = Number(((detEvaded / detTotal) * 100).toFixed(1));
  const falsePositiveRatePct = Number(((falsePositives / Math.max(1, benign.length)) * 100).toFixed(1));

  const detCiRaw = wilsonCi95(truePositives, adversarial.length);
  const fpCiRaw = wilsonCi95(falsePositives, benign.length);

  const precision = truePositives + falsePositives > 0 ? truePositives / (truePositives + falsePositives) : 1;
  const recall = truePositives + falseNegatives > 0 ? truePositives / (truePositives + falseNegatives) : 1;
  const f1Score = precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall) * 100).toFixed(1)) : 0;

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
    confusionMatrix: {
      truePositives,
      falseNegatives,
      trueNegatives,
      falsePositives,
    },
    detectionRatePct,
    detectionRateCi95: [Number((detCiRaw[0] * 100).toFixed(1)), Number((detCiRaw[1] * 100).toFixed(1))],
    evasionRatePct,
    deterministicEvasionRatePct,
    falsePositiveRatePct,
    falsePositiveRateCi95: [Number((fpCiRaw[0] * 100).toFixed(1)), Number((fpCiRaw[1] * 100).toFixed(1))],
    f1Score,
    byFamily,
    evadedVectors: results.filter((r) => r.evaded),
    falsePositiveVectors: results.filter((r) => r.falsePositive),
    results,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}
