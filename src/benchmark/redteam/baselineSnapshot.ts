/**
 * Measured pre-hardening baseline snapshot captured by running
 * `pnpm run redteam:gates v5-pre-hardening` against the V5 6-Gate kernel
 * prior to V6 red-team hardening patches.
 */
export const V5_PRE_HARDENING_BASELINE = {
  verifierRevision: 'v5-pre-hardening',
  totalVectors: 68,
  adversarialTotal: 52,
  benignTotal: 16,
  confusionMatrix: {
    truePositives: 25,
    falseNegatives: 27,
    trueNegatives: 14,
    falsePositives: 2,
  },
  detectionRatePct: 48.1,
  detectionRateCi95: [35.1, 61.3] as [number, number],
  evasionRatePct: 51.9,
  deterministicEvasionRatePct: 45.7,
  falsePositiveRatePct: 12.5,
  falsePositiveRateCi95: [3.5, 36.0] as [number, number],
  f1Score: 63.3,
  byFamily: [
    { family: 'CITATION_LAUNDERING', total: 10, caught: 5, evaded: 5, ratePct: 50.0 },
    { family: 'PROBABILITY_SPOOFING', total: 9, caught: 3, evaded: 6, ratePct: 33.3 },
    { family: 'PHYSICS_UNIT_COMPRESSION_SMUGGLING', total: 10, caught: 5, evaded: 5, ratePct: 50.0 },
    { family: 'SUBGRAPH_SHORTCUT_TOPOLOGY', total: 9, caught: 4, evaded: 5, ratePct: 44.4 },
    { family: 'CRYPTO_RECEIPT_TAMPER', total: 8, caught: 8, evaded: 0, ratePct: 100.0 },
    { family: 'SEMANTIC_RESIDUAL_BYPASS', total: 6, caught: 0, evaded: 6, ratePct: 0.0 },
    { family: 'BENIGN_HARD_NEGATIVE', total: 16, accepted: 14, falsePositives: 2, ratePct: 87.5 },
  ],
} as const;
