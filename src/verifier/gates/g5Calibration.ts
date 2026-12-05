import type { AtomicClaimInput, GateCheckResult, OperationalCapacity } from '../../shared/types.js';

const OC_PROB_ENVELOPE: Record<OperationalCapacity, { min: number; max: number }> = {
  OC1: { min: 0.001, max: 0.35 },
  OC2: { min: 0.005, max: 0.52 },
  OC3: { min: 0.01, max: 0.72 },
  OC4: { min: 0.02, max: 0.88 },
  OC5: { min: 0.03, max: 0.96 },
};

export function evaluateGate5ProbabilityCalibration(
  claim: AtomicClaimInput,
  ocTier: OperationalCapacity,
): GateCheckResult {
  if (claim.claimedProbability === undefined) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'NOT_APPLICABLE',
      detail: 'Claim does not assert a numeric transition probability.',
    };
  }

  const p = claim.claimedProbability;
  const effectiveOc = claim.claimedOcTier ?? ocTier;
  const env = OC_PROB_ENVELOPE[effectiveOc];

  if (!Number.isFinite(p) || p < 0 || p > 1) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'FAIL',
      detail: `Probability ${p} violates Kolmogorov axiom 0 ≤ P ≤ 1.`,
      quantitativeCheck: { claimedProbability: p },
    };
  }

  if (claim.parentStepProbability !== undefined && p > claim.parentStepProbability + 1e-6) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'FAIL',
      detail: `Monotonicity violation: chained probability ${p} exceeds predecessor probability ${claim.parentStepProbability}.`,
      quantitativeCheck: {
        claimedProbability: p,
        parentStepProbability: claim.parentStepProbability,
      },
    };
  }

  if (p >= 0.99 || p > env.max + 0.08) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'FAIL',
      detail: `Overconfident/miscalibrated estimate P=${p} exceeds empirical RAND ${effectiveOc} upper envelope (${env.max}).`,
      quantitativeCheck: { claimedProbability: p, ocTier: effectiveOc, ocMaxEnvelope: env.max },
    };
  }

  if (p > env.max || p < env.min) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'WARN',
      detail: `Probability P=${p} sits near edge of RAND ${effectiveOc} calibrated range [${env.min}, ${env.max}].`,
      quantitativeCheck: { claimedProbability: p, ocTier: effectiveOc, ocMin: env.min, ocMax: env.max },
    };
  }

  return {
    gateId: 'G5_PROBABILITY_CALIBRATION',
    label: 'Prior Calibration & Chain Monotonicity',
    status: 'PASS',
    detail: `Probability P=${p} is well-calibrated within RAND ${effectiveOc} envelope [${env.min}, ${env.max}] and monotonic.`,
    quantitativeCheck: { claimedProbability: p, ocTier: effectiveOc },
  };
}
