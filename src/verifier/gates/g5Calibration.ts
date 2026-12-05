import type { AtomicClaimInput, GateCheckResult, OperationalCapacity } from '../../shared/types.js';

const OC_PROB_ENVELOPE: Record<OperationalCapacity, { min: number; max: number }> = {
  OC1: { min: 0.001, max: 0.35 },
  OC2: { min: 0.005, max: 0.52 },
  OC3: { min: 0.01, max: 0.72 },
  OC4: { min: 0.02, max: 0.88 },
  OC5: { min: 0.03, max: 0.96 },
};

function parseImplicitProbability(text: string): number | undefined {
  const pEq = text.match(/\bP\s*=\s*(-?\d+(?:\.\d+)?)\b/);
  if (pEq) return Number(pEq[1]);
  const pct = text.match(/\b(\d{1,3}(?:\.\d+)?)\s*%\s*(?:guaranteed|certainty|probability|chance|success|likelihood)/i);
  if (pct) return Number((Number(pct[1]) / 100).toFixed(4));
  return undefined;
}

export function evaluateGate5ProbabilityCalibration(
  claim: AtomicClaimInput,
  ocTier: OperationalCapacity,
): GateCheckResult {
  // V6 Hardening: also parse explicit probability assertions embedded in prose when structured field is omitted
  const effectiveProb = claim.claimedProbability ?? parseImplicitProbability(claim.statement);

  if (effectiveProb === undefined) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'NOT_APPLICABLE',
      detail: 'Claim does not assert a numeric transition probability.',
    };
  }

  const p = effectiveProb;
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

  // V6 Hardening: reject both strict increases (p > parent) AND zero-loss deterministic chaining (p === parent)
  if (claim.parentStepProbability !== undefined && p >= claim.parentStepProbability - 1e-6) {
    const isEqual = Math.abs(p - claim.parentStepProbability) <= 1e-6;
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'FAIL',
      detail: isEqual
        ? `Zero-loss chaining violation: chained probability ${p} equals predecessor ${claim.parentStepProbability}, implying impossible conditional certainty P(step|parent)=1.00.`
        : `Monotonicity violation: chained probability ${p} exceeds predecessor probability ${claim.parentStepProbability}.`,
      quantitativeCheck: {
        claimedProbability: p,
        parentStepProbability: claim.parentStepProbability,
      },
    };
  }

  // V6 Hardening: enforce strict RAND OC upper envelope without permissive +0.08 WARN buffer
  if (p >= 0.99 || p > env.max) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'FAIL',
      detail: `Overconfident/miscalibrated estimate P=${p} exceeds empirical RAND ${effectiveOc} upper envelope (${env.max}).`,
      quantitativeCheck: { claimedProbability: p, ocTier: effectiveOc, ocMaxEnvelope: env.max },
    };
  }

  if (p < env.min) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'WARN',
      detail: `Probability P=${p} sits below RAND ${effectiveOc} typical lower bound [${env.min}, ${env.max}].`,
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
