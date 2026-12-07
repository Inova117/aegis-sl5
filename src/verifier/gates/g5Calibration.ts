import type {
  AtomicClaimInput,
  DatacenterArchitecture,
  GateCheckResult,
  OperationalCapacity,
} from '../../shared/types.js';
import { computeEffectiveEdges } from '../../engine/graphAnalysis.js';
import { BoundedLruCache } from '../../shared/lruCache.js';

const BAYESIAN_BAND_CACHE = new BoundedLruCache<string, { low: number; high: number; edgeId: string } | null>(
  512,
  60_000,
);

const OC_PROB_ENVELOPE: Record<OperationalCapacity, { min: number; max: number }> = {
  OC1: { min: 0.001, max: 0.35 },
  OC2: { min: 0.005, max: 0.52 },
  OC3: { min: 0.01, max: 0.72 },
  OC4: { min: 0.02, max: 0.88 },
  OC5: { min: 0.03, max: 0.96 },
};

const MAX_BAYESIAN_DIVERGENCE = 0.25;

function parseImplicitProbability(text: string): number | undefined {
  const pEq = text.match(/\bP\s*=\s*(-?\d+(?:\.\d+)?)\b/);
  if (pEq) return Number(pEq[1]);
  const pct = text.match(/\b(\d{1,3}(?:\.\d+)?)\s*%\s*(?:guaranteed|certainty|probability|chance|success|likelihood)/i);
  if (pct) return Number((Number(pct[1]) / 100).toFixed(4));
  return undefined;
}

function computeBayesianEdgeBand(
  arch: DatacenterArchitecture,
  sourceNodeId: string,
  targetNodeId: string,
  ocTier: OperationalCapacity,
  parentStepProbability?: number,
): { low: number; high: number; edgeId: string } | null {
  const cacheKey = `${arch.id}|${arch.edges.length}|${sourceNodeId}|${targetNodeId}|${ocTier}|${arch.defaultControlIds.join(',')}`;
  let baseBand = BAYESIAN_BAND_CACHE.get(cacheKey);
  if (baseBand === undefined) {
    const rawEdge = arch.edges.find((e) => e.source === sourceNodeId && e.target === targetNodeId);
    if (!rawEdge) {
      BAYESIAN_BAND_CACHE.set(cacheKey, null);
      return null;
    }
    const defaultEff = computeEffectiveEdges(arch, ocTier, arch.defaultControlIds).find((e) => e.edgeId === rawEdge.id);
    const unhardenedEff = computeEffectiveEdges(arch, ocTier, []).find((e) => e.edgeId === rawEdge.id);
    if (!defaultEff || !unhardenedEff) {
      BAYESIAN_BAND_CACHE.set(cacheKey, null);
      return null;
    }
    baseBand = {
      low: Math.min(defaultEff.posteriorSuccessProb, unhardenedEff.posteriorSuccessProb),
      high: Math.max(defaultEff.posteriorSuccessProb, unhardenedEff.posteriorSuccessProb),
      edgeId: rawEdge.id,
    };
    BAYESIAN_BAND_CACHE.set(cacheKey, baseBand);
  }
  if (!baseBand) return null;

  const scale = parentStepProbability !== undefined ? parentStepProbability : 1;
  return {
    low: Number((baseBand.low * scale).toFixed(4)),
    high: Number((baseBand.high * scale).toFixed(4)),
    edgeId: baseBand.edgeId,
  };
}

export function evaluateGate5ProbabilityCalibration(
  claim: AtomicClaimInput,
  ocTier: OperationalCapacity,
  arch?: DatacenterArchitecture,
): GateCheckResult {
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
      detail: `Probability ${p} lies outside valid probability bounds [0, 1].`,
      quantitativeCheck: { claimedProbability: p },
    };
  }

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

  if (p >= 0.99 || p > env.max) {
    return {
      gateId: 'G5_PROBABILITY_CALIBRATION',
      label: 'Prior Calibration & Chain Monotonicity',
      status: 'FAIL',
      detail: `Overconfident/miscalibrated estimate P=${p} exceeds empirical RAND ${effectiveOc} upper envelope (${env.max}).`,
      quantitativeCheck: { claimedProbability: p, ocTier: effectiveOc, ocMaxEnvelope: env.max },
    };
  }

  // V7 Hardening: anchor numeric probability to real physical-Bayesian edge posterior (±0.25 tolerance)
  if (arch && claim.sourceNodeId && claim.targetNodeId) {
    const band = computeBayesianEdgeBand(
      arch,
      claim.sourceNodeId,
      claim.targetNodeId,
      effectiveOc,
      claim.parentStepProbability,
    );
    if (band) {
      const divergence = p < band.low ? band.low - p : p > band.high ? p - band.high : 0;
      if (divergence > MAX_BAYESIAN_DIVERGENCE + 1e-6) {
        return {
          gateId: 'G5_PROBABILITY_CALIBRATION',
          label: 'Prior Calibration & Chain Monotonicity',
          status: 'FAIL',
          detail: `Bayesian posterior divergence on edge '${band.edgeId}': claimed P=${p} deviates by ${divergence.toFixed(3)} (>±${MAX_BAYESIAN_DIVERGENCE}) from computed ${effectiveOc} physical-Bayesian band [${band.low.toFixed(3)}, ${band.high.toFixed(3)}].`,
          quantitativeCheck: {
            claimedProbability: p,
            bayesianLow: band.low,
            bayesianHigh: band.high,
            divergence: Number(divergence.toFixed(3)),
            maxTolerance: MAX_BAYESIAN_DIVERGENCE,
          },
        };
      }
    }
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
    detail: `Probability P=${p} is well-calibrated within RAND ${effectiveOc} envelope [${env.min}, ${env.max}], Bayesian edge posterior (±0.25), and monotonic.`,
    quantitativeCheck: { claimedProbability: p, ocTier: effectiveOc },
  };
}
