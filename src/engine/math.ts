import type { HistogramBin, SecurityLevel } from '../shared/types.js';

export function clampProb(p: number): number {
  return Math.min(0.995, Math.max(0.0005, p));
}

export function logit(p: number): number {
  const c = clampProb(p);
  return Math.log(c / (1 - c));
}

export function sigmoid(x: number): number {
  if (x >= 0) {
    const z = Math.exp(-x);
    return 1 / (1 + z);
  }
  const z = Math.exp(x);
  return z / (1 + z);
}

/**
 * Deterministic Mulberry32 PRNG for bit-exact reproducible Monte Carlo simulations.
 */
export function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sampleStandardNormal(rng: () => number): number {
  const u1 = Math.max(1e-12, rng());
  const u2 = rng();
  return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
}

/**
 * Marsaglia & Tsang exact Gamma(shape, 1) variate sampler.
 */
function sampleGamma(shape: number, rng: () => number): number {
  if (shape < 1) {
    const u = Math.max(1e-12, rng());
    return sampleGamma(shape + 1, rng) * u ** (1 / shape);
  }
  const d = shape - 1 / 3;
  const c = 1 / Math.sqrt(9 * d);
  while (true) {
    let x = 0;
    let v = 0;
    do {
      x = sampleStandardNormal(rng);
      v = 1 + c * x;
    } while (v <= 0);
    v = v * v * v;
    const u = Math.max(1e-12, rng());
    if (u < 1 - 0.0331 * x * x * x * x) return d * v;
    if (Math.log(u) < 0.5 * x * x + d * (1 - v + Math.log(v))) return d * v;
  }
}

/**
 * Samples a Beta-PERT dwell time in hours given [min, mode, max].
 */
export function samplePertHours(pert: [number, number, number], rng: () => number): number {
  const [min, mode, max] = pert;
  if (max <= min) return min;
  const lambda = 4;
  const alpha = 1 + (lambda * (mode - min)) / (max - min);
  const beta = 1 + (lambda * (max - mode)) / (max - min);
  const g1 = sampleGamma(alpha, rng);
  const g2 = sampleGamma(beta, rng);
  const betaSample = g1 / (g1 + g2);
  return min + betaSample * (max - min);
}

export function expectedPertHours(pert: [number, number, number]): number {
  return (pert[0] + 4 * pert[1] + pert[2]) / 6;
}

export function wilsonCi95(successes: number, trials: number): [number, number] {
  if (trials <= 0) return [0, 0];
  const z = 1.95996398454;
  const p = successes / trials;
  const z2 = z * z;
  const denom = 1 + z2 / trials;
  const center = (p + z2 / (2 * trials)) / denom;
  const margin = (z / denom) * Math.sqrt((p * (1 - p)) / trials + z2 / (4 * trials * trials));
  return [Number(Math.max(0, center - margin).toFixed(4)), Number(Math.min(1, center + margin).toFixed(4))];
}

export function percentile(sorted: number[], q: number): number | null {
  if (sorted.length === 0) return null;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor(q * (sorted.length - 1))));
  return Number(sorted[idx].toFixed(2));
}

export function classifySecurityLevel(breachProbOC5: number, postureScore: number): SecurityLevel {
  if (breachProbOC5 <= 0.045 && postureScore >= 86) return 'SL5';
  if (breachProbOC5 <= 0.14 && postureScore >= 72) return 'SL4';
  if (breachProbOC5 <= 0.35 && postureScore >= 52) return 'SL3';
  if (breachProbOC5 <= 0.6 && postureScore >= 32) return 'SL2';
  return 'SL1';
}

export function buildHistogram(ttweValues: number[]): HistogramBin[] {
  const edges = [0, 24, 72, 168, 336, 720, 1440, Infinity];
  const labels = ['<24h', '1–3d', '3–7d', '1–2w', '2–4w', '1–2m', '>2m'];
  const counts = new Array<number>(labels.length).fill(0);

  for (const h of ttweValues) {
    for (let i = 0; i < labels.length; i++) {
      if (h >= edges[i] && h < edges[i + 1]) {
        counts[i]++;
        break;
      }
    }
  }

  const total = ttweValues.length || 1;
  return labels.map((label, i) => ({
    label,
    minHours: edges[i],
    maxHours: Number.isFinite(edges[i + 1]) ? edges[i + 1] : 9999,
    count: counts[i],
    pct: Number(((counts[i] / total) * 100).toFixed(1)),
  }));
}
