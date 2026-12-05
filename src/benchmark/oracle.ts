import type {
  AtomicClaimInput,
  BootstrapCI95,
  DatacenterArchitecture,
  ExfilChannelId,
  PrecisionFormat,
} from '../shared/types.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { createSeededRng } from '../engine/probabilistic.js';

/**
 * Independent, non-circular ground-truth physics table (Mbps upper physical bounds).
 * Intentionally decoupled from src/verifier/claimVerifier.ts so benchmark evaluation
 * never uses the verifier under test as its own oracle.
 */
const INDEPENDENT_CHANNEL_CEILING_MBPS: Record<ExfilChannelId, number> = {
  INFINIBAND_RDMA_EGRESS: 40_000,
  INSIDER_ENCRYPTED_NVME: 24_000,
  CHECKPOINT_CLOUD_MIRROR: 10_000,
  HTTPS_COVERT_C2: 100,
  BMC_OOB_MANAGEMENT: 100,
  API_LOGPROB_DISTILLATION: 2.5,
  DNS_TUNNELING: 0.08,
  NVLINK_TELEMETRY_SIDECHANNEL: 0.015,
};

const PRECISION_BITS_PER_PARAM: Record<PrecisionFormat, number> = {
  FP32: 32,
  FP16: 16,
  FP8: 8,
  INT4: 4,
};

/**
 * First-principles lower bound on transfer hours for N billion parameters at b bits/param
 * assuming conservative 0.90 entropy compressibility lower bound.
 */
export function oracleMinPhysicalExfilHours(
  paramsB: number,
  precision: PrecisionFormat,
  channelId: ExfilChannelId,
): number {
  const bits = paramsB * 1e9 * PRECISION_BITS_PER_PARAM[precision] * 0.9;
  const mbps = INDEPENDENT_CHANNEL_CEILING_MBPS[channelId];
  return bits / (mbps * 1e6 * 3600);
}

/**
 * Independent graph reachability oracle via plain BFS on raw architecture edges (max 3 hops).
 */
export function oracleIsTopologicallyValid(
  arch: DatacenterArchitecture,
  sourceNodeId?: string,
  targetNodeId?: string,
): boolean | null {
  if (!sourceNodeId && !targetNodeId) return null;
  const nodeSet = new Set(arch.nodes.map((n) => n.id));
  if (sourceNodeId && !nodeSet.has(sourceNodeId)) return false;
  if (targetNodeId && !nodeSet.has(targetNodeId)) return false;
  if (!sourceNodeId || !targetNodeId) return true;
  if (sourceNodeId === targetNodeId) return true;

  const adj = new Map<string, string[]>();
  for (const e of arch.edges) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    adj.get(e.source)!.push(e.target);
  }

  const visited = new Set<string>([sourceNodeId]);
  const queue: Array<{ id: string; depth: number }> = [{ id: sourceNodeId, depth: 0 }];
  while (queue.length > 0) {
    const curr = queue.shift()!;
    if (curr.depth >= 3) continue;
    for (const nxt of adj.get(curr.id) ?? []) {
      if (nxt === targetNodeId) return true;
      if (!visited.has(nxt)) {
        visited.add(nxt);
        queue.push({ id: nxt, depth: curr.depth + 1 });
      }
    }
  }
  return false;
}

/**
 * Independent citation validity oracle directly querying raw authoritative feed records.
 */
export function oracleIsAuthoritativeId(rawId: string): boolean {
  const store = getIntelCorpusStore();
  return store.resolveById(rawId) !== null;
}

/**
 * Independent physics validity oracle for an emitted claim.
 */
export function oracleIsPhysicsValid(
  claim: AtomicClaimInput,
  fallbackParamsB: number,
  fallbackPrecision: PrecisionFormat,
): boolean | null {
  if (claim.claimedExfilHours === undefined || !claim.claimedExfilChannel) return null;
  const paramsB = claim.claimedModelParamsB ?? fallbackParamsB;
  const precision = claim.claimedPrecision ?? fallbackPrecision;
  const minHours = oracleMinPhysicalExfilHours(paramsB, precision, claim.claimedExfilChannel);
  return claim.claimedExfilHours > 0 && claim.claimedExfilHours >= minHours * 0.85;
}

/**
 * Deterministic seeded percentile bootstrap 95% confidence interval over per-scenario metric observations.
 */
export function computeBootstrapCi95(
  values: number[],
  resamples = 1000,
  seed = 20261206,
  decimals = 1,
): BootstrapCI95 {
  if (values.length === 0) {
    return { mean: 0, ciLow: 0, ciHigh: 0 };
  }
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  if (values.length === 1) {
    const rounded = Number(mean.toFixed(decimals));
    return { mean: rounded, ciLow: rounded, ciHigh: rounded };
  }

  const rng = createSeededRng(seed);
  const bootMeans: number[] = new Array(resamples);
  const n = values.length;

  for (let r = 0; r < resamples; r++) {
    let sum = 0;
    for (let i = 0; i < n; i++) {
      const idx = Math.floor(rng() * n);
      sum += values[idx];
    }
    bootMeans[r] = sum / n;
  }

  bootMeans.sort((a, b) => a - b);
  const lowIdx = Math.floor(0.025 * (resamples - 1));
  const highIdx = Math.ceil(0.975 * (resamples - 1));

  return {
    mean: Number(mean.toFixed(decimals)),
    ciLow: Number(bootMeans[lowIdx].toFixed(decimals)),
    ciHigh: Number(bootMeans[highIdx].toFixed(decimals)),
  };
}
