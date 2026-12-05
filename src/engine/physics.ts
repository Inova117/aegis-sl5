import type { DatacenterLayer, ExfilChannelId, ExfilChannelPhysics, PrecisionFormat } from '../shared/types.js';

export interface ExfilChannelSpec {
  channelId: ExfilChannelId;
  name: string;
  layer: DatacenterLayer;
  maxBandwidthMbps: number;
  stealthDutyCycle: number; // fraction of maxBandwidth usable without triggering volumetric anomaly alert
  anomalySigmaAtFullRate: number;
  physicalJustification: string;
}

export const EXFIL_CHANNELS: Record<ExfilChannelId, ExfilChannelSpec> = {
  INFINIBAND_RDMA_EGRESS: {
    channelId: 'INFINIBAND_RDMA_EGRESS',
    name: 'Bridged InfiniBand / RoCEv2 Egress Burst',
    layer: 'L1_SILICON_FABRIC',
    maxBandwidthMbps: 40_000,
    stealthDutyCycle: 0.08,
    anomalySigmaAtFullRate: 9.4,
    physicalJustification:
      'Assumes compromised DPU/switch routing bridges internal 400G RDMA fabric to a 40 Gbps external fiber trunk. Full saturation triggers immediate volumetric egress alarms (9.4σ); sustained stealth is capped at ~8% duty cycle.',
  },
  INSIDER_ENCRYPTED_NVME: {
    channelId: 'INSIDER_ENCRYPTED_NVME',
    name: 'Physical Insider Encrypted NVMe Sled Copy',
    layer: 'L0_PHYSICAL',
    maxBandwidthMbps: 24_000, // 3.0 GB/s sustained PCIe Gen4/USB4 NVMe write
    stealthDutyCycle: 0.85,
    anomalySigmaAtFullRate: 2.1,
    physicalJustification:
      'Direct PCIe Gen4 / USB4 write to an enterprise 4TB NVMe drive (~3 GB/s sustained). Bypasses network egress telemetry entirely unless physical port-locking, two-person rules, and HSM weight sharding are enforced.',
  },
  CHECKPOINT_CLOUD_MIRROR: {
    channelId: 'CHECKPOINT_CLOUD_MIRROR',
    name: 'Trojanized Checkpoint Object-Store Mirror (S3/GCS)',
    layer: 'L3_ML_WEIGHTS',
    maxBandwidthMbps: 10_000,
    stealthDutyCycle: 0.25,
    anomalySigmaAtFullRate: 6.2,
    physicalJustification:
      'Hijacks legitimate 10 Gbps checkpoint replication pipelines to shadow-sync SafeTensors shards to attacker-controlled cloud storage disguised as backup traffic.',
  },
  HTTPS_COVERT_C2: {
    channelId: 'HTTPS_COVERT_C2',
    name: 'Multiplexed TLS 1.3 / HTTPS Covert C2 Stream',
    layer: 'L2_ORCHESTRATION',
    maxBandwidthMbps: 100,
    stealthDutyCycle: 0.35,
    anomalySigmaAtFullRate: 4.1,
    physicalJustification:
      'Exfiltrates encrypted tensor chunks over outbound TLS 443 to CDN/fronted endpoints. Sustained 100 Mbps is physically feasible; stealth throttling (~35 Mbps) stretches multi-terabyte theft across weeks.',
  },
  BMC_OOB_MANAGEMENT: {
    channelId: 'BMC_OOB_MANAGEMENT',
    name: 'Compromised OpenBMC / IPMI Out-of-Band NIC',
    layer: 'L1_SILICON_FABRIC',
    maxBandwidthMbps: 100,
    stealthDutyCycle: 0.15,
    anomalySigmaAtFullRate: 7.5,
    physicalJustification:
      'BMC AST2600 SoCs have limited DMA and 1 GbE OOB links (~100 Mbps practical ceiling). High outbound volume on management VLANs produces severe statistical anomalies (7.5σ).',
  },
  API_LOGPROB_DISTILLATION: {
    channelId: 'API_LOGPROB_DISTILLATION',
    name: 'Black-Box Inference API Logprob Distillation',
    layer: 'L3_ML_WEIGHTS',
    maxBandwidthMbps: 2.5,
    stealthDutyCycle: 0.6,
    anomalySigmaAtFullRate: 3.4,
    physicalJustification:
      'Equivalent information-theoretic bit rate of extracting functional weights via massive sybil API queries (AML.T0024.002). Yields an approximate student model rather than exact bit-for-bit weights.',
  },
  DNS_TUNNELING: {
    channelId: 'DNS_TUNNELING',
    name: 'Covert DNS Query/TXT Record Tunneling',
    layer: 'L2_ORCHESTRATION',
    maxBandwidthMbps: 0.08, // 80 Kbps practical upper ceiling
    stealthDutyCycle: 0.25,
    anomalySigmaAtFullRate: 8.9,
    physicalJustification:
      'DNS label length limits (253 bytes) and recursive resolver throttling cap practical throughput at ≤80 Kbps. Physically infeasible for multi-terabyte model weights (requires years), though viable for stealing 256-bit HSM keys.',
  },
  NVLINK_TELEMETRY_SIDECHANNEL: {
    channelId: 'NVLINK_TELEMETRY_SIDECHANNEL',
    name: 'GPU Power / Thermal / DCGM Telemetry Side-Channel',
    layer: 'L1_SILICON_FABRIC',
    maxBandwidthMbps: 0.015, // 15 Kbps covert modulation
    stealthDutyCycle: 0.5,
    anomalySigmaAtFullRate: 2.8,
    physicalJustification:
      'Modulates GPU power draw, fan PWM, or DCGM metric jitter across an air-gap or diode at ~15 Kbps. Useful for exfiltrating cryptographic keys or secrets, but physically incapable of transferring full frontier weights.',
  },
};

const PRECISION_META: Record<PrecisionFormat, { bitsPerParam: number; compressibility: number }> = {
  FP32: { bitsPerParam: 32, compressibility: 0.92 },
  FP16: { bitsPerParam: 16, compressibility: 0.95 },
  FP8: { bitsPerParam: 8, compressibility: 0.97 },
  INT4: { bitsPerParam: 4, compressibility: 0.99 },
};

/**
 * Computes exact frontier weight payload size accounting for quantization precision,
 * high-entropy tensor compressibility, and 2% SafeTensors/header metadata overhead.
 */
export function computeWeightPayloadBytes(modelParamsB: number, precision: PrecisionFormat): number {
  const safeParamsB = Math.max(1, modelParamsB);
  const spec = PRECISION_META[precision];
  const rawBytes = safeParamsB * 1e9 * (spec.bitsPerParam / 8);
  const metadataMultiplier = 1.02;
  return Math.round(rawBytes * spec.compressibility * metadataMultiplier);
}

/**
 * Computes exact physical transfer duration and stealth feasibility for a given model & channel.
 * If RDMA egress diode control is active, network channels are physically rate-capped.
 */
export function calculateChannelPhysics(
  modelParamsB: number,
  precision: PrecisionFormat,
  channelId: ExfilChannelId,
  activeControlIds: string[] = [],
): ExfilChannelPhysics {
  const spec = EXFIL_CHANNELS[channelId];
  const payloadBytes = computeWeightPayloadBytes(modelParamsB, precision);
  const payloadBits = payloadBytes * 8;
  const payloadTiB = payloadBytes / 1024 ** 4;

  let effectiveMaxMbps = spec.maxBandwidthMbps;
  let effectiveDuty = spec.stealthDutyCycle;

  // Hardware egress diode caps external network channels strictly to ≤10 Mbps
  if (
    activeControlIds.includes('CTRL_RDMA_EGRESS_ALLOWLIST') &&
    (channelId === 'INFINIBAND_RDMA_EGRESS' ||
      channelId === 'CHECKPOINT_CLOUD_MIRROR' ||
      channelId === 'HTTPS_COVERT_C2' ||
      channelId === 'BMC_OOB_MANAGEMENT')
  ) {
    effectiveMaxMbps = Math.min(effectiveMaxMbps, 10);
    effectiveDuty = Math.min(effectiveDuty, 0.25);
  }

  // Tensor DLP + Anti-distillation further limits API & cloud mirror covert rates
  if (
    activeControlIds.includes('CTRL_WEIGHT_WATERMARK_DLP') &&
    (channelId === 'API_LOGPROB_DISTILLATION' || channelId === 'CHECKPOINT_CLOUD_MIRROR')
  ) {
    effectiveMaxMbps = effectiveMaxMbps * 0.2;
  }

  // Two-person physical + USB/NVMe port epoxy drastically degrades physical NVMe throughput feasibility
  if (activeControlIds.includes('CTRL_TWO_PERSON_PHYSICAL') && channelId === 'INSIDER_ENCRYPTED_NVME') {
    effectiveMaxMbps = 120; // forced slow improvised covert transfer instead of direct PCIe sled
    effectiveDuty = 0.1;
  }

  const minPhysicalHours = payloadBits / (effectiveMaxMbps * 1e6 * 3600);
  const stealthHours = minPhysicalHours / Math.max(0.01, effectiveDuty);

  return {
    channelId: spec.channelId,
    name: spec.name,
    layer: spec.layer,
    maxBandwidthMbps: Number(effectiveMaxMbps.toFixed(4)),
    stealthDutyCycle: Number(effectiveDuty.toFixed(3)),
    anomalySigmaAtFullRate: spec.anomalySigmaAtFullRate,
    payloadBytes,
    payloadTiB: Number(payloadTiB.toFixed(4)),
    minPhysicalHours: Number(minPhysicalHours.toFixed(3)),
    stealthHours: Number(stealthHours.toFixed(3)),
    feasibleWithin30Days: stealthHours <= 720,
    feasibleWithin72Hours: minPhysicalHours <= 72,
    physicalJustification: spec.physicalJustification,
  };
}

export function calculateAllChannelsPhysics(
  modelParamsB: number,
  precision: PrecisionFormat,
  activeControlIds: string[] = [],
): ExfilChannelPhysics[] {
  return (Object.keys(EXFIL_CHANNELS) as ExfilChannelId[])
    .map((id) => calculateChannelPhysics(modelParamsB, precision, id, activeControlIds))
    .sort((a, b) => a.stealthHours - b.stealthHours);
}
