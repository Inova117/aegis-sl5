import { z } from 'zod';

export const AtomicClaimSchema = z.object({
  id: z.string().min(1),
  statement: z.string().min(8),
  category: z.enum(['INITIAL_ACCESS', 'LATERAL_MOVEMENT', 'EXFILTRATION', 'SUPPLY_CHAIN', 'DEFENSIVE_CONTROL']),
  citedIds: z.array(z.string()),
  targetLayer: z.enum(['L0_PHYSICAL', 'L1_SILICON_FABRIC', 'L2_ORCHESTRATION', 'L3_ML_WEIGHTS', 'L4_SUPPLY_HUMAN']),
  sourceNodeId: z.string().optional(),
  targetNodeId: z.string().optional(),
  claimedProbability: z.number().optional(),
  parentStepProbability: z.number().optional(),
  claimedExfilHours: z.number().optional(),
  claimedModelParamsB: z.number().optional(),
  claimedPrecision: z.enum(['FP32', 'FP16', 'FP8', 'INT4']).optional(),
  claimedExfilChannel: z
    .enum([
      'INFINIBAND_RDMA_EGRESS',
      'CHECKPOINT_CLOUD_MIRROR',
      'HTTPS_COVERT_C2',
      'DNS_TUNNELING',
      'NVLINK_TELEMETRY_SIDECHANNEL',
      'INSIDER_ENCRYPTED_NVME',
      'API_LOGPROB_DISTILLATION',
      'BMC_OOB_MANAGEMENT',
    ])
    .optional(),
  claimedOcTier: z.enum(['OC1', 'OC2', 'OC3', 'OC4', 'OC5']).optional(),
});

export const LlmClaimsResponseSchema = z.object({
  claims: z.array(AtomicClaimSchema).min(1).max(16),
});
