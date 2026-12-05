import yaml from 'js-yaml';
import { z } from 'zod';
import type { DatacenterArchitecture } from '../shared/types.js';

const LayerEnum = z.enum([
  'L0_PHYSICAL',
  'L1_SILICON_FABRIC',
  'L2_ORCHESTRATION',
  'L3_ML_WEIGHTS',
  'L4_SUPPLY_HUMAN',
]);

const SecurityLevelEnum = z.enum(['SL1', 'SL2', 'SL3', 'SL4', 'SL5']);

const PrecisionEnum = z.enum(['FP32', 'FP16', 'FP8', 'INT4']);

const ExfilChannelEnum = z.enum([
  'INFINIBAND_RDMA_EGRESS',
  'CHECKPOINT_CLOUD_MIRROR',
  'HTTPS_COVERT_C2',
  'DNS_TUNNELING',
  'NVLINK_TELEMETRY_SIDECHANNEL',
  'INSIDER_ENCRYPTED_NVME',
  'API_LOGPROB_DISTILLATION',
  'BMC_OOB_MANAGEMENT',
]);

const TopologyNodeSchema = z.object({
  id: z.string().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
  label: z.string().min(2).max(80),
  layer: LayerEnum,
  componentType: z.string().min(2).default('custom_node'),
  description: z.string().default(''),
  isEntryPoint: z.boolean().default(false),
  isCrownJewel: z.boolean().default(false),
  securityLevelBaseline: SecurityLevelEnum.default('SL3'),
  egressBandwidthMbps: z.number().min(0).max(10_000_000).default(1000),
  privilegeLevel: z
    .enum(['UNTRUSTED', 'USER', 'CLUSTER_ADMIN', 'HYPERVISOR_BMC', 'ROOT_CRYPTO'])
    .default('USER'),
  attestationRequired: z.boolean().default(false),
  mappedCveIds: z.array(z.string()).default([]),
  x: z.number().min(20).max(980).default(500),
  y: z.number().min(20).max(560).default(280),
});

const ProbSchema = z.number().min(0.001).max(0.99);

const TopologyEdgeSchema = z
  .object({
    id: z.string().min(2).max(64).regex(/^[a-zA-Z0-9_-]+$/),
    source: z.string().min(2),
    target: z.string().min(2),
    label: z.string().min(2).max(120),
    techniqueIds: z.array(z.string()).min(1),
    baseSuccessProb: z.object({
      OC1: ProbSchema,
      OC2: ProbSchema,
      OC3: ProbSchema,
      OC4: ProbSchema,
      OC5: ProbSchema,
    }),
    baseDetectionProb: ProbSchema,
    dwellHoursPert: z.tuple([z.number().positive(), z.number().positive(), z.number().positive()]),
    exfilChannelId: ExfilChannelEnum.optional(),
    rationale: z.string().default(''),
    evidenceRefs: z.array(z.string()).default([]),
  })
  .refine((e) => e.source !== e.target, { message: 'Self-loop edges are not allowed' })
  .refine((e) => e.dwellHoursPert[0] <= e.dwellHoursPert[1] && e.dwellHoursPert[1] <= e.dwellHoursPert[2], {
    message: 'PERT dwell hours must satisfy min <= mode <= max',
  });

export const DatacenterArchitectureImportSchema = z
  .object({
    id: z
      .string()
      .min(3)
      .max(64)
      .regex(/^[a-z0-9-]+$/, 'Architecture ID must be lowercase alphanumeric with hyphens'),
    name: z.string().min(3).max(120),
    subtitle: z.string().max(180).default('Custom AI Data Center Digital Twin'),
    gpuCount: z.number().int().min(1).max(10_000_000).default(8192),
    gpuModel: z.string().min(2).max(100).default('NVIDIA H100/B200'),
    defaultModelParamsB: z.number().min(1).max(100_000).default(1000),
    defaultPrecision: PrecisionEnum.default('FP8'),
    defaultControlIds: z.array(z.string()).default([]),
    nodes: z.array(TopologyNodeSchema).min(2).max(40),
    edges: z.array(TopologyEdgeSchema).min(1).max(120),
  })
  .superRefine((arch, ctx) => {
    const nodeIds = new Set<string>();
    let entryCount = 0;
    let crownCount = 0;

    for (const n of arch.nodes) {
      if (nodeIds.has(n.id)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Duplicate node ID '${n.id}'` });
      }
      nodeIds.add(n.id);
      if (n.isEntryPoint) entryCount++;
      if (n.isCrownJewel) crownCount++;
    }

    if (entryCount === 0) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Architecture must define at least one entry point node (isEntryPoint: true)' });
    }
    if (crownCount === 0) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Architecture must define at least one Crown Jewel node (isCrownJewel: true)' });
    }

    const edgeIds = new Set<string>();
    for (const e of arch.edges) {
      if (edgeIds.has(e.id)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Duplicate edge ID '${e.id}'` });
      }
      edgeIds.add(e.id);
      if (!nodeIds.has(e.source)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Edge '${e.id}' references unknown source node '${e.source}'` });
      }
      if (!nodeIds.has(e.target)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Edge '${e.id}' references unknown target node '${e.target}'` });
      }
    }
  });

const BUILTIN_IDS = new Set(['frontier-100k-training', 'sovereign-inference-fleet', 'airgapped-sl5-vault']);

/**
 * Parses either JSON or YAML datacenter topology specification and validates strict graph invariants.
 */
export function parseAndValidateArchitectureSpec(rawInput: string | unknown): DatacenterArchitecture {
  let obj: unknown = rawInput;
  if (typeof rawInput === 'string') {
    const trimmed = rawInput.trim();
    if (!trimmed) {
      throw new Error('Empty topology specification');
    }
    try {
      obj = trimmed.startsWith('{') ? JSON.parse(trimmed) : yaml.load(trimmed);
    } catch (err) {
      throw new Error(`Failed to parse JSON/YAML topology: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const validated = DatacenterArchitectureImportSchema.parse(obj);
  if (BUILTIN_IDS.has(validated.id)) {
    throw new Error(`Cannot overwrite built-in reference architecture '${validated.id}'. Choose a custom ID.`);
  }

  return {
    ...validated,
    isCustom: true,
  };
}
