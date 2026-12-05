import type { DatacenterArchitecture } from '../../shared/types.js';
import { FRONTIER_TRAINING_EDGES } from './frontierEdges.js';
import { FRONTIER_TRAINING_NODES } from './frontierNodes.js';

export const FRONTIER_TRAINING_ARCH: DatacenterArchitecture = {
  id: 'frontier-100k-training',
  name: 'Frontier Training Supercluster (100K H100/B200)',
  subtitle: 'SL3 Production Baseline → SL5 Sovereign Target | 2T-Param FP8 Frontier Weights',
  gpuCount: 100_000,
  gpuModel: 'NVIDIA B200 / H100 SXM5 (NVLink5 + 400G InfiniBand)',
  defaultModelParamsB: 2000,
  defaultPrecision: 'FP8',
  defaultControlIds: ['CTRL_ZERO_TRUST_BASTION', 'CTRL_EBPF_KERNEL_EDR'],
  nodes: FRONTIER_TRAINING_NODES,
  edges: FRONTIER_TRAINING_EDGES,
};
