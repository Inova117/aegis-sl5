import type {
  DatacenterLayer,
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
  SecurityLevel,
} from './intel.js';

export interface TopologyNode {
  id: string;
  label: string;
  layer: DatacenterLayer;
  componentType: string;
  description: string;
  isEntryPoint: boolean;
  isCrownJewel: boolean;
  securityLevelBaseline: SecurityLevel;
  egressBandwidthMbps: number;
  privilegeLevel: 'UNTRUSTED' | 'USER' | 'CLUSTER_ADMIN' | 'HYPERVISOR_BMC' | 'ROOT_CRYPTO';
  attestationRequired: boolean;
  mappedCveIds: string[];
  x: number;
  y: number;
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  techniqueIds: string[];
  baseSuccessProb: Record<OperationalCapacity, number>;
  baseDetectionProb: number;
  dwellHoursPert: [number, number, number];
  exfilChannelId?: ExfilChannelId;
  rationale: string;
  evidenceRefs: string[];
}

export interface DefensiveControl {
  id: string;
  name: string;
  shortName: string;
  targetSecurityLevel: SecurityLevel;
  category: 'SILICON_CRYPTO' | 'NETWORK_FABRIC' | 'ORCHESTRATION' | 'WEIGHT_VAULT' | 'INSIDER_GOV';
  annualizedCostUsd: number;
  gpuOverheadPct: number;
  implementationMonths: number;
  description: string;
  randReference: string;
  targetEdgeIds: string[];
  targetLayers: DatacenterLayer[];
  hardeningLogOddsDelta: number;
  detectionBoost: number;
}

export interface DatacenterArchitecture {
  id: string;
  name: string;
  subtitle: string;
  gpuCount: number;
  gpuModel: string;
  defaultModelParamsB: number;
  defaultPrecision: PrecisionFormat;
  defaultControlIds: string[];
  isCustom?: boolean;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export interface EffectiveEdgeMetric {
  edgeId: string;
  source: string;
  target: string;
  label: string;
  priorSuccessProb: number;
  posteriorSuccessProb: number;
  posteriorDetectionProb: number;
  stealthTraversalProb: number;
  expectedDwellHours: number;
  appliedControls: string[];
  activeCveBoosts: string[];
  techniqueIds: string[];
}

export interface AttackPathResult {
  rank: number;
  nodeIds: string[];
  edgeIds: string[];
  cumulativeStealthProb: number;
  cumulativeSuccessProb: number;
  detectionAvoidanceProb: number;
  expectedDwellHours: number;
  techniquesUsed: string[];
  targetCrownJewel: string;
}

export interface EdgeChokepointMetric {
  edgeId: string;
  label: string;
  source: string;
  target: string;
  baselineBreachProb: number;
  breachProbIfCut: number;
  marginalRiskReduction: number;
}

export interface HistogramBin {
  label: string;
  minHours: number;
  maxHours: number;
  count: number;
  pct: number;
}

export interface ExfilChannelPhysics {
  channelId: ExfilChannelId;
  name: string;
  layer: DatacenterLayer;
  maxBandwidthMbps: number;
  stealthDutyCycle: number;
  anomalySigmaAtFullRate: number;
  payloadBytes: number;
  payloadTiB: number;
  minPhysicalHours: number;
  stealthHours: number;
  feasibleWithin30Days: boolean;
  feasibleWithin72Hours: boolean;
  physicalJustification: string;
}

export interface SimulationRequest {
  architectureId: string;
  ocTier: OperationalCapacity;
  activeControlIds: string[];
  modelParamsB: number;
  precision: PrecisionFormat;
  exfilChannelId: ExfilChannelId;
  trials: number;
  seed: number;
}

export interface SimulationResult {
  architectureId: string;
  ocTier: OperationalCapacity;
  trials: number;
  seed: number;
  activeControlIds: string[];
  breachProbability: number;
  breachProbCi95: [number, number];
  detectionProbability: number;
  medianTtweHours: number | null;
  p10TtweHours: number | null;
  p90TtweHours: number | null;
  slPostureScore: number;
  achievedSecurityLevel: SecurityLevel;
  exfilPhysics: ExfilChannelPhysics;
  allChannelsPhysics: ExfilChannelPhysics[];
  topPaths: AttackPathResult[];
  effectiveEdges: EffectiveEdgeMetric[];
  chokepoints: EdgeChokepointMetric[];
  ttweHistogram: HistogramBin[];
  computeMs: number;
}

export interface ParetoPortfolioPoint {
  controlIds: string[];
  controlNames: string[];
  totalCostUsd: number;
  totalGpuOverheadPct: number;
  analyticalBreachRisk: number;
  monteCarloBreachProb: number;
  riskReductionPct: number;
  achievedSecurityLevel: SecurityLevel;
  isParetoOptimal: boolean;
  isRecommended: boolean;
}

export interface OptimizationRequest {
  architectureId: string;
  ocTier: OperationalCapacity;
  maxBudgetUsd: number;
  maxGpuOverheadPct: number;
  lockedControlIds?: string[];
}

export interface OptimizationResult {
  architectureId: string;
  ocTier: OperationalCapacity;
  maxBudgetUsd: number;
  maxGpuOverheadPct: number;
  baselineBreachProb: number;
  recommended: ParetoPortfolioPoint;
  paretoFrontier: ParetoPortfolioPoint[];
  evaluatedPortfoliosCount: number;
  computeMs: number;
}
