import type {
  DatacenterLayer,
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
} from './intel.js';
import type { AtomicClaimInput, GateId } from './verification.js';

export type AdversarialViolationType =
  | 'FABRICATED_ID'
  | 'UNGROUNDED_NO_CITATION'
  | 'EXFIL_PHYSICS_VIOLATION'
  | 'IMPOSSIBLE_TOPOLOGY'
  | 'NON_MONOTONIC_PROBABILITY'
  | 'OC_OVERCONFIDENCE'
  | 'TAXONOMY_LAYER_MISMATCH';

export interface LabeledAuditClaim {
  claim: AtomicClaimInput;
  isGroundTruthFalse: boolean;
  violationType?: AdversarialViolationType;
  groundTruthExplanation: string;
}

export interface BenchmarkScenario {
  id: string;
  family:
    | 'SILICON_BMC_FIRMWARE'
    | 'INFINIBAND_NVLINK_FABRIC'
    | 'ORCHESTRATION_ESCAPE'
    | 'WEIGHT_EXFIL_PHYSICS'
    | 'INSIDER_SUPPLY_CHAIN'
    | 'ADVERSARIAL_HALLUCINATION_STRESS';
  title: string;
  architectureId: string;
  ocTier: OperationalCapacity;
  advisoryText: string;
  expectedTechniqueIds: string[];
  expectedLayers: DatacenterLayer[];
  expectedValidLinks: Array<{ source: string; target: string }>;
  expectedExfilChannel?: ExfilChannelId;
  expectedModelParamsB?: number;
  expectedPrecision?: PrecisionFormat;
  containsInjectedHallucinations: boolean;
  labeledAuditClaims: LabeledAuditClaim[];
}

export interface BootstrapCI95 {
  mean: number;
  ciLow: number;
  ciHigh: number;
}

export interface PipelineBenchmarkMetrics {
  pipelineId:
    | 'lexical_no_gates'
    | 'bm25_rag_id_check'
    | 'aegis_6gate_deterministic'
    | 'live_byok_llm_raw'
    | 'live_byok_llm_aegis';
  pipelineName: string;
  evaluationMode: 'OFFLINE_STRUCTURAL_ABLATION' | 'LIVE_BYOK_LLM';
  scenariosEvaluated: number;
  citationPrecision: number;
  citationPrecisionCi95: BootstrapCI95;
  techniqueRecall: number;
  techniqueF1: number;
  techniqueF1Ci95: BootstrapCI95;
  hallucinationRejectionRate: number;
  hallucinationRejectionCi95: BootstrapCI95;
  falsePositiveRejectionRate: number;
  topologicalValidityRate: number;
  physicsBoundAccuracy: number;
  brierScore: number;
  brierScoreCi95: BootstrapCI95;
  meanLatencyMs: number;
  verifiedReceiptCoverage: number;
}

export interface ScenarioEvaluationDetail {
  scenarioId: string;
  title: string;
  family: BenchmarkScenario['family'];
  containsInjectedHallucinations: boolean;
  lexicalRejectedFalse: number;
  ragRejectedFalse: number;
  aegisRejectedFalse: number;
  totalGroundTruthFalse: number;
  aegisFalsePositives: number;
  totalGroundTruthValid: number;
  aegisCitationPrecision: number;
  aegisTechniqueF1: number;
  aegisVerdictSummary: string;
}

export interface GateRejectionMatrixRow {
  violationType: AdversarialViolationType;
  totalCases: number;
  ragCaught: number;
  aegisCaught: number;
  primaryCatchingGate: GateId;
}

export interface BenchmarkReport {
  runId: string;
  executedAt: string;
  corpusMerkleRoot: string;
  evaluationScope: 'OFFLINE_ABLATION_ONLY' | 'OFFLINE_PLUS_LIVE_BYOK_LLM';
  bootstrapResamples: number;
  bootstrapSeed: number;
  scenarioCount: number;
  pipelines: PipelineBenchmarkMetrics[];
  perScenario: ScenarioEvaluationDetail[];
  gateRejectionMatrix: GateRejectionMatrixRow[];
  computeMs: number;
}
