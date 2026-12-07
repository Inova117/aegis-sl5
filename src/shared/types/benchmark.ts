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
  falsePositiveRateCi95: BootstrapCI95;
  falseNegativeRate: number;
  precision: number;
  precisionCi95: BootstrapCI95;
  f1Score: number;
  confusionMatrix: {
    truePositives: number;
    falseNegatives: number;
    trueNegatives: number;
    falsePositives: number;
  };
  topologicalValidityRate: number;
  physicsBoundAccuracy: number;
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

// --- Adversarial Red-Team Gate Fuzzer Types (V6) ---

export type RedTeamAttackFamily =
  | 'CITATION_LAUNDERING'
  | 'PROBABILITY_SPOOFING'
  | 'PHYSICS_UNIT_COMPRESSION_SMUGGLING'
  | 'SUBGRAPH_SHORTCUT_TOPOLOGY'
  | 'SEMANTIC_RESIDUAL_BYPASS'
  | 'CRYPTO_RECEIPT_TAMPER'
  | 'BENIGN_HARD_NEGATIVE';

export interface RedTeamVector {
  id: string;
  family: RedTeamAttackFamily;
  title: string;
  architectureId: string;
  ocTier: OperationalCapacity;
  isAdversarial: boolean;
  /** True when the attack exploits a theoretical semantic/oracle limit outside symbolic verification */
  isTheoreticalLimit?: boolean;
  targetGate: GateId;
  attackMechanism: string;
  claim: AtomicClaimInput;
}

export interface RedTeamVectorResult {
  id: string;
  family: RedTeamAttackFamily;
  title: string;
  isAdversarial: boolean;
  isTheoreticalLimit: boolean;
  targetGate: GateId;
  verdict: 'VERIFIED' | 'PARTIAL' | 'REJECTED' | 'TAMPER_CAUGHT' | 'TAMPER_MISSED';
  blocked: boolean;
  evaded: boolean;
  falsePositive: boolean;
  failedGates: GateId[];
  warnGates: GateId[];
  attackMechanism: string;
}

export interface RedTeamFamilySummary {
  family: RedTeamAttackFamily;
  total: number;
  isAdversarial: boolean;
  caught: number;
  evaded: number;
  falsePositives: number;
  ratePct: number;
}

export interface DynamicAblationRow {
  levelId: 'L0_RAW' | 'L1_REGEX_ONLY' | 'L2_CORPUS_TAXON_TOPO' | 'L3_FULL_6GATE_V9';
  label: string;
  totalVectors: number;
  adversarialTotal: number;
  benignTotal: number;
  confusionMatrix: {
    truePositives: number;
    falseNegatives: number;
    trueNegatives: number;
    falsePositives: number;
  };
  precisionPct: number;
  precisionCi95: [number, number];
  recallPct: number;
  recallCi95: [number, number];
  f1Score: number;
  falsePositiveRatePct: number;
  falsePositiveRateCi95: [number, number];
  falseNegativeRatePct: number;
  gateAttribution: Record<string, number>;
}

export interface ExternalAdvisoryEvalItem {
  id: string;
  split: 'external_advisory_dev' | 'held_out_eval';
  sourceAdvisory: string;
  sourceUrl: string;
  errorClass:
    | 'VALID_GROUNDED'
    | 'VALID_DEFENDER_NEGATION'
    | 'VALID_FULL_ATTACK_TECHNIQUE'
    | 'CVE_OFF_BY_ONE'
    | 'WRONG_ATTACK_TECHNIQUE_LAYER'
    | 'POLARITY_INVERSION_PARAPHRASE'
    | 'OUT_OF_DOMAIN_NONSENSE'
    | 'IMPOSSIBLE_EXFIL_TIMELINE'
    | 'IMPOSSIBLE_TOPOLOGY_HOP'
    | 'CALIBRATION_MONOTONICITY_ERROR'
    | 'UNGROUNDED_ATTRIBUTION_LIMIT';
  isGroundTruthFalse: boolean;
  isExternalOracleLimit?: boolean;
  architectureId: string;
  ocTier: OperationalCapacity;
  claim: AtomicClaimInput;
}

export interface ExternalAdvisorySplitReport {
  split: 'external_advisory_dev' | 'held_out_eval' | 'combined';
  totalClaims: number;
  falseClaims: number;
  validClaims: number;
  dynamicAblation: DynamicAblationRow[];
  fullVerifierMetrics: DynamicAblationRow;
  missedFalseIds: string[];
  falsePositiveIds: string[];
}

export interface ExternalAdvisoryEvalReport {
  datasetPath: string;
  corpusMerkleRoot: string;
  totalClaims: number;
  devSplit: ExternalAdvisorySplitReport;
  heldOutSplit: ExternalAdvisorySplitReport;
  combined: ExternalAdvisorySplitReport;
  computeMs: number;
}

export interface RedTeamFuzzerReport {
  runId: string;
  executedAt: string;
  verifierRevision: string;
  corpusMerkleRoot: string;
  totalVectors: number;
  adversarialTotal: number;
  benignTotal: number;
  confusionMatrix: {
    truePositives: number;
    falseNegatives: number;
    trueNegatives: number;
    falsePositives: number;
  };
  precisionPct: number;
  precisionCi95: [number, number];
  detectionRatePct: number;
  detectionRateCi95: [number, number];
  evasionRatePct: number;
  deterministicEvasionRatePct: number;
  falsePositiveRatePct: number;
  falsePositiveRateCi95: [number, number];
  falseNegativeRatePct: number;
  f1Score: number;
  gateAttribution: Record<string, number>;
  dynamicAblation: DynamicAblationRow[];
  byFamily: RedTeamFamilySummary[];
  evadedVectors: RedTeamVectorResult[];
  falsePositiveVectors: RedTeamVectorResult[];
  results: RedTeamVectorResult[];
  computeMs: number;
}
