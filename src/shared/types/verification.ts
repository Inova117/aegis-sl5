import type {
  DatacenterLayer,
  ExfilChannelId,
  OperationalCapacity,
  PrecisionFormat,
} from './intel.js';

export type GateId =
  | 'G1_SOURCE_INTEGRITY'
  | 'G2_TAXONOMY_ALIGNMENT'
  | 'G3_TOPOLOGY_REACHABILITY'
  | 'G4_EXFIL_PHYSICS'
  | 'G5_PROBABILITY_CALIBRATION'
  | 'G6_CRYPTOGRAPHIC_RECEIPT';

export type GateStatus = 'PASS' | 'WARN' | 'FAIL' | 'NOT_APPLICABLE';

export type ClaimVerdict = 'VERIFIED' | 'PARTIAL' | 'REJECTED';

export interface AtomicClaimInput {
  id: string;
  statement: string;
  category: 'INITIAL_ACCESS' | 'LATERAL_MOVEMENT' | 'EXFILTRATION' | 'SUPPLY_CHAIN' | 'DEFENSIVE_CONTROL';
  citedIds: string[];
  targetLayer: DatacenterLayer;
  sourceNodeId?: string;
  targetNodeId?: string;
  claimedProbability?: number;
  parentStepProbability?: number;
  claimedExfilHours?: number;
  claimedModelParamsB?: number;
  claimedPrecision?: PrecisionFormat;
  claimedExfilChannel?: ExfilChannelId;
  claimedOcTier?: OperationalCapacity;
}

export interface GateCheckResult {
  gateId: GateId;
  label: string;
  status: GateStatus;
  detail: string;
  quantitativeCheck?: Record<string, string | number | boolean>;
}

export interface ResolvedEvidenceItem {
  id: string;
  source: 'mitre-atlas' | 'mitre-attack' | 'cisa-kev' | 'ai-dc-cves' | 'rand-sl5';
  title: string;
  excerpt: string;
  url: string;
  corpusSha256: string;
  cvssVector?: string;
  nvdCpeProducts?: string[];
  vendor?: string;
  component?: string;
  tactics?: string[];
}

export interface VerifiedClaim {
  claim: AtomicClaimInput;
  verdict: ClaimVerdict;
  confidenceScore: number;
  gates: GateCheckResult[];
  resolvedEvidence: ResolvedEvidenceItem[];
  leafHash: string;
  merkleProof: { sibling: string; position: 'left' | 'right' }[];
}

export type AnalystDecision = 'CONFIRMED' | 'DISPUTED' | 'NEEDS_ESCALATION';

export type DossierSignoffStatus = 'DRAFT' | 'IN_REVIEW' | 'SIGNED_OFF';

export interface AnalystClaimReview {
  reviewId: string;
  dossierId: string;
  claimId: string;
  claimLeafHash: string;
  analystName: string;
  analystRole: string;
  decision: AnalystDecision;
  rationale: string;
  createdAt: string;
  reviewSha256: string;
}

export interface ThreatDossier {
  dossierId: string;
  createdAt: string;
  architectureId: string;
  ocTier: OperationalCapacity;
  mode: 'DETERMINISTIC_NEURO_SYMBOLIC' | 'BYOK_OPENAI' | 'BYOK_ANTHROPIC' | 'BYOK_GEMINI' | 'BYOK_OPENROUTER';
  modelUsed: string;
  inputTitle: string;
  inputExcerpt: string;
  corpusMerkleRoot: string;
  dossierMerkleRoot: string;
  signoffStatus?: DossierSignoffStatus;
  signedBy?: string;
  signedAt?: string;
  signedBundleHash?: string;
  analystReviews?: AnalystClaimReview[];
  summary: {
    totalClaims: number;
    verifiedCount: number;
    partialCount: number;
    rejectedCount: number;
    verificationRate: number;
    hallucinationsBlocked: number;
    citationsChecked: number;
    citationsValid: number;
  };
  claims: VerifiedClaim[];
  computeMs: number;
}

export interface DossierListItem {
  dossierId: string;
  createdAt: string;
  architectureId: string;
  ocTier: OperationalCapacity;
  mode: ThreatDossier['mode'];
  inputTitle: string;
  dossierMerkleRoot: string;
  signoffStatus: DossierSignoffStatus;
  signedBundleHash: string | null;
  verifiedCount: number;
  rejectedCount: number;
  totalClaims: number;
  reviewCount: number;
}

export interface ReceiptLeafCheck {
  claimId: string;
  claimedLeafHash: string;
  recomputedLeafHash: string;
  leafHashMatches: boolean;
  merkleProofValid: boolean;
  intact: boolean;
}

export interface ReceiptReviewCheck {
  reviewId: string;
  claimId: string;
  analystName: string;
  decision: AnalystDecision;
  claimedReviewSha256: string;
  recomputedReviewSha256: string;
  intact: boolean;
}

export interface DossierIntegrityReport {
  valid: boolean;
  dossierId: string;
  claimedMerkleRoot: string;
  recomputedMerkleRoot: string;
  merkleRootMatches: boolean;
  tamperedClaimIds: string[];
  leafChecks: ReceiptLeafCheck[];
  reviewChecks: ReceiptReviewCheck[];
  signedBundleValid: boolean | null;
}

export interface AnalyzeRequest {
  title?: string;
  rawText: string;
  architectureId: string;
  ocTier: OperationalCapacity;
  provider: 'deterministic' | 'openai' | 'anthropic' | 'gemini' | 'openrouter';
  apiKey?: string;
  model?: string;
  customClaims?: AtomicClaimInput[];
  persist?: boolean;
}
