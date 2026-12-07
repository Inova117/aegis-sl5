export type OperationalCapacity = 'OC1' | 'OC2' | 'OC3' | 'OC4' | 'OC5';

export type SecurityLevel = 'SL1' | 'SL2' | 'SL3' | 'SL4' | 'SL5';

export type DatacenterLayer =
  | 'L0_PHYSICAL'
  | 'L1_SILICON_FABRIC'
  | 'L2_ORCHESTRATION'
  | 'L3_ML_WEIGHTS'
  | 'L4_SUPPLY_HUMAN';

export type PrecisionFormat = 'FP32' | 'FP16' | 'FP8' | 'INT4';

export type ExfilChannelId =
  | 'INFINIBAND_RDMA_EGRESS'
  | 'CHECKPOINT_CLOUD_MIRROR'
  | 'HTTPS_COVERT_C2'
  | 'DNS_TUNNELING'
  | 'NVLINK_TELEMETRY_SIDECHANNEL'
  | 'INSIDER_ENCRYPTED_NVME'
  | 'API_LOGPROB_DISTILLATION'
  | 'BMC_OOB_MANAGEMENT';

export interface IntelSourceManifest {
  id: 'mitre-atlas' | 'mitre-attack' | 'cisa-kev' | 'ai-dc-cves';
  name: string;
  upstreamUrl: string;
  fetchedAt: string;
  etag: string | null;
  sha256: string;
  recordCount: number;
  liveFetched: boolean;
}

export interface AtlasTechniqueRecord {
  id: string;
  name: string;
  tactics: string[];
  description: string;
  applicableLayers: DatacenterLayer[];
  url: string;
  source: 'mitre-atlas';
}

export interface AttackTechniqueRecord {
  id: string;
  name: string;
  tactics: string[];
  description: string;
  platforms: string[];
  applicableLayers: DatacenterLayer[];
  url: string;
  source: 'mitre-attack';
}

export interface AptGroupRecord {
  id: string;
  name: string;
  aliases: string[];
  description: string;
  estimatedOC: OperationalCapacity;
  techniqueIds: string[];
  url: string;
  source: 'mitre-attack';
}

export interface CisaKevRecord {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  knownRansomwareCampaignUse: string;
  dcRelevant: boolean;
  mappedLayers: DatacenterLayer[];
  mappedComponents: string[];
  epssScore?: number;
  epssDate?: string;
  epssSource?: 'FIRST.org API' | 'assumed';
  cvssScore?: number;
  cvssVector?: string;
  nvdCpeProducts?: string[];
  affectedProducts?: string[];
  cveDescription?: string;
  nvdVerified?: boolean;
  cveSource?: string;
  url: string;
  source: 'cisa-kev';
}

export interface AiDcCveRecord {
  cveID: string;
  component: string;
  vendor: string;
  cvssScore: number;
  cvssVector?: string;
  epssScore: number;
  epssDate?: string;
  epssSource: 'FIRST.org API' | 'assumed';
  nvdVerified: boolean;
  nvdCpeProducts?: string[];
  inKev: boolean;
  publishedYear: number;
  title: string;
  summary: string;
  mappedLayers: DatacenterLayer[];
  mappedNodeTypes: string[];
  mitreTechniqueIds: string[];
  url: string;
  source: 'ai-dc-cves';
}

export interface VerifiedIntelCorpus {
  generatedAt: string;
  corpusMerkleRoot: string;
  manifests: IntelSourceManifest[];
  atlasTechniques: AtlasTechniqueRecord[];
  attackTechniques: AttackTechniqueRecord[];
  aptGroups: AptGroupRecord[];
  cisaKevs: CisaKevRecord[];
  aiDcCves: AiDcCveRecord[];
}
