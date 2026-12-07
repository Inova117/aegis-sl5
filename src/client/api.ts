import type {
  AiDcCveRecord,
  AnalystClaimReview,
  AnalystDecision,
  AnalyzeRequest,
  AptGroupRecord,
  AtlasTechniqueRecord,
  AttackTechniqueRecord,
  BenchmarkReport,
  CisaKevRecord,
  DatacenterArchitecture,
  DefensiveControl,
  DossierIntegrityReport,
  DossierListItem,
  DynamicAblationRow,
  ExfilChannelId,
  ExternalAdvisoryEvalReport,
  IntelSourceManifest,
  OperationalCapacity,
  OptimizationRequest,
  OptimizationResult,
  RedTeamFuzzerReport,
  ResolvedEvidenceItem,
  SimulationRequest,
  SimulationResult,
  ThreatDossier,
} from '../shared/types';

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  corpusGeneratedAt: string;
  corpusMerkleRoot: string;
  storage?: {
    engine: string;
    persistedDossiers: number;
    customArchitectures: number;
    benchmarkRuns: number;
  };
  recordCounts: {
    atlasTechniques: number;
    attackTechniques: number;
    aptGroups: number;
    cisaKevs: number;
    aiDcCves: number;
  };
  envByokConfigured: {
    openai: boolean;
    anthropic: boolean;
    gemini: boolean;
    openrouter?: boolean;
  };
}

export interface ArchitecturesResponse {
  architectures: DatacenterArchitecture[];
  controls: DefensiveControl[];
  ocProfiles: Array<{
    tier: OperationalCapacity;
    name: string;
    budgetLabel: string;
    exampleActors: string[];
    zeroDayCapability: string;
    description: string;
  }>;
  exfilChannels: Array<{
    channelId: ExfilChannelId;
    name: string;
    layer: string;
    maxBandwidthMbps: number;
    stealthDutyCycle: number;
    anomalySigmaAtFullRate: number;
    physicalJustification: string;
  }>;
}

export interface CorpusResponse {
  generatedAt: string;
  corpusMerkleRoot: string;
  manifests: IntelSourceManifest[];
  searchMode: boolean;
  query?: string;
  hits?: Array<{
    score: number;
    evidence: ResolvedEvidenceItem;
    applicableLayers: string[];
  }>;
  atlasTechniques?: AtlasTechniqueRecord[];
  attackTechniques?: AttackTechniqueRecord[];
  aptGroups?: AptGroupRecord[];
  cisaKevs?: CisaKevRecord[];
  aiDcCves?: AiDcCveRecord[];
}

export interface V10AblationModeView {
  modeId: string;
  label: string;
  precisionPct: number;
  precisionCi95: [number, number];
  recallPct: number;
  recallCi95: [number, number];
  f1Score: number;
  falsePositiveRatePct: number;
  falsePositiveRateCi95: [number, number];
  falseNegativeRatePct: number;
  meanLatencyMs: number;
  confusionMatrix: {
    truePositives: number;
    falseNegatives: number;
    trueNegatives: number;
    falsePositives: number;
  };
}

export interface V10BenchmarkViewData {
  datasetSha256: string;
  localNliModelId: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
  ablationModes: V10AblationModeView[];
  hybridMissedFalseIds: string[];
  hybridFalsePositiveIds: string[];
}

export interface GeneralizationSuiteViewData {
  suiteId: string;
  suiteLabel?: string;
  provenanceDisclosure?: string;
  productionPipelineMode: string;
  totalProbes: number;
  trueProbes: number;
  falseProbes: number;
  precisionPct: number;
  recallPct: number;
  f1Score: number;
  falsePositiveRatePct: number;
  byFamily: Array<{ family: string; total: number; isFalseFamily: boolean; passed: number; ratePct: number }>;
  computeMs: number;
}

export interface BlindEvalViewData {
  schemaVersion: string;
  datasetSha256: string;
  hashVerified: boolean;
  seed: number;
  overlapWithCuratedAiDcCves: number;
  overlapWithDeveloperBenchmarks: number;
  unseenKevCount: number;
  unseenAttackCount: number;
  productionPipelineMode: string;
  methodology: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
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
  missedFalseIds: string[];
  falsePositiveIds: string[];
  byFamily: Array<{ family: string; total: number; isFalseFamily: boolean; passed: number; ratePct: number }>;
  computeMs: number;
}

export interface ThirdPartyBlindEvalViewData {
  benchmarkId: string;
  authoredBy: string;
  verifierInspected: boolean;
  frozenCommit: string;
  verifierCommit: string;
  frozenAt: string;
  claimsSha256: string;
  hashVerified: boolean;
  productionPipelineMode: string;
  totalClaims: number;
  trueClaims: number;
  falseClaims: number;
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
  missedFalseIds: string[];
  falsePositiveIds: string[];
  byCategory: Array<{ category: string; total: number; isFalseCategory: boolean; passed: number; ratePct: number }>;
  computeMs: number;
}

export interface RedTeamApiResponse {
  current: RedTeamFuzzerReport;
  dynamicAblation: DynamicAblationRow[];
  externalEval: ExternalAdvisoryEvalReport;
  v10Benchmark?: V10BenchmarkViewData;
  generalizationSuite?: GeneralizationSuiteViewData | null;
  adversarialRegressionSuite?: GeneralizationSuiteViewData | null;
  blindEval?: BlindEvalViewData | null;
  thirdPartyBlindEval?: ThirdPartyBlindEvalViewData | null;
}

export interface BenchmarkApiResponse {
  report: BenchmarkReport;
  history?: Array<{
    runId: string;
    executedAt: string;
    evaluationScope: BenchmarkReport['evaluationScope'];
    scenarioCount: number;
    corpusMerkleRoot: string;
  }>;
  scenarios: Array<{
    id: string;
    family: string;
    title: string;
    architectureId: string;
    ocTier: OperationalCapacity;
    advisoryText: string;
    containsInjectedHallucinations: boolean;
    falseAuditCount: number;
    validAuditCount: number;
  }>;
}

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    const text = await res.text();
    try {
      const parsed = JSON.parse(text) as { error?: string };
      throw new Error(parsed.error || `HTTP ${res.status}`);
    } catch {
      throw new Error(text || `HTTP ${res.status}`);
    }
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => jsonFetch<HealthResponse>('/api/health'),
  architectures: () => jsonFetch<ArchitecturesResponse>('/api/architectures'),
  importArchitecture: (payload: { spec?: string; architecture?: DatacenterArchitecture }) =>
    jsonFetch<{ status: string; architecture: DatacenterArchitecture }>('/api/architectures/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteArchitecture: (id: string) =>
    jsonFetch<{ status: string; id: string }>(`/api/architectures/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  simulate: (req: SimulationRequest, signal?: AbortSignal) =>
    jsonFetch<SimulationResult>('/api/simulate', { method: 'POST', body: JSON.stringify(req), signal }),
  optimize: (req: OptimizationRequest, signal?: AbortSignal) =>
    jsonFetch<OptimizationResult>('/api/optimize', { method: 'POST', body: JSON.stringify(req), signal }),
  corpus: (q = '', source = 'all', signal?: AbortSignal) =>
    jsonFetch<CorpusResponse>(
      `/api/intel/corpus?q=${encodeURIComponent(q)}&source=${encodeURIComponent(source)}`,
      { signal },
    ),
  syncIntel: () =>
    jsonFetch<{
      status: string;
      previousRoot: string;
      newRoot: string;
      changed: boolean;
      generatedAt: string;
      manifests: IntelSourceManifest[];
    }>('/api/intel/sync', { method: 'POST', body: '{}' }),
  analyze: (req: AnalyzeRequest, signal?: AbortSignal) =>
    jsonFetch<ThreatDossier>('/api/analyze', { method: 'POST', body: JSON.stringify(req), signal }),
  listDossiers: (limit = 30, signal?: AbortSignal) =>
    jsonFetch<{ dossiers: DossierListItem[] }>(`/api/dossiers?limit=${limit}`, { signal }),
  searchDossiers: (q: string, limit = 20, signal?: AbortSignal) =>
    jsonFetch<{
      query: string;
      engine: string;
      elapsedMs: number;
      totalHits: number;
      hits: Array<DossierListItem & { snippet: string; bm25Rank: number }>;
    }>(`/api/dossiers/search?q=${encodeURIComponent(q)}&limit=${limit}`, { signal }),
  getDossier: (id: string, signal?: AbortSignal) =>
    jsonFetch<ThreatDossier>(`/api/dossiers/${encodeURIComponent(id)}`, { signal }),
  addClaimReview: (
    dossierId: string,
    payload: {
      claimId: string;
      analystName: string;
      analystRole: string;
      decision: AnalystDecision;
      rationale: string;
    },
  ) =>
    jsonFetch<{ review: AnalystClaimReview; dossier: ThreatDossier }>(
      `/api/dossiers/${encodeURIComponent(dossierId)}/reviews`,
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  finalizeSignoff: (dossierId: string, signedBy: string) =>
    jsonFetch<ThreatDossier>(`/api/dossiers/${encodeURIComponent(dossierId)}/signoff`, {
      method: 'POST',
      body: JSON.stringify({ signedBy }),
    }),
  verifyDossier: (payload: ThreatDossier | { dossier?: ThreatDossier }) =>
    jsonFetch<DossierIntegrityReport>('/api/verify/dossier', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  benchmark: () => jsonFetch<BenchmarkApiResponse>('/api/benchmark'),
  redteam: () => jsonFetch<RedTeamApiResponse>('/api/redteam'),
  runLiveBenchmark: (payload: {
    provider: 'openai' | 'anthropic' | 'gemini' | 'openrouter';
    apiKey?: string;
    model?: string;
    limit?: number;
  }) =>
    jsonFetch<{ report: BenchmarkReport; modelLabel: string }>('/api/benchmark/live', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  exportBundle: async (payload: {
    format: 'markdown' | 'sarif' | 'stix21' | 'json';
    simulation?: SimulationResult;
    dossier?: ThreatDossier;
  }): Promise<string> => {
    const res = await fetch('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`Export failed: HTTP ${res.status}`);
    return await res.text();
  },
};
