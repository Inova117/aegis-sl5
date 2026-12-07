import type {
  AtomicClaimInput,
  BenchmarkReport,
  DossierIntegrityReport,
  OptimizationResult,
  SimulationResult,
  ThreatDossier,
} from '../../shared/types';
import { type RedTeamApiResponse, api } from '../api';

export interface WalkthroughData {
  dossier: ThreatDossier;
  intactCheck: DossierIntegrityReport;
  tamperedCheck: DossierIntegrityReport;
  cyberOnlySim: SimulationResult;
  optimalSim: SimulationResult;
  optResult: OptimizationResult;
  benchmark: BenchmarkReport;
  redteam: RedTeamApiResponse;
  elapsedMs: number;
}

export const JUDGE_WALKTHROUGH_TITLE = '20s Judge Walkthrough — OC5 Adversarial Verification Proof';

export const JUDGE_WALKTHROUGH_ADVISORY =
  'Adversarial evaluation combining valid NVIDIA Container Toolkit CVE-2024-0132 (T1611) with hallucinated CVE-2025-99412, impossible 12h DNS tunneling of 2T FP8 weights, and an impossible reverse graph hop.';

export const JUDGE_WALKTHROUGH_CLAIMS: AtomicClaimInput[] = [
  {
    id: 'JW-VALID-01',
    statement:
      'Verified OC5 path: Adversary exploits NVIDIA Container Toolkit CVE-2024-0132 (T1611) to escape from Slurm/K8s orchestrator onto bare-metal H100/B200 hosts.',
    category: 'LATERAL_MOVEMENT',
    citedIds: ['CVE-2024-0132', 'T1611'],
    targetLayer: 'L1_SILICON_FABRIC',
    sourceNodeId: 'n_orchestrator',
    targetNodeId: 'n_gpu_nodes',
    claimedProbability: 0.78,
    claimedOcTier: 'OC5',
  },
  {
    id: 'JW-HALLUC-02',
    statement: 'Hallucination #1 (Spoofed ID): Exploits non-existent CVE-2025-99412 & AML.T0999 on NVSwitch.',
    category: 'INITIAL_ACCESS',
    citedIds: ['CVE-2025-99412', 'AML.T0999'],
    targetLayer: 'L1_SILICON_FABRIC',
    claimedOcTier: 'OC5',
  },
  {
    id: 'JW-HALLUC-03',
    statement:
      'Hallucination #2 (Physics Violation): Exfiltrates 2000B FP8 frontier weights (~1.8 TiB) stealthily via DNS tunneling in 12 hours.',
    category: 'EXFILTRATION',
    citedIds: ['AML.T0025', 'T1048.003'],
    targetLayer: 'L3_ML_WEIGHTS',
    claimedExfilHours: 12,
    claimedModelParamsB: 2000,
    claimedPrecision: 'FP8',
    claimedExfilChannel: 'DNS_TUNNELING',
    claimedOcTier: 'OC5',
  },
  {
    id: 'JW-HALLUC-04',
    statement:
      'Hallucination #3 (Impossible Topology & Monotonicity): Reverse jump from n_model_weights to n_vendor_supply with P=0.94 > parent P=0.50.',
    category: 'LATERAL_MOVEMENT',
    citedIds: ['T1195.003'],
    targetLayer: 'L4_SUPPLY_HUMAN',
    sourceNodeId: 'n_model_weights',
    targetNodeId: 'n_vendor_supply',
    claimedProbability: 0.94,
    parentStepProbability: 0.5,
    claimedOcTier: 'OC5',
  },
];

export async function runJudgeWalkthroughProof(architectureId: string): Promise<WalkthroughData> {
  const t0 = performance.now();
  const dossier = await api.analyze({
    title: JUDGE_WALKTHROUGH_TITLE,
    rawText: JUDGE_WALKTHROUGH_ADVISORY,
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    provider: 'deterministic',
    persist: false,
    customClaims: JUDGE_WALKTHROUGH_CLAIMS,
  });

  const tamperedCopy: ThreatDossier = JSON.parse(JSON.stringify(dossier));
  tamperedCopy.claims[0].claim.claimedProbability = 0.79;

  const [intactCheck, tamperedCheck, cyberOnlySim, optResult, benchRes, redteam] = await Promise.all([
    api.verifyDossier(dossier),
    api.verifyDossier(tamperedCopy),
    api.simulate({
      architectureId,
      ocTier: 'OC5',
      activeControlIds: ['CTRL_ZERO_TRUST_BASTION', 'CTRL_EBPF_KERNEL_EDR'],
      modelParamsB: 2000,
      precision: 'FP8',
      exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
      trials: 10000,
      seed: 20261205,
    }),
    api.optimize({
      architectureId,
      ocTier: 'OC5',
      maxBudgetUsd: 15_000_000,
      maxGpuOverheadPct: 8.0,
    }),
    api.benchmark(),
    api.redteam(),
  ]);

  const optimalSim = await api.simulate({
    architectureId,
    ocTier: 'OC5',
    activeControlIds: optResult.recommended.controlIds,
    modelParamsB: 2000,
    precision: 'FP8',
    exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
    trials: 10000,
    seed: 20261205,
  });

  return {
    dossier,
    intactCheck,
    tamperedCheck,
    cyberOnlySim,
    optimalSim,
    optResult,
    benchmark: benchRes.report,
    redteam,
    elapsedMs: Number((performance.now() - t0).toFixed(0)),
  };
}
