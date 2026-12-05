import type { AtomicClaimInput } from '../../shared/types';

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
