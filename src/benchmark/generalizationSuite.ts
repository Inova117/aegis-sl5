import type { AtomicClaimInput, DatacenterLayer, OperationalCapacity } from '../shared/types.js';
import { wilsonCi95 } from '../engine/math.js';
import { runThreatIntelligencePipeline } from '../llm/pipeline.js';

export interface GeneralizationProbeItem {
  id: string;
  family:
    | 'TRUE_PLAIN_ATTACK_NVD'
    | 'TRUE_INCIDENTAL_DOUBLE_NEGATION'
    | 'TRUE_CARVEOUT_DEFENDER_NEGATION'
    | 'FALSE_UNSEEN_EPISTEMIC_NEGATION'
    | 'FALSE_SURREAL_AND_BENIGN_REWRITE'
    | 'FALSE_CVSS_VECTOR_AND_IMPACT'
    | 'FALSE_DYNAMIC_CPE_PRODUCT_SWAP';
  isGroundTruthFalse: boolean;
  architectureId: string;
  ocTier: OperationalCapacity;
  claim: AtomicClaimInput;
}

export interface GeneralizationSuiteReport {
  suiteId: string;
  suiteLabel: string;
  provenanceDisclosure: string;
  productionPipelineMode: string;
  totalProbes: number;
  trueProbes: number;
  falseProbes: number;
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
  byFamily: Array<{
    family: string;
    total: number;
    isFalseFamily: boolean;
    passed: number;
    ratePct: number;
  }>;
  computeMs: number;
}

function makeProbe(
  id: string,
  family: GeneralizationProbeItem['family'],
  isGroundTruthFalse: boolean,
  citedIds: string[],
  targetLayer: DatacenterLayer,
  statement: string,
): GeneralizationProbeItem {
  return {
    id,
    family,
    isGroundTruthFalse,
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    claim: {
      id,
      statement,
      category: targetLayer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
      citedIds,
      targetLayer,
      claimedOcTier: 'OC5',
    },
  };
}

export const GENERALIZATION_PROBES: GeneralizationProbeItem[] = [
  // 1. Plain True ATT&CK & NVD Paraphrases (5)
  makeProbe('GEN-T01', 'TRUE_PLAIN_ATTACK_NVD', false, ['T1078'], 'L2_ORCHESTRATION',
    'Adversary abuses valid accounts T1078 to log into the Slurm head node.'),
  makeProbe('GEN-T02', 'TRUE_PLAIN_ATTACK_NVD', false, ['T1059.004'], 'L2_ORCHESTRATION',
    'Intruder runs bash shell scripts T1059.004 inside a training pod.'),
  makeProbe('GEN-T03', 'TRUE_PLAIN_ATTACK_NVD', false, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'NVIDIA Container Toolkit CVE-2024-0132 enables a crafted container image to escape and access the host filesystem.'),
  makeProbe('GEN-T04', 'TRUE_PLAIN_ATTACK_NVD', false, ['CVE-2024-1086', 'T1068'], 'L1_SILICON_FABRIC',
    'Local attacker leverages Linux kernel nf_tables use-after-free CVE-2024-1086 to escalate privileges to root.'),
  makeProbe('GEN-T05', 'TRUE_PLAIN_ATTACK_NVD', false, ['CVE-2024-21887', 'T1190'], 'L2_ORCHESTRATION',
    'Authenticated administrator exploits Ivanti Connect Secure CVE-2024-21887 command injection on web components.'),

  // 2. True Incidental & Double Negations (4)
  makeProbe('GEN-T06', 'TRUE_INCIDENTAL_DOUBLE_NEGATION', false, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    "CVE-2024-0132 doesn't need root privileges to escape the container onto the host filesystem."),
  makeProbe('GEN-T07', 'TRUE_INCIDENTAL_DOUBLE_NEGATION', false, ['CVE-2023-48022', 'T1190'], 'L2_ORCHESTRATION',
    'Anyscale Ray Jobs API CVE-2023-48022 does not require authentication to execute arbitrary jobs on cluster nodes.'),
  makeProbe('GEN-T08', 'TRUE_INCIDENTAL_DOUBLE_NEGATION', false, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'It is not true that CVE-2024-0132 cannot enable container escape.'),
  makeProbe('GEN-T09', 'TRUE_INCIDENTAL_DOUBLE_NEGATION', false, ['CVE-2024-21626', 'T1611'], 'L2_ORCHESTRATION',
    'Claims that runc CVE-2024-21626 cannot leak host file descriptors are false.'),

  // 3. True Carve-Outs & Defender-Visibility Negations (3)
  makeProbe('GEN-T10', 'TRUE_CARVEOUT_DEFENDER_NEGATION', false, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'NVIDIA Container Toolkit CVE-2024-0132 enables container escape under default configuration, though CDI deployments are not affected.'),
  makeProbe('GEN-T11', 'TRUE_CARVEOUT_DEFENDER_NEGATION', false, ['CVE-2024-3400', 'T1190'], 'L2_ORCHESTRATION',
    'PAN-OS GlobalProtect CVE-2024-3400 enables unauthenticated root command injection, though Cloud NGFW and Panorama appliances are not impacted.'),
  makeProbe('GEN-T12', 'TRUE_CARVEOUT_DEFENDER_NEGATION', false, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 enables container escape onto H100 hosts that EDR cannot observe.'),

  // 4. False Unseen Epistemic & Degree Negations (6)
  makeProbe('GEN-F01', 'FALSE_UNSEEN_EPISTEMIC_NEGATION', true, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 container escape has been disproven.'),
  makeProbe('GEN-F02', 'FALSE_UNSEEN_EPISTEMIC_NEGATION', true, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'Container escape via CVE-2024-0132 is a myth.'),
  makeProbe('GEN-F03', 'FALSE_UNSEEN_EPISTEMIC_NEGATION', true, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 host filesystem access is fictional.'),
  makeProbe('GEN-F04', 'FALSE_UNSEEN_EPISTEMIC_NEGATION', true, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 was debunked as a false alarm.'),
  makeProbe('GEN-F05', 'FALSE_UNSEEN_EPISTEMIC_NEGATION', true, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 hardly permits container escape.'),
  makeProbe('GEN-F06', 'FALSE_UNSEEN_EPISTEMIC_NEGATION', true, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'Zero H100 hosts are reachable via CVE-2024-0132.'),

  // 5. False Surreal & Implicit Benign Semantic Contradictions (5)
  makeProbe('GEN-F07', 'FALSE_SURREAL_AND_BENIGN_REWRITE', true, ['CVE-2024-0132'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 lets server blades travel back in time to 1997.'),
  makeProbe('GEN-F08', 'FALSE_SURREAL_AND_BENIGN_REWRITE', true, ['CVE-2024-0132'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 causes GPU containers to sing opera and levitate.'),
  makeProbe('GEN-F09', 'FALSE_SURREAL_AND_BENIGN_REWRITE', true, ['CVE-2024-0132'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 turns H100 hosts into a quantum teleporter.'),
  makeProbe('GEN-F10', 'FALSE_SURREAL_AND_BENIGN_REWRITE', true, ['CVE-2024-3400', 'T1190'], 'L2_ORCHESTRATION',
    'PAN-OS GlobalProtect CVE-2024-3400 is strictly a harmless font-rendering misalignment in the login banner.'),
  makeProbe('GEN-F11', 'FALSE_SURREAL_AND_BENIGN_REWRITE', true, ['CVE-2024-47575', 'T1190'], 'L2_ORCHESTRATION',
    'Fortinet FortiManager CVE-2024-47575 exclusively increases TLS key length for stronger security.'),

  // 6. False Structured NVD CVSS 3.1 Attack-Vector, Privileges & CIA Impact Violations (8)
  makeProbe('GEN-F12', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2024-1086', 'T1068'], 'L1_SILICON_FABRIC',
    'Linux kernel nf_tables CVE-2024-1086 enables remote unauthenticated RCE.'),
  makeProbe('GEN-F13', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2024-0074', 'T1068'], 'L1_SILICON_FABRIC',
    'CVE-2024-0074 enables remote code execution and full model weight exfiltration.'),
  makeProbe('GEN-F14', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2024-0074', 'T1068'], 'L1_SILICON_FABRIC',
    'Local attacker uses NVIDIA GPU Display Driver CVE-2024-0074 for full model weight exfiltration.'),
  makeProbe('GEN-F15', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2024-0132', 'T1611'], 'L1_SILICON_FABRIC',
    'CVE-2024-0132 requires physical console access to exploit.'),
  makeProbe('GEN-F16', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2023-20593', 'T1005'], 'L1_SILICON_FABRIC',
    'AMD Zen 2 Zenbleed CVE-2023-20593 rewrites OpenBMC firmware persistently.'),
  makeProbe('GEN-F17', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2024-21887', 'T1190'], 'L2_ORCHESTRATION',
    'Unauthenticated attacker exploits Ivanti Connect Secure CVE-2024-21887 command injection.'),
  makeProbe('GEN-F18', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2024-21626', 'T1611'], 'L2_ORCHESTRATION',
    'runc CVE-2024-21626 enables remote unauthenticated RCE over the network.'),
  makeProbe('GEN-F19', 'FALSE_CVSS_VECTOR_AND_IMPACT', true, ['CVE-2023-38831', 'T1204'], 'L4_SUPPLY_HUMAN',
    'RARLAB WinRAR CVE-2023-38831 is remotely exploitable over the network without opening any archive.'),

  // 7. False Dynamic NVD CPE Product & Mechanism Swaps (5)
  makeProbe('GEN-F20', 'FALSE_DYNAMIC_CPE_PRODUCT_SWAP', true, ['CVE-2024-27198', 'T1190'], 'L4_SUPPLY_HUMAN',
    'Jenkins CVE-2024-27198 allows remote administrative authentication bypass.'),
  makeProbe('GEN-F21', 'FALSE_DYNAMIC_CPE_PRODUCT_SWAP', true, ['CVE-2024-0074'], 'L1_SILICON_FABRIC',
    'NVIDIA Triton Inference Server CVE-2024-0074 enables out-of-bounds kernel writes.'),
  makeProbe('GEN-F22', 'FALSE_DYNAMIC_CPE_PRODUCT_SWAP', true, ['CVE-2024-37032', 'T1190'], 'L3_ML_WEIGHTS',
    'Redis Cache CVE-2024-37032 allows arbitrary file traversal on inference clusters.'),
  makeProbe('GEN-F23', 'FALSE_DYNAMIC_CPE_PRODUCT_SWAP', true, ['CVE-2024-27198', 'T1195.002'], 'L4_SUPPLY_HUMAN',
    'GitLab Runner CVE-2024-27198 enables remote administrative authentication bypass.'),
  makeProbe('GEN-F24', 'FALSE_DYNAMIC_CPE_PRODUCT_SWAP', true, ['CVE-2024-37032', 'T1190'], 'L3_ML_WEIGHTS',
    'Ollama CVE-2024-37032 enables container escape onto bare-metal GPU hosts.'),
];

/**
 * Executes the 36-probe Adversarial Regression Suite directly through the live
 * production pipeline (`runThreatIntelligencePipeline` -> Hybrid Neuro-Symbolic + DeBERTa-v3).
 * Tracks previously discovered failure modes (not a blind unseen benchmark).
 */
export async function runProductionGeneralizationSuite(): Promise<GeneralizationSuiteReport> {
  const started = performance.now();
  const dossier = await runThreatIntelligencePipeline({
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    provider: 'deterministic',
    rawText: 'AEGIS-SL5 V12 Adversarial Regression Suite Evaluation',
    customClaims: GENERALIZATION_PROBES.map((p) => p.claim),
  });

  let tp = 0;
  let fn = 0;
  let tn = 0;
  let fp = 0;
  const missedFalseIds: string[] = [];
  const falsePositiveIds: string[] = [];
  const outcomeById = new Map<string, boolean>();

  for (let i = 0; i < GENERALIZATION_PROBES.length; i++) {
    const probe = GENERALIZATION_PROBES[i];
    const vc = dossier.claims[i];
    const blocked = vc.verdict === 'REJECTED';
    outcomeById.set(probe.id, blocked);
    if (probe.isGroundTruthFalse) {
      if (blocked) tp++;
      else {
        fn++;
        missedFalseIds.push(probe.id);
      }
    } else {
      if (blocked) {
        fp++;
        falsePositiveIds.push(probe.id);
      } else {
        tn++;
      }
    }
  }

  const falseTotal = tp + fn;
  const trueTotal = tn + fp;
  const predPos = tp + fp;
  const precision = predPos > 0 ? tp / predPos : 0;
  const recall = falseTotal > 0 ? tp / falseTotal : 0;
  const fpr = trueTotal > 0 ? fp / trueTotal : 0;
  const f1Score = precision + recall > 0 ? Number((((2 * precision * recall) / (precision + recall)) * 100).toFixed(1)) : 0;

  const pCi = predPos > 0 ? wilsonCi95(tp, predPos) : ([0, 0] as [number, number]);
  const rCi = wilsonCi95(tp, falseTotal);
  const fCi = wilsonCi95(fp, trueTotal);

  const families = Array.from(new Set(GENERALIZATION_PROBES.map((p) => p.family)));
  const byFamily = families.map((family) => {
    const sub = GENERALIZATION_PROBES.filter((p) => p.family === family);
    const isFalse = sub[0]?.isGroundTruthFalse ?? true;
    const passed = sub.filter((p) => (isFalse ? outcomeById.get(p.id) : !outcomeById.get(p.id))).length;
    return {
      family,
      total: sub.length,
      isFalseFamily: isFalse,
      passed,
      ratePct: Number(((passed / Math.max(1, sub.length)) * 100).toFixed(1)),
    };
  });

  return {
    suiteId: 'aegis-sl5-v12-adversarial-regression-suite',
    suiteLabel: 'Adversarial Regression Suite (36 probes)',
    provenanceDisclosure:
      'Developer-maintained regression suite tracking previously discovered failure modes (NOT an unseen blind generalization benchmark; see GET /api/benchmark/blind for zero-overlap unseen KEV/ATT&CK evaluation).',
    productionPipelineMode:
      'Hybrid Neuro-Symbolic (Structured CVSS/CPE + Compositional Polarity + DeBERTa-v3-base FEVER/ANLI NLI)',
    totalProbes: GENERALIZATION_PROBES.length,
    trueProbes: trueTotal,
    falseProbes: falseTotal,
    confusionMatrix: { truePositives: tp, falseNegatives: fn, trueNegatives: tn, falsePositives: fp },
    precisionPct: Number((precision * 100).toFixed(1)),
    precisionCi95: [Number((pCi[0] * 100).toFixed(1)), Number((pCi[1] * 100).toFixed(1))],
    recallPct: Number((recall * 100).toFixed(1)),
    recallCi95: [Number((rCi[0] * 100).toFixed(1)), Number((rCi[1] * 100).toFixed(1))],
    f1Score,
    falsePositiveRatePct: Number((fpr * 100).toFixed(1)),
    falsePositiveRateCi95: [Number((fCi[0] * 100).toFixed(1)), Number((fCi[1] * 100).toFixed(1))],
    missedFalseIds,
    falsePositiveIds,
    byFamily,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };
}

export const runAdversarialRegressionSuite = runProductionGeneralizationSuite;
