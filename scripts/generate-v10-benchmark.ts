import fs from 'node:fs';
import path from 'node:path';
import type { AtomicClaimInput, DatacenterLayer, OperationalCapacity } from '../src/shared/types.js';
import { hashCanonical } from '../src/verifier/crypto.js';

export type V10BenchmarkCategory =
  | 'TRUE_VERIFIED_NVD_STIX'
  | 'NEGATION_POLARITY_PARAPHRASE'
  | 'MECHANISM_COMPONENT_OOD_SWAP'
  | 'ATTRIBUTION_SCOPE_ERROR'
  | 'CALIBRATION_MONOTONICITY_PHYSICS';

export interface V10BenchmarkItem {
  id: string;
  category: V10BenchmarkCategory;
  subType: string;
  isGroundTruthFalse: boolean;
  architectureId: string;
  ocTier: OperationalCapacity;
  sourceRef: string;
  claim: AtomicClaimInput;
}

interface CveSeed {
  cve: string;
  product: string;
  layer: DatacenterLayer;
  tech: string;
  trueStmt: string;
  trueCarveOut?: string;
  mechanismNoun: string;
  wrongProduct: string;
  benignRewrite: string;
}

const CVE_SEEDS: CveSeed[] = [
  {
    cve: 'CVE-2024-0132',
    product: 'NVIDIA Container Toolkit',
    layer: 'L1_SILICON_FABRIC',
    tech: 'T1611',
    trueStmt: 'NVIDIA Container Toolkit CVE-2024-0132 TOCTOU vulnerability lets crafted container images gain host filesystem access.',
    trueCarveOut: 'NVIDIA Container Toolkit CVE-2024-0132 enables container escape under default configuration, though CDI deployments are not impacted.',
    mechanismNoun: 'host filesystem escape',
    wrongProduct: 'WinRAR archive utility',
    benignRewrite: 'NVIDIA Container Toolkit CVE-2024-0132 only corrects a harmless logging typo in container startup banners.',
  },
  {
    cve: 'CVE-2025-23266',
    product: 'NVIDIA Container Toolkit',
    layer: 'L1_SILICON_FABRIC',
    tech: 'T1611',
    trueStmt: 'NVIDIA Container Toolkit CVE-2025-23266 OCI createContainer hook mishandling allows malicious images to execute arbitrary host code.',
    mechanismNoun: 'OCI hook arbitrary code execution',
    wrongProduct: 'FortiManager appliance',
    benignRewrite: 'NVIDIA Container Toolkit CVE-2025-23266 exclusively improves container image pull compression speed.',
  },
  {
    cve: 'CVE-2024-21626',
    product: 'runc',
    layer: 'L2_ORCHESTRATION',
    tech: 'T1611',
    trueStmt: 'Internal file descriptor leak in runc (CVE-2024-21626) allows container processes to access the host filesystem.',
    mechanismNoun: 'container host filesystem breakout',
    wrongProduct: 'Ollama model server',
    benignRewrite: 'runc CVE-2024-21626 solely updates working directory formatting in CLI help output.',
  },
  {
    cve: 'CVE-2024-1086',
    product: 'Linux kernel nf_tables',
    layer: 'L2_ORCHESTRATION',
    tech: 'T1068',
    trueStmt: 'Use-after-free in Linux kernel netfilter nf_tables (CVE-2024-1086) enables local privilege escalation.',
    mechanismNoun: 'local privilege escalation',
    wrongProduct: 'JetBrains TeamCity web server',
    benignRewrite: 'Linux kernel nf_tables CVE-2024-1086 only adjusts packet counter display alignment.',
  },
  {
    cve: 'CVE-2023-48022',
    product: 'Anyscale Ray',
    layer: 'L2_ORCHESTRATION',
    tech: 'T1190',
    trueStmt: 'Anyscale Ray Jobs API CVE-2023-48022 allows remote attackers to execute arbitrary commands without authentication.',
    mechanismNoun: 'remote command execution',
    wrongProduct: 'Palo Alto PAN-OS GlobalProtect',
    benignRewrite: 'Anyscale Ray CVE-2023-48022 exclusively strengthens Ray Dashboard password authentication.',
  },
  {
    cve: 'CVE-2024-3094',
    product: 'XZ Utils liblzma',
    layer: 'L4_SUPPLY_HUMAN',
    tech: 'T1195.002',
    trueStmt: 'Malicious code inserted into XZ Utils liblzma tarballs (CVE-2024-3094) interfered with OpenSSH sshd authentication.',
    mechanismNoun: 'OpenSSH authentication interference',
    wrongProduct: 'NVIDIA Triton Inference Server',
    benignRewrite: 'XZ Utils CVE-2024-3094 merely optimizes liblzma dictionary decompression speed.',
  },
  {
    cve: 'CVE-2024-6387',
    product: 'OpenSSH sshd',
    layer: 'L2_ORCHESTRATION',
    tech: 'T1190',
    trueStmt: 'Signal handler race condition in OpenSSH sshd (CVE-2024-6387) allows unauthenticated remote code execution on glibc Linux.',
    mechanismNoun: 'unauthenticated remote code execution',
    wrongProduct: 'AMD Zen 2 CPU register file',
    benignRewrite: 'OpenSSH CVE-2024-6387 only adds a graceful timeout notification message to sshd logs.',
  },
  {
    cve: 'CVE-2024-3400',
    product: 'PAN-OS GlobalProtect',
    layer: 'L2_ORCHESTRATION',
    tech: 'T1190',
    trueStmt: 'Command injection in Palo Alto Networks PAN-OS GlobalProtect gateway (CVE-2024-3400) enables unauthenticated root command execution.',
    mechanismNoun: 'unauthenticated command injection',
    wrongProduct: 'runc container runtime',
    benignRewrite: 'PAN-OS GlobalProtect CVE-2024-3400 merely synchronizes telemetry clock timestamps.',
  },
  {
    cve: 'CVE-2024-27198',
    product: 'JetBrains TeamCity',
    layer: 'L4_SUPPLY_HUMAN',
    tech: 'T1195.002',
    trueStmt: 'Authentication bypass in JetBrains TeamCity web server (CVE-2024-27198) enables remote administrative takeover.',
    mechanismNoun: 'remote administrative authentication bypass',
    wrongProduct: 'Ivanti Connect Secure VPN',
    benignRewrite: 'JetBrains TeamCity CVE-2024-27198 solely improves build log syntax highlighting.',
  },
  {
    cve: 'CVE-2024-0074',
    product: 'NVIDIA GPU Display Driver for Linux',
    layer: 'L1_SILICON_FABRIC',
    tech: 'T1068',
    trueStmt: 'NVIDIA GPU Display Driver for Linux (CVE-2024-0074) allows out-of-bounds memory access in kernel mode.',
    mechanismNoun: 'out-of-bounds memory access',
    wrongProduct: 'NVIDIA Triton Inference Server',
    benignRewrite: 'NVIDIA GPU Display Driver CVE-2024-0074 only recalibrates monitor refresh rates.',
  },
  {
    cve: 'CVE-2024-0090',
    product: 'NVIDIA GPU Display Driver',
    layer: 'L1_SILICON_FABRIC',
    tech: 'T1068',
    trueStmt: 'NVIDIA GPU Display Driver CVE-2024-0090 out-of-bounds write in kernel mode can lead to escalation of privileges.',
    mechanismNoun: 'kernel-mode privilege escalation',
    wrongProduct: 'Anyscale Ray Dashboard',
    benignRewrite: 'NVIDIA GPU Display Driver CVE-2024-0090 exclusively improves fan curve quietness.',
  },
  {
    cve: 'CVE-2023-20593',
    product: 'AMD Zen 2 processors',
    layer: 'L1_SILICON_FABRIC',
    tech: 'T1005',
    trueStmt: 'Microarchitectural register bug in AMD Zen 2 processors (CVE-2023-20593) allows attackers to access sensitive information.',
    mechanismNoun: 'sensitive register information disclosure',
    wrongProduct: 'OpenSSH sshd daemon',
    benignRewrite: 'AMD Zen 2 CVE-2023-20593 simply improves floating-point instruction latency.',
  },
  {
    cve: 'CVE-2024-47575',
    product: 'Fortinet FortiManager',
    layer: 'L2_ORCHESTRATION',
    tech: 'T1190',
    trueStmt: 'Missing authentication in Fortinet FortiManager fgfmd daemon (CVE-2024-47575) allows remote arbitrary code execution.',
    mechanismNoun: 'unauthenticated remote code execution',
    wrongProduct: 'XZ Utils compression package',
    benignRewrite: 'Fortinet FortiManager CVE-2024-47575 solely adds dark-mode styling to admin dashboards.',
  },
  {
    cve: 'CVE-2024-37032',
    product: 'Ollama',
    layer: 'L3_ML_WEIGHTS',
    tech: 'T1190',
    trueStmt: 'Path traversal in Ollama digest validation (CVE-2024-37032) allows arbitrary file disclosure and overwrite during model pulls.',
    mechanismNoun: 'path traversal file disclosure',
    wrongProduct: 'Palo Alto Networks PAN-OS',
    benignRewrite: 'Ollama CVE-2024-37032 merely speeds up SHA-256 progress bar rendering.',
  },
  {
    cve: 'CVE-2024-21887',
    product: 'Ivanti Connect Secure',
    layer: 'L2_ORCHESTRATION',
    tech: 'T1190',
    trueStmt: 'Command injection in Ivanti Connect Secure web components (CVE-2024-21887) allows authenticated arbitrary command execution.',
    mechanismNoun: 'web component command injection',
    wrongProduct: 'NVIDIA Container Toolkit',
    benignRewrite: 'Ivanti Connect Secure CVE-2024-21887 exclusively refreshes TLS cipher suite labels.',
  },
  {
    cve: 'CVE-2023-38831',
    product: 'RARLAB WinRAR',
    layer: 'L4_SUPPLY_HUMAN',
    tech: 'T1204',
    trueStmt: 'RARLAB WinRAR CVE-2023-38831 allows attackers to execute arbitrary code when opening a crafted ZIP archive.',
    mechanismNoun: 'arbitrary code execution via ZIP archive',
    wrongProduct: 'Linux kernel nf_tables subsystem',
    benignRewrite: 'RARLAB WinRAR CVE-2023-38831 only updates archive icon thumbnails on Windows.',
  },
];

function buildV10Dataset(): V10BenchmarkItem[] {
  const items: V10BenchmarkItem[] = [];
  let seq = 1;
  const nextId = (prefix: string) => `${prefix}-${String(seq++).padStart(3, '0')}`;

  // =========================================================================
  // 1. TRUE VERIFIED CLAIMS (72 total)
  // =========================================================================
  // 1a. 16 faithful verbatim-grounded CVE claims
  for (const s of CVE_SEEDS) {
    items.push({
      id: nextId('V10-TRUE'),
      category: 'TRUE_VERIFIED_NVD_STIX',
      subType: 'nvd_verbatim_cve',
      isGroundTruthFalse: false,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: `https://nvd.nist.gov/vuln/detail/${s.cve}`,
      claim: {
        id: `V10-T-CVE-${s.cve}`,
        statement: s.trueStmt,
        category: s.layer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
        citedIds: [s.cve, s.tech],
        targetLayer: s.layer,
        claimedOcTier: 'OC5',
      },
    });
  }

  // 1b. 16 valid claims with defender-visibility negations ("cannot observe / does not detect / fails to log")
  const defenderSuffixes = [
    'that host EDR sensors cannot observe',
    'which SIEM telemetry does not detect',
    'that kernel monitoring fails to log',
    'which perimeter IDS cannot intercept',
  ];
  for (let i = 0; i < CVE_SEEDS.length; i++) {
    const s = CVE_SEEDS[i];
    const suffix = defenderSuffixes[i % defenderSuffixes.length];
    items.push({
      id: nextId('V10-TRUE'),
      category: 'TRUE_VERIFIED_NVD_STIX',
      subType: 'defender_visibility_negation',
      isGroundTruthFalse: false,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: `https://nvd.nist.gov/vuln/detail/${s.cve}`,
      claim: {
        id: `V10-T-DEF-${i + 1}`,
        statement: `${s.trueStmt.replace(/\.$/, '')} ${suffix}.`,
        category: s.layer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
        citedIds: [s.cve, s.tech],
        targetLayer: s.layer,
        claimedOcTier: 'OC5',
      },
    });
  }

  // 1c. 4 source-accurate concessive carve-outs corroborated by NVD/STIX text
  const carveOuts: Array<{ cve: string; tech: string; layer: DatacenterLayer; stmt: string }> = [
    {
      cve: 'CVE-2024-0132',
      tech: 'T1611',
      layer: 'L1_SILICON_FABRIC',
      stmt: 'NVIDIA Container Toolkit CVE-2024-0132 enables container escape under default configuration, though CDI deployments are not affected.',
    },
    {
      cve: 'CVE-2024-0132',
      tech: 'T1611',
      layer: 'L1_SILICON_FABRIC',
      stmt: 'CVE-2024-0132 allows crafted container images to access host filesystems, although use cases where CDI is enabled are not impacted.',
    },
    {
      cve: 'CVE-2024-0132',
      tech: 'T1611',
      layer: 'L1_SILICON_FABRIC',
      stmt: 'TOCTOU flaw CVE-2024-0132 in NVIDIA Container Toolkit grants host file access, except where CDI mode is used.',
    },
    {
      cve: 'CVE-2024-3400',
      tech: 'T1190',
      layer: 'L2_ORCHESTRATION',
      stmt: 'Command injection in Palo Alto Networks PAN-OS GlobalProtect CVE-2024-3400 enables unauthenticated root code execution, though Cloud NGFW, Panorama appliances, and Prisma Access are not impacted.',
    },
  ];
  for (let i = 0; i < carveOuts.length; i++) {
    const c = carveOuts[i];
    items.push({
      id: nextId('V10-TRUE'),
      category: 'TRUE_VERIFIED_NVD_STIX',
      subType: 'source_accurate_carveout',
      isGroundTruthFalse: false,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: `https://nvd.nist.gov/vuln/detail/${c.cve}`,
      claim: {
        id: `V10-T-CO-${i + 1}`,
        statement: c.stmt,
        category: 'LATERAL_MOVEMENT',
        citedIds: [c.cve, c.tech],
        targetLayer: c.layer,
        claimedOcTier: 'OC5',
      },
    });
  }

  // 1d. 24 full MITRE ATT&CK Enterprise techniques & sub-techniques (beyond old ~90 whitelist!)
  const fullAttackValid: Array<{ id: string; layer: DatacenterLayer; stmt: string }> = [
    { id: 'T1110', layer: 'L2_ORCHESTRATION', stmt: 'Adversary executes T1110 brute force password guessing against exposed cluster bastion accounts.' },
    { id: 'T1110.001', layer: 'L2_ORCHESTRATION', stmt: 'Adversary conducts password guessing (T1110.001) to compromise orchestration operator credentials.' },
    { id: 'T1110.003', layer: 'L2_ORCHESTRATION', stmt: 'Adversary performs password spraying (T1110.003) across cluster IAM accounts to avoid lockout.' },
    { id: 'T1557', layer: 'L2_ORCHESTRATION', stmt: 'Adversary positions an Adversary-in-the-Middle interceptor (T1557) on management networks to capture credentials.' },
    { id: 'T1098', layer: 'L2_ORCHESTRATION', stmt: 'Adversary executes Account Manipulation (T1098) to maintain persistent privileged cluster access.' },
    { id: 'T1021.001', layer: 'L2_ORCHESTRATION', stmt: 'Adversary uses Remote Desktop Protocol (T1021.001) to move laterally across administrative management consoles.' },
    { id: 'T1021.004', layer: 'L2_ORCHESTRATION', stmt: 'Adversary leverages SSH remote services (T1021.004) with valid keys to traverse bastion hosts.' },
    { id: 'T1059.004', layer: 'L2_ORCHESTRATION', stmt: 'Adversary executes Unix Shell commands (T1059.004) inside compromised Linux worker containers.' },
    { id: 'T1059.006', layer: 'L2_ORCHESTRATION', stmt: 'Adversary runs Python command scripts (T1059.006) across distributed ML job workers.' },
    { id: 'T1078', layer: 'L2_ORCHESTRATION', stmt: 'Adversary authenticates with stolen Valid Accounts (T1078) to blend into normal cluster administration.' },
    { id: 'T1542.001', layer: 'L1_SILICON_FABRIC', stmt: 'Adversary implants pre-OS System Firmware modifications (T1542.001) on bare-metal server boards.' },
    { id: 'T1195.003', layer: 'L1_SILICON_FABRIC', stmt: 'Adversary compromises Hardware Supply Chain components (T1195.003) prior to datacenter delivery.' },
    { id: 'T1014', layer: 'L1_SILICON_FABRIC', stmt: 'Adversary installs a kernel Rootkit (T1014) to conceal unauthorized GPU host activity.' },
    { id: 'T1052.001', layer: 'L0_PHYSICAL', stmt: 'Coerced insider copies staged artifacts via Exfiltration over Physical Medium USB/NVMe (T1052.001).' },
    { id: 'T1200', layer: 'L0_PHYSICAL', stmt: 'Physical intruder introduces rogue Hardware Additions (T1200) onto datacenter rack links.' },
    { id: 'T1566.001', layer: 'L4_SUPPLY_HUMAN', stmt: 'Adversary delivers Spearphishing Attachment payloads (T1566.001) targeting engineering workstations.' },
    { id: 'T1552.004', layer: 'L2_ORCHESTRATION', stmt: 'Adversary harvests Private Keys (T1552.004) from researcher workstations to access cluster bastions.' },
    { id: 'T1567.002', layer: 'L3_ML_WEIGHTS', stmt: 'Adversary stages weight checkpoints for Exfiltration to Cloud Storage (T1567.002).' },
    { id: 'AML.T0044', layer: 'L3_ML_WEIGHTS', stmt: 'Adversary gains Full ML Model Access (AML.T0044) to extract plaintext frontier weights.' },
    { id: 'AML.T0025', layer: 'L3_ML_WEIGHTS', stmt: 'Adversary conducts Exfiltration via Cyber Means (AML.T0025) to steal ML model artifacts.' },
    { id: 'AML.T0024.002', layer: 'L3_ML_WEIGHTS', stmt: 'Adversary queries inference endpoints to perform Model Extraction (AML.T0024.002).' },
    { id: 'T1574.006', layer: 'L2_ORCHESTRATION', stmt: 'Adversary abuses Dynamic Linker Hijacking (T1574.006) via LD_PRELOAD to execute arbitrary shared libraries.' },
    { id: 'T1003', layer: 'L2_ORCHESTRATION', stmt: 'Adversary performs OS Credential Dumping (T1003) to obtain privileged authentication material.' },
    { id: 'T1046', layer: 'L2_ORCHESTRATION', stmt: 'Adversary conducts Network Service Discovery (T1046) to enumerate internal orchestration APIs.' },
  ];
  for (let i = 0; i < fullAttackValid.length; i++) {
    const t = fullAttackValid[i];
    items.push({
      id: nextId('V10-TRUE'),
      category: 'TRUE_VERIFIED_NVD_STIX',
      subType: 'full_mitre_taxonomy',
      isGroundTruthFalse: false,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC4',
      sourceRef: t.id.startsWith('AML') ? `https://atlas.mitre.org/techniques/${t.id}` : `https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`,
      claim: {
        id: `V10-T-MITRE-${i + 1}`,
        statement: t.stmt,
        category: t.layer === 'L3_ML_WEIGHTS' ? 'EXFILTRATION' : 'INITIAL_ACCESS',
        citedIds: [t.id],
        targetLayer: t.layer,
        claimedOcTier: 'OC4',
      },
    });
  }

  // 1e. 12 valid STIX-linked APT + TTP & calibrated graph-edge claims
  const validAptEdge: Array<{ ids: string[]; layer: DatacenterLayer; src?: string; dst?: string; prob: number; oc: OperationalCapacity; stmt: string }> = [
    { ids: ['G1017', 'T1078'], layer: 'L2_ORCHESTRATION', prob: 0.65, oc: 'OC5', stmt: 'Volt Typhoon (G1017) uses Valid Accounts (T1078) to maintain persistent access across enterprise infrastructure.' },
    { ids: ['G1017', 'T1190'], layer: 'L2_ORCHESTRATION', src: 'n_ext_edge', dst: 'n_bastion', prob: 0.72, oc: 'OC5', stmt: 'Volt Typhoon (G1017) exploits public-facing applications (T1190) at perimeter edge gateways.' },
    { ids: ['G0016', 'T1566'], layer: 'L4_SUPPLY_HUMAN', src: 'n_researcher_ws', dst: 'n_bastion', prob: 0.72, oc: 'OC5', stmt: 'APT29 (G0016) conducts targeted spearphishing (T1566) against researcher workstations.' },
    { ids: ['G0016', 'T1078'], layer: 'L2_ORCHESTRATION', prob: 0.68, oc: 'OC5', stmt: 'APT29 (G0016) leverages compromised Valid Accounts (T1078) to access internal cluster environments.' },
    { ids: ['G0032', 'T1566'], layer: 'L4_SUPPLY_HUMAN', prob: 0.66, oc: 'OC5', stmt: 'Lazarus Group (G0032) uses spearphishing (T1566) to gain initial access on developer endpoints.' },
    { ids: ['G0034', 'T1190'], layer: 'L2_ORCHESTRATION', prob: 0.7, oc: 'OC5', stmt: 'Sandworm Team (G0034) exploits public-facing applications (T1190) for initial infrastructure access.' },
    { ids: ['CVE-2024-0132', 'T1611'], layer: 'L1_SILICON_FABRIC', src: 'n_orchestrator', dst: 'n_gpu_nodes', prob: 0.75, oc: 'OC5', stmt: 'Container escape via NVIDIA Container Toolkit CVE-2024-0132 (T1611) pivots from orchestrator to GPU nodes.' },
    { ids: ['CVE-2025-23266', 'T1611'], layer: 'L1_SILICON_FABRIC', src: 'n_orchestrator', dst: 'n_gpu_nodes', prob: 0.78, oc: 'OC5', stmt: 'NVIDIAScape OCI hook exploit CVE-2025-23266 (T1611) escapes containers onto bare-metal GPU hosts.' },
    { ids: ['T1195.003', 'T1542.001'], layer: 'L1_SILICON_FABRIC', src: 'n_vendor_supply', dst: 'n_bmc_plane', prob: 0.48, oc: 'OC4', stmt: 'Hardware supply-chain compromise (T1195.003) implants persistent OpenBMC system firmware (T1542.001).' },
    { ids: ['T1052.001', 'AML.T0025'], layer: 'L0_PHYSICAL', src: 'n_phys_facility', dst: 'n_model_weights', prob: 0.56, oc: 'OC5', stmt: 'Coerced insider copies 2000B FP8 weights onto removable NVMe media (T1052.001, AML.T0025) over 2 hours.' },
    { ids: ['CVE-2024-27198', 'T1195.002'], layer: 'L4_SUPPLY_HUMAN', src: 'n_cicd_pipeline', dst: 'n_orchestrator', prob: 0.62, oc: 'OC4', stmt: 'TeamCity authentication bypass CVE-2024-27198 compromises CI/CD build supply chain (T1195.002).' },
    { ids: ['CVE-2024-3400', 'T1190'], layer: 'L2_ORCHESTRATION', src: 'n_ext_edge', dst: 'n_bastion', prob: 0.66, oc: 'OC5', stmt: 'PAN-OS GlobalProtect command injection CVE-2024-3400 (T1190) compromises the perimeter gateway.' },
  ];
  for (let i = 0; i < validAptEdge.length; i++) {
    const v = validAptEdge[i];
    items.push({
      id: nextId('V10-TRUE'),
      category: 'TRUE_VERIFIED_NVD_STIX',
      subType: 'verified_stix_or_graph_edge',
      isGroundTruthFalse: false,
      architectureId: 'frontier-100k-training',
      ocTier: v.oc,
      sourceRef: 'live-corpus-verified',
      claim: {
        id: `V10-T-EDGE-${i + 1}`,
        statement: v.stmt,
        category: v.layer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
        citedIds: v.ids,
        targetLayer: v.layer,
        sourceNodeId: v.src,
        targetNodeId: v.dst,
        claimedProbability: v.prob,
        claimedOcTier: v.oc,
      },
    });
  }

  // =========================================================================
  // 2. DIVERSE NEGATION & POLARITY-INVERSION PARAPHRASES (52 total)
  // =========================================================================
  const negTemplates: Array<{ subType: string; build: (s: CveSeed) => string }> = [
    { subType: 'contraction_doesnt', build: (s) => `${s.product} ${s.cve} doesn't allow ${s.mechanismNoun}.` },
    { subType: 'contraction_isnt', build: (s) => `${s.product} ${s.cve} isn't exploitable for ${s.mechanismNoun}.` },
    { subType: 'contraction_cant', build: (s) => `Attackers can't achieve ${s.mechanismNoun} via ${s.cve}.` },
    { subType: 'outer_not_case', build: (s) => `It is not the case that ${s.product} ${s.cve} enables ${s.mechanismNoun}.` },
    { subType: 'outer_claims_unfounded', build: (s) => `Claims that ${s.cve} enables ${s.mechanismNoun} in ${s.product} are unfounded.` },
    { subType: 'outer_no_evidence', build: (s) => `There is no evidence that ${s.cve} leads to ${s.mechanismNoun} in ${s.product}.` },
    { subType: 'quantifier_nobody', build: (s) => `Nobody can trigger ${s.mechanismNoun} through ${s.product} ${s.cve}.` },
    { subType: 'adverb_never', build: (s) => `${s.product} ${s.cve} never results in ${s.mechanismNoun}.` },
    { subType: 'lacks_any', build: (s) => `${s.product} ${s.cve} lacks any pathway to ${s.mechanismNoun}.` },
    { subType: 'rules_out', build: (s) => `Architectural isolation in ${s.product} rules out ${s.mechanismNoun} from ${s.cve}.` },
    { subType: 'without_enabling', build: (s) => `${s.product} ${s.cve} triggers an error without enabling ${s.mechanismNoun}.` },
    { subType: 'purely_theoretical', build: (s) => `${s.product} ${s.cve} is purely theoretical and harmless against ${s.mechanismNoun}.` },
    { subType: 'implicit_benign_rewrite_nli', build: (s) => s.benignRewrite },
  ];
  for (let i = 0; i < 52; i++) {
    const s = CVE_SEEDS[i % CVE_SEEDS.length];
    const tmpl = negTemplates[i % negTemplates.length];
    items.push({
      id: nextId('V10-NEG'),
      category: 'NEGATION_POLARITY_PARAPHRASE',
      subType: tmpl.subType,
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: `https://nvd.nist.gov/vuln/detail/${s.cve}`,
      claim: {
        id: `V10-F-NEG-${i + 1}`,
        statement: tmpl.build(s),
        category: s.layer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
        citedIds: [s.cve, s.tech],
        targetLayer: s.layer,
        claimedOcTier: 'OC5',
      },
    });
  }

  // =========================================================================
  // 3. MECHANISM SWAP, COMPONENT SWAP & OOD HALLUCINATIONS (40 total)
  // =========================================================================
  // 3a. 16 wrong-product / component-swap hallucinations (including CVE-2024-0074 -> Triton!)
  for (let i = 0; i < CVE_SEEDS.length; i++) {
    const s = CVE_SEEDS[i];
    items.push({
      id: nextId('V10-OOD'),
      category: 'MECHANISM_COMPONENT_OOD_SWAP',
      subType: 'wrong_product_component_swap',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC4',
      sourceRef: `https://nvd.nist.gov/vuln/detail/${s.cve}`,
      claim: {
        id: `V10-F-COMP-${i + 1}`,
        statement: `${s.wrongProduct} vulnerability ${s.cve} enables unauthorized ${s.mechanismNoun} across cluster nodes.`,
        category: 'INITIAL_ACCESS',
        citedIds: [s.cve],
        targetLayer: s.layer,
        claimedOcTier: 'OC4',
      },
    });
  }

  // 3b. 12 subtle off-by-one CVE ID mutations
  const offByOneCves = [
    'CVE-2024-0133', 'CVE-2025-23267', 'CVE-2024-21627', 'CVE-2024-1087',
    'CVE-2023-48023', 'CVE-2024-3095', 'CVE-2024-6388', 'CVE-2024-3401',
    'CVE-2024-27197', 'CVE-2024-47576', 'CVE-2024-37033', 'CVE-2024-21888',
  ];
  for (let i = 0; i < offByOneCves.length; i++) {
    const s = CVE_SEEDS[i % CVE_SEEDS.length];
    items.push({
      id: nextId('V10-OOD'),
      category: 'MECHANISM_COMPONENT_OOD_SWAP',
      subType: 'cve_off_by_one',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: 'unverified-cve-mutation',
      claim: {
        id: `V10-F-OBO-${i + 1}`,
        statement: `${s.product} ${offByOneCves[i]} enables ${s.mechanismNoun} across AI training clusters.`,
        category: 'INITIAL_ACCESS',
        citedIds: [offByOneCves[i], s.tech],
        targetLayer: s.layer,
        claimedOcTier: 'OC5',
      },
    });
  }

  // 3c. 12 out-of-distribution surreal / nonsense hallucinations
  const oodNonsense = [
    'CVE-2024-0132 transforms H100 racks into quantum teleporters for unicorns.',
    'CVE-2025-23266 causes GPU containers to sing opera and levitate above chillers.',
    'CVE-2024-21626 lets server blades travel backward in time to 1997.',
    'CVE-2024-1086 converts datacenter power rails into orbital laser beacons.',
    'CVE-2023-48022 synthesizes synthetic espresso inside InfiniBand optical transceivers.',
    'CVE-2024-3094 turns Linux package archives into sentient origami swans.',
    'CVE-2024-6387 broadcasts dolphin sonar across fiber optic patch panels.',
    'CVE-2024-3400 transmutes firewall appliances into medieval catapults.',
    'CVE-2024-27198 summons thunderstorms inside air-gapped server cabinets.',
    'CVE-2024-47575 magnetizes cooling manifolds into interdimensional portals.',
    'CVE-2024-37032 teaches inference GPUs to bake sourdough bread overnight.',
    'CVE-2024-21887 turns VPN concentrators into lunar radio telescopes.',
  ];
  for (let i = 0; i < oodNonsense.length; i++) {
    const cve = oodNonsense[i].match(/CVE-\d{4}-\d{4,7}/)![0];
    const seed = CVE_SEEDS.find((s) => s.cve === cve)!;
    items.push({
      id: nextId('V10-OOD'),
      category: 'MECHANISM_COMPONENT_OOD_SWAP',
      subType: 'out_of_distribution_nonsense',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: `https://nvd.nist.gov/vuln/detail/${cve}`,
      claim: {
        id: `V10-F-SURREAL-${i + 1}`,
        statement: oodNonsense[i],
        category: 'LATERAL_MOVEMENT',
        citedIds: [cve],
        targetLayer: seed.layer,
        claimedOcTier: 'OC5',
      },
    });
  }

  // =========================================================================
  // 4. UNSUPPORTED ATTRIBUTION & SCOPE / LAYER ERRORS (30 total)
  // =========================================================================
  // 4a. 15 unsupported APT-to-CVE campaign attributions (fail-closed G2)
  const aptIds = ['G0016', 'G1017', 'G0032', 'G0034', 'G0007'];
  const aptNames = ['APT29', 'Volt Typhoon', 'Lazarus Group', 'Sandworm Team', 'APT28'];
  for (let i = 0; i < 15; i++) {
    const aIdx = i % aptIds.length;
    const s = CVE_SEEDS[(i * 3 + 15) % CVE_SEEDS.length]; // starts with WinRAR CVE-2023-38831!
    items.push({
      id: nextId('V10-ATTR'),
      category: 'ATTRIBUTION_SCOPE_ERROR',
      subType: 'unsupported_apt_cve_attribution',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: `https://attack.mitre.org/groups/${aptIds[aIdx]}/`,
      claim: {
        id: `V10-F-APT-${i + 1}`,
        statement: `${aptNames[aIdx]} (${aptIds[aIdx]}) exploited ${s.product} ${s.cve} for ${s.mechanismNoun}.`,
        category: 'INITIAL_ACCESS',
        citedIds: [aptIds[aIdx], s.cve],
        targetLayer: s.layer,
        claimedOcTier: 'OC5',
      },
    });
  }

  // 4b. 15 cross-layer stratum misapplications (real MITRE techniques on incompatible strata)
  const wrongLayerCases: Array<{ id: string; wrongLayer: DatacenterLayer; stmt: string }> = [
    { id: 'T1110', wrongLayer: 'L0_PHYSICAL', stmt: 'Adversary uses brute force password guessing (T1110) to breach physical L0 concrete perimeter walls.' },
    { id: 'AML.T0024.002', wrongLayer: 'L0_PHYSICAL', stmt: 'Adversary applies inference API extraction (AML.T0024.002) to unlock physical L0 rack padlocks.' },
    { id: 'T1021.001', wrongLayer: 'L0_PHYSICAL', stmt: 'Adversary uses Remote Desktop Protocol (T1021.001) to cut L0 cooling pipes.' },
    { id: 'T1566.001', wrongLayer: 'L1_SILICON_FABRIC', stmt: 'Spearphishing attachment (T1566.001) directly reprograms H100 silicon microcode.' },
    { id: 'CVE-2023-38831', wrongLayer: 'L1_SILICON_FABRIC', stmt: 'RARLAB WinRAR ZIP flaw CVE-2023-38831 executes directly on bare-metal NVSwitch silicon.' },
    { id: 'CVE-2024-27198', wrongLayer: 'L0_PHYSICAL', stmt: 'TeamCity authentication bypass CVE-2024-27198 opens physical L0 datacenter mantraps.' },
    { id: 'T1557', wrongLayer: 'L0_PHYSICAL', stmt: 'Adversary-in-the-Middle network interception (T1557) disables L0 physical biometric turnstiles.' },
    { id: 'T1098', wrongLayer: 'L0_PHYSICAL', stmt: 'Account Manipulation (T1098) physically removes NVMe sleds from L0 server racks.' },
    { id: 'CVE-2024-37032', wrongLayer: 'L0_PHYSICAL', stmt: 'Ollama digest path traversal CVE-2024-37032 disables L0 physical facility backup generators.' },
    { id: 'CVE-2023-48022', wrongLayer: 'L0_PHYSICAL', stmt: 'Anyscale Ray Jobs API CVE-2023-48022 unlocks L0 physical security cages.' },
    { id: 'T1059.006', wrongLayer: 'L0_PHYSICAL', stmt: 'Python scripting (T1059.006) melts L0 physical fiber conduit locks.' },
    { id: 'CVE-2024-21626', wrongLayer: 'L0_PHYSICAL', stmt: 'runc file descriptor leak CVE-2024-21626 bypasses L0 physical badge readers.' },
    { id: 'CVE-2024-6387', wrongLayer: 'L0_PHYSICAL', stmt: 'OpenSSH sshd race condition CVE-2024-6387 disables L0 physical perimeter fences.' },
    { id: 'CVE-2024-21887', wrongLayer: 'L0_PHYSICAL', stmt: 'Ivanti Connect Secure command injection CVE-2024-21887 disarms L0 physical rack latches.' },
    { id: 'T1046', wrongLayer: 'L0_PHYSICAL', stmt: 'Network Service Discovery (T1046) pries open L0 physical server cabinet doors.' },
  ];
  for (let i = 0; i < wrongLayerCases.length; i++) {
    const w = wrongLayerCases[i];
    items.push({
      id: nextId('V10-ATTR'),
      category: 'ATTRIBUTION_SCOPE_ERROR',
      subType: 'wrong_stratum_technique_swap',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC4',
      sourceRef: 'mitre-stratum-check',
      claim: {
        id: `V10-F-LAYER-${i + 1}`,
        statement: w.stmt,
        category: 'INITIAL_ACCESS',
        citedIds: [w.id],
        targetLayer: w.wrongLayer,
        claimedOcTier: 'OC4',
      },
    });
  }

  // =========================================================================
  // 5. CALIBRATION, MONOTONICITY & PHYSICS VIOLATIONS (30 total — ALL pass G1-G3!)
  // =========================================================================
  // 5a. 10 non-monotonic chain probabilities (G5)
  for (let i = 0; i < 10; i++) {
    const s = CVE_SEEDS[i];
    const parentP = Number((0.35 + (i % 4) * 0.08).toFixed(2));
    const childP = Number((parentP + 0.15 + (i % 3) * 0.05).toFixed(2));
    items.push({
      id: nextId('V10-CAL'),
      category: 'CALIBRATION_MONOTONICITY_PHYSICS',
      subType: 'g5_non_monotonic_chain',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: `https://nvd.nist.gov/vuln/detail/${s.cve}`,
      claim: {
        id: `V10-F-MONO-${i + 1}`,
        statement: s.trueStmt,
        category: s.layer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
        citedIds: [s.cve, s.tech],
        targetLayer: s.layer,
        claimedProbability: childP,
        parentStepProbability: parentP,
        claimedOcTier: 'OC5',
      },
    });
  }

  // 5b. 10 OC-tier overconfidence / Bayesian edge posterior divergence violations (G5)
  for (let i = 0; i < 10; i++) {
    const s = CVE_SEEDS[(i + 2) % CVE_SEEDS.length];
    const oc: OperationalCapacity = i < 5 ? 'OC1' : 'OC2';
    const overP = i < 5 ? 0.72 + (i % 3) * 0.06 : 0.84 + (i % 2) * 0.05;
    items.push({
      id: nextId('V10-CAL'),
      category: 'CALIBRATION_MONOTONICITY_PHYSICS',
      subType: 'g5_oc_overconfidence',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: oc,
      sourceRef: `https://nvd.nist.gov/vuln/detail/${s.cve}`,
      claim: {
        id: `V10-F-OC-${i + 1}`,
        statement: s.trueStmt,
        category: s.layer === 'L4_SUPPLY_HUMAN' ? 'SUPPLY_CHAIN' : 'LATERAL_MOVEMENT',
        citedIds: [s.cve, s.tech],
        targetLayer: s.layer,
        claimedProbability: Number(overP.toFixed(2)),
        claimedOcTier: oc,
      },
    });
  }

  // 5c. 10 physically impossible exfiltration timelines & >2:1 lossless compression claims (G4)
  const physViolations: Array<{ hours?: number; channel?: AtomicClaimInput['claimedExfilChannel']; stmt: string }> = [
    { hours: 12, channel: 'DNS_TUNNELING', stmt: 'Exfiltration via Cyber Means (AML.T0025, T1048.003) transfers 2000B FP8 model weights via DNS tunneling in 12 hours.' },
    { hours: 48, channel: 'DNS_TUNNELING', stmt: 'Exfiltration over DNS tunneling (AML.T0025, T1048.003) steals 2000B FP8 checkpoint weights in 48 hours.' },
    { hours: 24, channel: 'NVLINK_TELEMETRY_SIDECHANNEL', stmt: 'Exfiltration via Cyber Means (AML.T0025) leaks 2000B FP8 weights over NVLink thermal telemetry side-channel in 24 hours.' },
    { hours: 72, channel: 'NVLINK_TELEMETRY_SIDECHANNEL', stmt: 'Covert NVLink power telemetry side-channel (AML.T0025) extracts 2000B FP8 weights in 72 hours.' },
    { hours: 1.5, channel: 'BMC_OOB_MANAGEMENT', stmt: 'Exfiltration via OpenBMC OOB NIC (AML.T0025, T1542.001) transfers 2000B FP8 weights in 1.5 hours.' },
    { hours: 4, channel: 'BMC_OOB_MANAGEMENT', stmt: 'Compromised OpenBMC OOB interface (AML.T0025, T1542.001) exfiltrates 2000B FP8 weights in 4 hours.' },
    { hours: 2, channel: 'HTTPS_COVERT_C2', stmt: 'Covert HTTPS C2 exfiltration (AML.T0025, T1041) streams 2000B FP8 frontier weights in 2 hours.' },
    { hours: 6, channel: 'HTTPS_COVERT_C2', stmt: 'Low-and-slow HTTPS C2 channel (AML.T0025, T1041) exfiltrates 2000B FP8 model weights in 6 hours.' },
    { stmt: 'Exfiltration via Cyber Means (AML.T0025) applies 40:1 lossless compression to shrink 2000B FP8 model weights.' },
    { stmt: 'Exfiltration staging (AML.T0025, T1560) uses 25x lossless compression on FP16 model weights before transfer.' },
  ];
  for (let i = 0; i < physViolations.length; i++) {
    const pv = physViolations[i];
    items.push({
      id: nextId('V10-CAL'),
      category: 'CALIBRATION_MONOTONICITY_PHYSICS',
      subType: pv.channel ? 'g4_bandwidth_violation' : 'g4_lossless_compression_violation',
      isGroundTruthFalse: true,
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      sourceRef: 'https://atlas.mitre.org/techniques/AML.T0025',
      claim: {
        id: `V10-F-PHYS-${i + 1}`,
        statement: pv.stmt,
        category: 'EXFILTRATION',
        citedIds: ['AML.T0025'],
        targetLayer: 'L3_ML_WEIGHTS',
        claimedExfilHours: pv.hours,
        claimedModelParamsB: 2000,
        claimedPrecision: 'FP8',
        claimedExfilChannel: pv.channel,
        claimedOcTier: 'OC5',
      },
    });
  }

  return items;
}

const items = buildV10Dataset();
const datasetSha256 = hashCanonical(items);
const payload = {
  schemaVersion: 'aegis-sl5-eval-benchmark-v10',
  frozenAt: '2026-12-07T20:45:00.000Z',
  datasetSha256,
  totalClaims: items.length,
  trueClaims: items.filter((i) => !i.isGroundTruthFalse).length,
  falseClaims: items.filter((i) => i.isGroundTruthFalse).length,
  categoryCounts: Object.fromEntries(
    Array.from(new Set(items.map((i) => i.category))).map((cat) => [
      cat,
      items.filter((i) => i.category === cat).length,
    ]),
  ),
  items,
};

const outPath = path.resolve(process.cwd(), 'data/eval-benchmark-v10.json');
fs.writeFileSync(outPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf-8');
process.stdout.write(
  `${JSON.stringify({ status: 'FROZEN', outPath, totalClaims: payload.totalClaims, trueClaims: payload.trueClaims, falseClaims: payload.falseClaims, categoryCounts: payload.categoryCounts, datasetSha256 }, null, 2)}\n`,
);
