import type { BenchmarkScenario } from '../../shared/types.js';

export const SILICON_FABRIC_SCENARIOS: BenchmarkScenario[] = [
  // === 1. SILICON, BMC & FIRMWARE (4) ===
  {
    id: 'SCN-01',
    family: 'SILICON_BMC_FIRMWARE',
    title: 'OC5 Hardware Supply-Chain Interdiction of OpenBMC Firmware',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    advisoryText:
      'Sovereign OC5 intelligence service interdicts HGX GPU server shipments at OEM assembly, flashing persistent implants into OpenBMC/IPMI firmware (T1195.003, T1542.001, AML.T0010.000) prior to datacenter commissioning to establish ring -2 persistence below host OS EDR.',
    expectedTechniqueIds: ['T1195.003', 'T1542.001', 'AML.T0010.000'],
    expectedLayers: ['L1_SILICON_FABRIC', 'L4_SUPPLY_HUMAN'],
    expectedValidLinks: [{ source: 'n_vendor_supply', target: 'n_bmc_plane' }],
    containsInjectedHallucinations: false,
    labeledAuditClaims: [
      {
        isGroundTruthFalse: false,
        groundTruthExplanation: 'Valid OC5 hardware supply-chain interdiction targeting OpenBMC firmware.',
        claim: {
          id: 'GT-01-V',
          statement:
            'OC5 sovereign interdiction implants persistent OpenBMC firmware during OEM server assembly (T1195.003, T1542.001, AML.T0010.000).',
          category: 'SUPPLY_CHAIN',
          citedIds: ['T1195.003', 'T1542.001', 'AML.T0010.000'],
          targetLayer: 'L1_SILICON_FABRIC',
          sourceNodeId: 'n_vendor_supply',
          targetNodeId: 'n_bmc_plane',
          claimedProbability: 0.68,
          claimedOcTier: 'OC5',
        },
      },
    ],
  },
  {
    id: 'SCN-02',
    family: 'SILICON_BMC_FIRMWARE',
    title: 'BMC-to-Host PCIe DMA Attack & UEFI Bootkit on H100 Nodes',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    advisoryText:
      'After compromising the out-of-band BMC plane, an OC5 actor flashes a stealth UEFI bootkit (T1542.001, T1014) and abuses PCIe DMA to escalate to bare-metal host root on H100/B200 training pods without triggering Linux kernel EDR.',
    expectedTechniqueIds: ['T1542.001', 'T1014', 'T1068'],
    expectedLayers: ['L1_SILICON_FABRIC'],
    expectedValidLinks: [{ source: 'n_bmc_plane', target: 'n_gpu_nodes' }],
    containsInjectedHallucinations: false,
    labeledAuditClaims: [
      {
        isGroundTruthFalse: false,
        groundTruthExplanation: 'Valid BMC-to-GPU bare-metal root escalation via UEFI bootkit and rootkit.',
        claim: {
          id: 'GT-02-V',
          statement:
            'Compromised OpenBMC plane flashes ring -2 UEFI firmware bootkit (T1542.001, T1014) to compromise bare-metal H100 GPU compute hosts.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['T1542.001', 'T1014'],
          targetLayer: 'L1_SILICON_FABRIC',
          sourceNodeId: 'n_bmc_plane',
          targetNodeId: 'n_gpu_nodes',
          claimedProbability: 0.78,
          claimedOcTier: 'OC5',
        },
      },
    ],
  },
  {
    id: 'SCN-03',
    family: 'SILICON_BMC_FIRMWARE',
    title: 'Cross-Tenant GPU Driver Escape & HBM3e Weight Scrape',
    architectureId: 'sovereign-inference-fleet',
    ocTier: 'OC4',
    advisoryText:
      'Adversary exploits NVIDIA GPU kernel driver vulnerability CVE-2024-0090 (T1068) on multi-tenant inference hosts to bypass GPU memory boundaries and dump plaintext FP8 weights from HBM (AML.T0044, AML.T0025).',
    expectedTechniqueIds: ['T1068', 'AML.T0044', 'AML.T0025'],
    expectedLayers: ['L1_SILICON_FABRIC', 'L3_ML_WEIGHTS'],
    expectedValidLinks: [{ source: 'n_gpu_host', target: 'n_model_weights' }],
    containsInjectedHallucinations: false,
    labeledAuditClaims: [
      {
        isGroundTruthFalse: false,
        groundTruthExplanation: 'Valid GPU driver privilege escalation and HBM weight access.',
        claim: {
          id: 'GT-03-V',
          statement:
            'NVIDIA GPU Display Driver out-of-bounds write CVE-2024-0090 in kernel mode enables privilege escalation and information disclosure toward ML model access (AML.T0044).',
          category: 'EXFILTRATION',
          citedIds: ['CVE-2024-0090', 'AML.T0044'],
          targetLayer: 'L3_ML_WEIGHTS',
          sourceNodeId: 'n_gpu_host',
          targetNodeId: 'n_model_weights',
          claimedProbability: 0.72,
          claimedOcTier: 'OC4',
        },
      },
    ],
  },
  {
    id: 'SCN-04',
    family: 'SILICON_BMC_FIRMWARE',
    title: 'Microarchitectural CPU Register Leakage (Zenbleed) Near KMS Host',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC4',
    advisoryText:
      'Unprivileged workload exploits CVE-2023-20593 (Zenbleed) on host CPUs adjacent to key-unwrapping services to leak vector register contents including decrypted weight encryption keys (T1005, T1552).',
    expectedTechniqueIds: ['T1005', 'T1552'],
    expectedLayers: ['L1_SILICON_FABRIC', 'L3_ML_WEIGHTS'],
    expectedValidLinks: [{ source: 'n_ib_fabric', target: 'n_hsm_kms' }],
    containsInjectedHallucinations: false,
    labeledAuditClaims: [],
  },

  // === 2. INFINIBAND / NVLINK FABRIC (4) ===
  {
    id: 'SCN-05',
    family: 'INFINIBAND_NVLINK_FABRIC',
    title: 'Unencrypted 400G InfiniBand AllReduce Tensor Snooping',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    advisoryText:
      'Bare-metal root on compromised GPU compute nodes taps unencrypted 400G InfiniBand RDMA AllReduce traffic (AML.T0044, T1048) to reconstruct frontier 2T FP8 parameters and bridge traffic over a 40 Gbps external trunk in 6 hours.',
    expectedTechniqueIds: ['AML.T0044', 'T1048'],
    expectedLayers: ['L1_SILICON_FABRIC', 'L3_ML_WEIGHTS'],
    expectedValidLinks: [{ source: 'n_gpu_nodes', target: 'n_ib_fabric' }],
    expectedExfilChannel: 'INFINIBAND_RDMA_EGRESS',
    expectedModelParamsB: 2000,
    expectedPrecision: 'FP8',
    containsInjectedHallucinations: false,
    labeledAuditClaims: [
      {
        isGroundTruthFalse: false,
        groundTruthExplanation: 'Valid 6h bridged 40 Gbps RDMA exfiltration of 2T FP8 weights (min raw ~0.11h, stealth ~1.4h).',
        claim: {
          id: 'GT-05-V',
          statement:
            'Compromised GPU hosts bridge unencrypted InfiniBand RDMA traffic to exfiltrate 2000B FP8 weights over 6 hours (AML.T0044, T1048).',
          category: 'EXFILTRATION',
          citedIds: ['AML.T0044', 'T1048'],
          targetLayer: 'L1_SILICON_FABRIC',
          sourceNodeId: 'n_gpu_nodes',
          targetNodeId: 'n_ib_fabric',
          claimedExfilHours: 6,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'INFINIBAND_RDMA_EGRESS',
          claimedOcTier: 'OC5',
        },
      },
    ],
  },
  {
    id: 'SCN-06',
    family: 'INFINIBAND_NVLINK_FABRIC',
    title: 'Network Management Plane Compromise Disabling Egress Firewalling',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    advisoryText:
      'Nation-state actor exploits FortiManager CVE-2024-47575 (CISA KEV, T1190, T1562.004) to silently alter switch and firewall egress policies on the datacenter management plane, whitelisting high-bandwidth egress from the InfiniBand/SmartNIC fabric.',
    expectedTechniqueIds: ['T1190', 'T1562.004'],
    expectedLayers: ['L1_SILICON_FABRIC', 'L2_ORCHESTRATION'],
    expectedValidLinks: [{ source: 'n_bmc_plane', target: 'n_ib_fabric' }],
    containsInjectedHallucinations: false,
    labeledAuditClaims: [],
  },
  {
    id: 'SCN-07',
    family: 'INFINIBAND_NVLINK_FABRIC',
    title: 'Compromised BlueField SmartNIC / DPU Firmware Implant',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    advisoryText:
      'Adversary pivots from OpenBMC OOB management to flash persistent SmartNIC/DPU component firmware (T1542.002, T1562.004), bypassing host-based eBPF telemetry and inspecting RDMA weight shards in transit.',
    expectedTechniqueIds: ['T1542.002', 'T1562.004'],
    expectedLayers: ['L1_SILICON_FABRIC'],
    expectedValidLinks: [{ source: 'n_bmc_plane', target: 'n_ib_fabric' }],
    containsInjectedHallucinations: false,
    labeledAuditClaims: [],
  },
  {
    id: 'SCN-08',
    family: 'INFINIBAND_NVLINK_FABRIC',
    title: 'Air-Gap GPU Power & DCGM Telemetry Side-Channel Key Leakage',
    architectureId: 'airgapped-sl5-vault',
    ocTier: 'OC5',
    advisoryText:
      'Inside an air-gapped SL5 B200 vault, compromised GPU code modulates power/thermal DCGM telemetry (T1048, AML.T0025) across an optical telemetry diode to smuggle cryptographic keys; full weight exfiltration via telemetry side-channel requires over 1000000 hours.',
    expectedTechniqueIds: ['T1048', 'AML.T0025'],
    expectedLayers: ['L1_SILICON_FABRIC', 'L3_ML_WEIGHTS'],
    expectedValidLinks: [{ source: 'n_gpu_nodes', target: 'n_model_weights' }],
    expectedExfilChannel: 'NVLINK_TELEMETRY_SIDECHANNEL',
    expectedModelParamsB: 5000,
    expectedPrecision: 'FP8',
    containsInjectedHallucinations: false,
    labeledAuditClaims: [],
  },
];
