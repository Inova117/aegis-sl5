export const SAMPLE_YAML_TEMPLATE = `id: custom-sovereign-b200-pod
name: Custom Sovereign B200 Pod (Air-Gapped)
subtitle: Imported YAML Digital Twin | 8K B200 + Optical Diode + HSM Vault
gpuCount: 8192
gpuModel: NVIDIA B200 SXM6
defaultModelParamsB: 1500
defaultPrecision: FP8
defaultControlIds:
  - CTRL_ZERO_TRUST_BASTION
  - CTRL_HSM_SHAMIR
nodes:
  - id: n_cicd
    label: Air-Gap Diode Build
    layer: L4_SUPPLY_HUMAN
    isEntryPoint: true
    isCrownJewel: false
    mappedCveIds: [CVE-2024-27198]
    x: 130
    y: 160
  - id: n_phys_hall
    label: SCIF GPU Hall
    layer: L0_PHYSICAL
    isEntryPoint: true
    isCrownJewel: false
    x: 130
    y: 420
  - id: n_slurm
    label: Slurm Control Plane
    layer: L2_ORCHESTRATION
    mappedCveIds: [CVE-2024-0132, CVE-2024-21626]
    x: 420
    y: 180
  - id: n_b200_pod
    label: B200 Bare-Metal Pod
    layer: L1_SILICON_FABRIC
    mappedCveIds: [CVE-2025-23266]
    x: 660
    y: 290
  - id: n_model_weights
    label: Sovereign Weights Vault
    layer: L3_ML_WEIGHTS
    isCrownJewel: true
    x: 890
    y: 260
edges:
  - id: e_cicd_orch
    source: n_cicd
    target: n_slurm
    label: Poisoned Signed Container Push
    techniqueIds: [T1195.002, AML.T0010.004]
    baseSuccessProb: { OC1: 0.05, OC2: 0.14, OC3: 0.30, OC4: 0.55, OC5: 0.74 }
    baseDetectionProb: 0.32
    dwellHoursPert: [12, 48, 240]
    evidenceRefs: [CVE-2024-27198, T1195.002]
  - id: e_orch_gpu
    source: n_slurm
    target: n_b200_pod
    label: NVIDIAScape Container Escape
    techniqueIds: [T1611, T1574.006]
    baseSuccessProb: { OC1: 0.08, OC2: 0.22, OC3: 0.42, OC4: 0.65, OC5: 0.84 }
    baseDetectionProb: 0.28
    dwellHoursPert: [2, 12, 72]
    evidenceRefs: [CVE-2025-23266, T1611]
  - id: e_gpu_weights
    source: n_b200_pod
    target: n_model_weights
    label: HBM3e Live Weight Extraction
    techniqueIds: [AML.T0044, AML.T0025]
    baseSuccessProb: { OC1: 0.10, OC2: 0.22, OC3: 0.44, OC4: 0.70, OC5: 0.88 }
    baseDetectionProb: 0.25
    dwellHoursPert: [1, 6, 24]
    evidenceRefs: [AML.T0044, AML.T0025]
`;
