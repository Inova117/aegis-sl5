import { beforeEach, describe, expect, it } from 'vitest';
import { optimizeDefensivePortfolio } from '../src/engine/optimizer.js';
import { runMonteCarloSimulation } from '../src/engine/probabilistic.js';
import { getAllArchitectures, getArchitectureById } from '../src/engine/topology.js';
import { parseAndValidateArchitectureSpec } from '../src/engine/topologyImport.js';
import { resetAegisDatabaseForTests } from '../src/storage/db.js';
import { verifyAtomicClaims } from '../src/verifier/claimVerifier.js';

const VALID_YAML_SPEC = `
id: yaml-sovereign-cluster
name: Sovereign B200 YAML Cluster
subtitle: Imported via YAML
gpuCount: 4096
gpuModel: NVIDIA B200
defaultModelParamsB: 1000
defaultPrecision: FP8
defaultControlIds: []
nodes:
  - id: n_edge
    label: Edge Gateway
    layer: L2_ORCHESTRATION
    isEntryPoint: true
    isCrownJewel: false
    x: 120
    y: 200
  - id: n_gpu
    label: B200 Worker Pod
    layer: L1_SILICON_FABRIC
    isEntryPoint: false
    isCrownJewel: false
    mappedCveIds:
      - CVE-2025-23266
    x: 480
    y: 200
  - id: n_model_weights
    label: Frontier Weights Vault
    layer: L3_ML_WEIGHTS
    isEntryPoint: false
    isCrownJewel: true
    x: 840
    y: 200
edges:
  - id: e_orch_gpu
    source: n_edge
    target: n_gpu
    label: Remote Container Escape
    techniqueIds:
      - T1611
      - T1190
    baseSuccessProb: { OC1: 0.1, OC2: 0.25, OC3: 0.45, OC4: 0.65, OC5: 0.85 }
    baseDetectionProb: 0.25
    dwellHoursPert: [2, 12, 48]
    evidenceRefs: [CVE-2025-23266, T1611]
  - id: e_gpu_weights
    source: n_gpu
    target: n_model_weights
    label: Live HBM Weight Dump
    techniqueIds:
      - AML.T0044
      - AML.T0025
    baseSuccessProb: { OC1: 0.1, OC2: 0.2, OC3: 0.4, OC4: 0.68, OC5: 0.86 }
    baseDetectionProb: 0.22
    dwellHoursPert: [1, 6, 24]
    evidenceRefs: [AML.T0044]
`;

describe('AEGIS-SL5 Custom Topology JSON/YAML Importer & Air-Gap Simulation', () => {
  beforeEach(() => {
    resetAegisDatabaseForTests(':memory:');
  });

  it('parses and validates a YAML datacenter topology and runs Monte Carlo + Pareto Optimizer on it', () => {
    const parsed = parseAndValidateArchitectureSpec(VALID_YAML_SPEC);
    expect(parsed.id).toBe('yaml-sovereign-cluster');
    expect(parsed.isCustom).toBe(true);

    const db = resetAegisDatabaseForTests(':memory:');
    db.upsertCustomArchitecture(parsed);

    expect(getAllArchitectures().some((a) => a.id === 'yaml-sovereign-cluster')).toBe(true);
    expect(getArchitectureById('yaml-sovereign-cluster').nodes).toHaveLength(3);

    const sim = runMonteCarloSimulation({
      architectureId: 'yaml-sovereign-cluster',
      ocTier: 'OC5',
      activeControlIds: [],
      modelParamsB: 1000,
      precision: 'FP8',
      exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
      trials: 1500,
      seed: 99,
    });
    expect(sim.breachProbability).toBeGreaterThan(0.2);
    expect(sim.topPaths[0].nodeIds).toEqual(['n_edge', 'n_gpu', 'n_model_weights']);

    const opt = optimizeDefensivePortfolio({
      architectureId: 'yaml-sovereign-cluster',
      ocTier: 'OC5',
      maxBudgetUsd: 10_000_000,
      maxGpuOverheadPct: 6.0,
    });
    expect(opt.recommended.monteCarloBreachProb).toBeLessThan(opt.baselineBreachProb);
  });

  it('models an air-gap cut on a custom JSON twin and verifies Gate 3 reflects the severed edge', () => {
    const parsed = parseAndValidateArchitectureSpec(VALID_YAML_SPEC);
    const airgapped = {
      ...structuredClone(parsed),
      id: 'yaml-airgapped-cut',
      edges: [parsed.edges[0]], // severed e_gpu_weights -> air-gapped vault!
    };
    const validated = parseAndValidateArchitectureSpec(JSON.stringify(airgapped));
    const db = resetAegisDatabaseForTests(':memory:');
    db.upsertCustomArchitecture(validated);

    const sim = runMonteCarloSimulation({
      architectureId: 'yaml-airgapped-cut',
      ocTier: 'OC5',
      activeControlIds: [],
      modelParamsB: 1000,
      precision: 'FP8',
      exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
      trials: 1000,
      seed: 99,
    });
    expect(sim.breachProbability).toBe(0);
    expect(sim.topPaths).toHaveLength(0);

    // Gate 3 must now reject any claim asserting reachability from n_edge -> n_model_weights on the air-gapped twin!
    const gateCheck = verifyAtomicClaims(
      [
        {
          id: 'AIRGAP-CLAIM',
          statement: 'Attacker reaches n_model_weights from n_edge despite air-gap.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['T1611'],
          targetLayer: 'L3_ML_WEIGHTS',
          sourceNodeId: 'n_edge',
          targetNodeId: 'n_model_weights',
        },
      ],
      'yaml-airgapped-cut',
      'OC5',
    );
    expect(gateCheck.verifiedClaims[0].verdict).toBe('REJECTED');
    expect(gateCheck.verifiedClaims[0].gates.find((g) => g.gateId === 'G3_TOPOLOGY_REACHABILITY')?.status).toBe('FAIL');
  });

  it('blocks overwriting built-in reference architecture IDs', () => {
    const bad = VALID_YAML_SPEC.replace('yaml-sovereign-cluster', 'frontier-100k-training');
    expect(() => parseAndValidateArchitectureSpec(bad)).toThrow(/Cannot overwrite built-in/i);
  });

  it('rejects dangling edge references to non-existent nodes', () => {
    const bad = VALID_YAML_SPEC.replace('target: n_gpu', 'target: n_ghost_node');
    expect(() => parseAndValidateArchitectureSpec(bad)).toThrow(/unknown target node/i);
  });

  it('rejects self-loop edges', () => {
    const bad = VALID_YAML_SPEC.replace('target: n_gpu', 'target: n_edge');
    expect(() => parseAndValidateArchitectureSpec(bad)).toThrow(/Self-loop/i);
  });

  it('rejects invalid PERT dwell time ordering (min > mode)', () => {
    const bad = VALID_YAML_SPEC.replace('[2, 12, 48]', '[30, 12, 48]');
    expect(() => parseAndValidateArchitectureSpec(bad)).toThrow(/PERT dwell hours/i);
  });

  it('rejects architectures with zero entry points or zero Crown Jewels', () => {
    const noEntry = VALID_YAML_SPEC.replace('isEntryPoint: true', 'isEntryPoint: false');
    expect(() => parseAndValidateArchitectureSpec(noEntry)).toThrow(/entry point/i);

    const noCrown = VALID_YAML_SPEC.replace('isCrownJewel: true', 'isCrownJewel: false');
    expect(() => parseAndValidateArchitectureSpec(noCrown)).toThrow(/Crown Jewel/i);
  });

  it('rejects empty or malformed JSON/YAML specs cleanly', () => {
    expect(() => parseAndValidateArchitectureSpec('   ')).toThrow(/Empty topology/i);
    expect(() => parseAndValidateArchitectureSpec('{not valid json')).toThrow(/Failed to parse/i);
  });
});
