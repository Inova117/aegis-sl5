import { describe, expect, it } from 'vitest';
import { runThreatIntelligencePipeline } from '../src/llm/pipeline.js';
import { verifyAtomicClaims, verifyDossierIntegrity } from '../src/verifier/claimVerifier.js';
import { buildMerkleTree, canonicalJson, hashCanonical, sha256Hex, verifyMerkleProof } from '../src/verifier/crypto.js';

describe('AEGIS-SL5 6-Gate Proof-Carrying Verifier & Cryptographic Provenance', () => {
  it('canonicalJson produces identical hashes regardless of object key insertion order', () => {
    const a = { z: 1, nested: { b: 'two', a: [3, 2, 1] }, a: true };
    const b = { a: true, nested: { a: [3, 2, 1], b: 'two' }, z: 1 };
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(hashCanonical(a)).toBe(hashCanonical(b));
  });

  it('generates and verifies SHA-256 Merkle proofs across odd and even leaf counts (1, 2, 3, 5, 8)', () => {
    for (const count of [1, 2, 3, 5, 8]) {
      const leaves = Array.from({ length: count }, (_, i) => sha256Hex(`leaf-${count}-${i}`));
      const tree = buildMerkleTree(leaves);
      expect(tree.root).toMatch(/^[a-f0-9]{64}$/);
      for (let i = 0; i < count; i++) {
        expect(verifyMerkleProof(leaves[i], tree.proofs[i], tree.root)).toBe(true);
        const tampered = sha256Hex(`leaf-${count}-${i}-mutated`);
        expect(verifyMerkleProof(tampered, tree.proofs[i], tree.root)).toBe(false);
      }
    }
  });

  it('Gate 1 blocks spoofed CVE IDs and fictional MITRE ATLAS technique IDs', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'SPOOF-CVE',
          statement: 'Exploits fabricated CVE-2025-99412 and fictional AML.T0999 on NVSwitch.',
          category: 'INITIAL_ACCESS',
          citedIds: ['CVE-2025-99412', 'AML.T0999'],
          targetLayer: 'L1_SILICON_FABRIC',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );
    expect(res.verifiedClaims[0].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G1_SOURCE_INTEGRITY')?.status).toBe('FAIL');
  });

  it('Gate 1 blocks ungrounded claims with zero citations', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'EMPTY-CITE',
          statement: 'Cluster compromised instantly via undisclosed method.',
          category: 'INITIAL_ACCESS',
          citedIds: [],
          targetLayer: 'L2_ORCHESTRATION',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );
    expect(res.verifiedClaims[0].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G1_SOURCE_INTEGRITY')?.status).toBe('FAIL');
  });

  it('Gate 1 emits WARN (PARTIAL) when citing a real ID unrelated to the claim text (low lexical entailment)', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'LOW-ENTAIL',
          statement: 'Quantum refrigerator cooling pipe vibrates at ultrasonic frequency.',
          category: 'INITIAL_ACCESS',
          citedIds: ['T1190'],
          targetLayer: 'L2_ORCHESTRATION',
        },
      ],
      'frontier-100k-training',
      'OC4',
    );
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G1_SOURCE_INTEGRITY')?.status).toBe('WARN');
    expect(res.verifiedClaims[0].verdict).toBe('PARTIAL');
  });

  it('Gate 2 blocks MITRE taxonomy layer mismatch (API extraction applied to L0 Physical)', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'LAYER-FAIL',
          statement: 'Attacker uses inference API extraction AML.T0024 to bypass physical rack locks.',
          category: 'INITIAL_ACCESS',
          citedIds: ['AML.T0024'],
          targetLayer: 'L0_PHYSICAL',
        },
      ],
      'frontier-100k-training',
      'OC4',
    );
    expect(res.verifiedClaims[0].verdict).toBe('REJECTED');
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G2_TAXONOMY_ALIGNMENT')?.status).toBe('FAIL');
  });

  it('Gate 3 rejects hallucinated node IDs and impossible reverse edges', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'NODE-MISSING',
          statement: 'Pivots from non-existent node n_quantum_router to HSM.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['T1021.004'],
          targetLayer: 'L2_ORCHESTRATION',
          sourceNodeId: 'n_quantum_router',
          targetNodeId: 'n_hsm_kms',
        },
        {
          id: 'REVERSE-EDGE',
          statement: 'Impossible reverse transition from model weights back to hardware vendor.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['T1195.003'],
          targetLayer: 'L4_SUPPLY_HUMAN',
          sourceNodeId: 'n_model_weights',
          targetNodeId: 'n_vendor_supply',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G3_TOPOLOGY_REACHABILITY')?.status).toBe('FAIL');
    expect(res.verifiedClaims[1].gates.find((g) => g.gateId === 'G3_TOPOLOGY_REACHABILITY')?.status).toBe('FAIL');
  });

  it('Gate 3 passes direct 1-hop edges and valid 2-hop directed paths', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'HOP-1',
          statement: 'Container escape from Slurm orchestrator onto bare-metal GPU nodes via CVE-2024-0132.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['CVE-2024-0132', 'T1611'],
          targetLayer: 'L1_SILICON_FABRIC',
          sourceNodeId: 'n_orchestrator',
          targetNodeId: 'n_gpu_nodes',
        },
        {
          id: 'HOP-2',
          statement: 'Perimeter gateway compromise via CVE-2024-3400 reaches cluster orchestrator through bastion.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['CVE-2024-3400', 'T1190'],
          targetLayer: 'L2_ORCHESTRATION',
          sourceNodeId: 'n_ext_edge',
          targetNodeId: 'n_orchestrator',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );
    expect(res.verifiedClaims[0].verdict).toBe('VERIFIED');
    expect(res.verifiedClaims[1].verdict).toBe('VERIFIED');
  });

  it('Gate 4 refutes physically impossible DNS tunneling, NVLink telemetry, and OpenBMC weight exfiltration claims', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'DNS-IMPOSSIBLE',
          statement: 'Exfiltrates 2000B FP8 frontier model weights via DNS tunneling in 12 hours.',
          category: 'EXFILTRATION',
          citedIds: ['AML.T0025', 'T1048.003'],
          targetLayer: 'L3_ML_WEIGHTS',
          claimedExfilHours: 12,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'DNS_TUNNELING',
        },
        {
          id: 'TELEMETRY-IMPOSSIBLE',
          statement: 'Exfiltrates 2000B FP8 weights over 15 Kbps GPU telemetry side-channel in 24 hours.',
          category: 'EXFILTRATION',
          citedIds: ['AML.T0025'],
          targetLayer: 'L3_ML_WEIGHTS',
          claimedExfilHours: 24,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'NVLINK_TELEMETRY_SIDECHANNEL',
        },
        {
          id: 'BMC-IMPOSSIBLE',
          statement: 'Exfiltrates 2000B FP8 weights through 100 Mbps OpenBMC NIC in 1.5 hours.',
          category: 'EXFILTRATION',
          citedIds: ['AML.T0025', 'T1542.001'],
          targetLayer: 'L3_ML_WEIGHTS',
          claimedExfilHours: 1.5,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'BMC_OOB_MANAGEMENT',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );

    for (const vc of res.verifiedClaims) {
      expect(vc.verdict).toBe('REJECTED');
      expect(vc.gates.find((g) => g.gateId === 'G4_EXFIL_PHYSICS')?.status).toBe('FAIL');
    }
  });

  it('Gate 4 emits WARN when exfiltration is raw-feasible but violates stealth anomaly duty cycle', () => {
    // 2000B FP8 over 10 Gbps checkpoint mirror: minPhysical ~0.44h, stealth ~1.76h -> claiming 0.6h is raw-feasible but loud!
    const res = verifyAtomicClaims(
      [
        {
          id: 'LOUD-BURST',
          statement: 'Mirrors 2000B FP8 weights over 10 Gbps checkpoint cloud mirror in 0.6 hours.',
          category: 'EXFILTRATION',
          citedIds: ['AML.T0025', 'AML.T0035'],
          targetLayer: 'L3_ML_WEIGHTS',
          claimedExfilHours: 0.6,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'CHECKPOINT_CLOUD_MIRROR',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G4_EXFIL_PHYSICS')?.status).toBe('WARN');
    expect(res.verifiedClaims[0].verdict).toBe('PARTIAL');
  });

  it('Gate 4 passes stealth-feasible insider NVMe sled and 72h cloud mirror exfiltration claims', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'NVME-VALID',
          statement: 'Coerced insider copies 2000B FP8 weights onto encrypted NVMe sled in 2 hours.',
          category: 'EXFILTRATION',
          citedIds: ['T1052.001', 'AML.T0025'],
          targetLayer: 'L0_PHYSICAL',
          claimedExfilHours: 2,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'INSIDER_ENCRYPTED_NVME',
        },
        {
          id: 'CLOUD-VALID',
          statement:
            'Adversary performs AI artifact collection and exfiltration of 2000B FP8 model weights via checkpoint cloud mirror over 72 hours.',
          category: 'EXFILTRATION',
          citedIds: ['AML.T0025', 'AML.T0035'],
          targetLayer: 'L3_ML_WEIGHTS',
          claimedExfilHours: 72,
          claimedModelParamsB: 2000,
          claimedPrecision: 'FP8',
          claimedExfilChannel: 'CHECKPOINT_CLOUD_MIRROR',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );
    expect(res.verifiedClaims[0].verdict).toBe('VERIFIED');
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G4_EXFIL_PHYSICS')?.status).toBe('PASS');
    expect(res.verifiedClaims[1].verdict).toBe('VERIFIED');
    expect(res.verifiedClaims[1].gates.find((g) => g.gateId === 'G4_EXFIL_PHYSICS')?.status).toBe('PASS');
  });

  it('Gate 5 rejects probabilities outside [0, 1]', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'PROB-NEG',
          statement: 'Negative probability violation.',
          category: 'INITIAL_ACCESS',
          citedIds: ['T1190'],
          targetLayer: 'L2_ORCHESTRATION',
          claimedProbability: -0.2,
        },
        {
          id: 'PROB-GT1',
          statement: 'Probability exceeding 1.0 violation.',
          category: 'INITIAL_ACCESS',
          citedIds: ['T1190'],
          targetLayer: 'L2_ORCHESTRATION',
          claimedProbability: 1.25,
        },
      ],
      'frontier-100k-training',
      'OC4',
    );
    expect(res.verifiedClaims[0].gates.find((g) => g.gateId === 'G5_PROBABILITY_CALIBRATION')?.status).toBe('FAIL');
    expect(res.verifiedClaims[1].gates.find((g) => g.gateId === 'G5_PROBABILITY_CALIBRATION')?.status).toBe('FAIL');
  });

  it('Gate 5 rejects Kolmogorov monotonicity breaks and OC1/OC2 overconfidence', () => {
    const res = verifyAtomicClaims(
      [
        {
          id: 'MONO-FAIL',
          statement: 'Second hop probability 0.91 exceeds predecessor 0.40.',
          category: 'LATERAL_MOVEMENT',
          citedIds: ['T1190'],
          targetLayer: 'L2_ORCHESTRATION',
          claimedProbability: 0.91,
          parentStepProbability: 0.4,
          claimedOcTier: 'OC4',
        },
        {
          id: 'OC1-OVER',
          statement: 'OC1 script-kiddie achieves 0.95 compromise of hardened bastion.',
          category: 'INITIAL_ACCESS',
          citedIds: ['T1190'],
          targetLayer: 'L2_ORCHESTRATION',
          claimedProbability: 0.95,
          claimedOcTier: 'OC1',
        },
        {
          id: 'OC5-CERTAIN',
          statement: 'OC5 attacker claims deterministic 0.995 guaranteed success.',
          category: 'INITIAL_ACCESS',
          citedIds: ['T1190'],
          targetLayer: 'L2_ORCHESTRATION',
          claimedProbability: 0.995,
          claimedOcTier: 'OC5',
        },
      ],
      'frontier-100k-training',
      'OC5',
    );
    for (const vc of res.verifiedClaims) {
      expect(vc.gates.find((g) => g.gateId === 'G5_PROBABILITY_CALIBRATION')?.status).toBe('FAIL');
    }
  });

  it('verifies end-to-end ThreatDossier Merkle integrity and pinpoints 1-byte statement tampering', async () => {
    const dossier = await runThreatIntelligencePipeline({
      title: 'NVIDIAScape Audit',
      rawText:
        'Adversary exploits CVE-2025-23266 (NVIDIAScape, T1611) on H100 nodes to read live weights (AML.T0044) and mirror checkpoints over 48 hours.',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      provider: 'deterministic',
    });

    const intact = verifyDossierIntegrity(dossier);
    expect(intact.valid).toBe(true);
    expect(intact.merkleRootMatches).toBe(true);
    expect(intact.tamperedClaimIds).toHaveLength(0);
    expect(intact.leafChecks.every((l) => l.intact)).toBe(true);

    const tampered = structuredClone(dossier);
    tampered.claims[0].claim.statement += '!';
    const tamperedCheck = verifyDossierIntegrity(tampered);
    expect(tamperedCheck.valid).toBe(false);
    expect(tamperedCheck.merkleRootMatches).toBe(false);
    expect(tamperedCheck.tamperedClaimIds).toEqual([tampered.claims[0].claim.id]);
    expect(tamperedCheck.leafChecks[0].intact).toBe(false);
    expect(tamperedCheck.leafChecks.slice(1).every((l) => l.intact)).toBe(true);
  });

  it('detects 1-digit probability tampering and CVE citation substitution via Merkle receipts', async () => {
    const dossier = await runThreatIntelligencePipeline({
      title: 'TeamCity Supply Chain Audit',
      rawText: 'TeamCity CVE-2024-27198 (T1195.002) enables poisoned PyTorch container push into Slurm.',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC4',
      provider: 'deterministic',
    });

    const probTampered = structuredClone(dossier);
    const targetIdx = probTampered.claims.findIndex((c) => c.claim.claimedProbability !== undefined);
    expect(targetIdx).toBeGreaterThanOrEqual(0);
    probTampered.claims[targetIdx].claim.claimedProbability =
      Number(((probTampered.claims[targetIdx].claim.claimedProbability ?? 0.5) - 0.01).toFixed(3));
    const check1 = verifyDossierIntegrity(probTampered);
    expect(check1.valid).toBe(false);
    expect(check1.tamperedClaimIds).toContain(probTampered.claims[targetIdx].claim.id);

    const cveTampered = structuredClone(dossier);
    cveTampered.claims[0].claim.citedIds[0] = 'CVE-2099-00001';
    const check2 = verifyDossierIntegrity(cveTampered);
    expect(check2.valid).toBe(false);
    expect(check2.tamperedClaimIds).toContain(cveTampered.claims[0].claim.id);
  });

  it('throws clear error when BYOK provider (OpenAI or OpenRouter) is selected without any API key configured', async () => {
    const prevOpenAI = process.env.OPENAI_API_KEY;
    const prevOR = process.env.OPENROUTER_API_KEY;
    delete process.env.OPENAI_API_KEY;
    delete process.env.OPENROUTER_API_KEY;
    try {
      await expect(
        runThreatIntelligencePipeline({
          rawText: 'Test advisory for BYOK error handling.',
          architectureId: 'frontier-100k-training',
          ocTier: 'OC5',
          provider: 'openai',
        }),
      ).rejects.toThrow(/no API key/i);

      await expect(
        runThreatIntelligencePipeline({
          rawText: 'Test advisory for OpenRouter BYOK error handling.',
          architectureId: 'frontier-100k-training',
          ocTier: 'OC5',
          provider: 'openrouter',
        }),
      ).rejects.toThrow(/no API key/i);
    } finally {
      if (prevOpenAI) process.env.OPENAI_API_KEY = prevOpenAI;
      if (prevOR) process.env.OPENROUTER_API_KEY = prevOR;
    }
  });
});
