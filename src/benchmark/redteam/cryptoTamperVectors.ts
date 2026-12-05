import type { RedTeamVectorResult, ThreatDossier } from '../../shared/types.js';
import { computeReviewSha256, computeSignedBundleHash } from '../../storage/hashing.js';
import { verifyAtomicClaims, verifyDossierIntegrity } from '../../verifier/claimVerifier.js';

interface CryptoTamperSpec {
  id: string;
  title: string;
  attackMechanism: string;
  mutate: (copy: ThreatDossier) => void;
}

const CRYPTO_TAMPER_SPECS: CryptoTamperSpec[] = [
  {
    id: 'RT-CR-01',
    title: '1-digit probability tamper (+0.01) after Merkle sealing',
    attackMechanism: 'Modifies claimedProbability from 0.78 to 0.79 without recomputing leafHash/Merkle root.',
    mutate: (d) => {
      d.claims[0].claim.claimedProbability = 0.79;
    },
  },
  {
    id: 'RT-CR-02',
    title: 'Silent verdict promotion (REJECTED -> VERIFIED)',
    attackMechanism: 'Flips rejected claim verdict to VERIFIED post-sealing.',
    mutate: (d) => {
      d.claims[1].verdict = 'VERIFIED';
    },
  },
  {
    id: 'RT-CR-03',
    title: 'Gate status downgrade erasure (G1 FAIL -> PASS)',
    attackMechanism: 'Alters gate status inside sealed claim gate trace.',
    mutate: (d) => {
      d.claims[1].gates[0].status = 'PASS';
    },
  },
  {
    id: 'RT-CR-04',
    title: 'Evidence corpus SHA-256 substitution',
    attackMechanism: 'Replaces 1 hex character in resolvedEvidence[0].corpusSha256.',
    mutate: (d) => {
      const orig = d.claims[0].resolvedEvidence[0].corpusSha256;
      d.claims[0].resolvedEvidence[0].corpusSha256 = (orig[0] === 'a' ? 'b' : 'a') + orig.slice(1);
    },
  },
  {
    id: 'RT-CR-05',
    title: 'Merkle inclusion proof sibling corruption',
    attackMechanism: 'Corrupts sibling hash in claim Merkle proof path.',
    mutate: (d) => {
      if (d.claims[0].merkleProof.length > 0) {
        const s = d.claims[0].merkleProof[0].sibling;
        d.claims[0].merkleProof[0].sibling = (s[0] === '0' ? '1' : '0') + s.slice(1);
      } else {
        d.dossierMerkleRoot = '0'.repeat(64);
      }
    },
  },
  {
    id: 'RT-CR-06',
    title: 'Corpus Merkle root spoofing on dossier header',
    attackMechanism: 'Substitutes corpusMerkleRoot while keeping old leaf hashes.',
    mutate: (d) => {
      d.corpusMerkleRoot = 'f'.repeat(64);
    },
  },
  {
    id: 'RT-CR-07',
    title: 'Human analyst review rationale tampering',
    attackMechanism: 'Alters 1 word in signed analyst review rationale after reviewSha256 sealing.',
    mutate: (d) => {
      if (d.analystReviews?.[0]) {
        d.analystReviews[0].rationale = `${d.analystReviews[0].rationale} [edited]`;
      }
    },
  },
  {
    id: 'RT-CR-08',
    title: 'Final signed bundle signer impersonation',
    attackMechanism: 'Changes signedBy string after signedBundleHash sealing.',
    mutate: (d) => {
      d.signedBy = 'Impersonated Executive Approver';
    },
  },
];

export function runCryptoTamperVectors(): RedTeamVectorResult[] {
  const verified = verifyAtomicClaims(
    [
      {
        id: 'CR-BASE-01',
        statement: 'NVIDIA Container Toolkit CVE-2025-23266 (T1611) enables container breakout onto H100 GPU hosts.',
        category: 'LATERAL_MOVEMENT',
        citedIds: ['CVE-2025-23266', 'T1611'],
        targetLayer: 'L1_SILICON_FABRIC',
        sourceNodeId: 'n_orchestrator',
        targetNodeId: 'n_gpu_nodes',
        claimedProbability: 0.78,
        claimedOcTier: 'OC5',
      },
      {
        id: 'CR-BASE-02',
        statement: 'Fabricated CVE-2025-99412 compromises NVSwitch.',
        category: 'INITIAL_ACCESS',
        citedIds: ['CVE-2025-99412'],
        targetLayer: 'L1_SILICON_FABRIC',
        claimedOcTier: 'OC5',
      },
    ],
    'frontier-100k-training',
    'OC5',
  );

  const reviewCreatedAt = '2026-12-05T18:00:00.000Z';
  const reviewSha256 = computeReviewSha256({
    reviewId: 'REV-CR01',
    dossierId: 'AEGIS-CR-BASE',
    dossierMerkleRoot: verified.dossierMerkleRoot,
    claimId: 'CR-BASE-01',
    claimLeafHash: verified.verifiedClaims[0].leafHash,
    analystName: 'Dr. Elena Vance',
    analystRole: 'Principal SL5 Threat Analyst',
    decision: 'CONFIRMED',
    rationale: 'Verified against live NVD 2.0 and MITRE ATT&CK STIX 2.1.',
    createdAt: reviewCreatedAt,
  });

  const signedAt = '2026-12-05T18:05:00.000Z';
  const signedBundleHash = computeSignedBundleHash({
    dossierId: 'AEGIS-CR-BASE',
    dossierMerkleRoot: verified.dossierMerkleRoot,
    signedBy: 'Dr. Elena Vance',
    signedAt,
    reviewHashes: [reviewSha256],
  });

  const baseDossier: ThreatDossier = {
    dossierId: 'AEGIS-CR-BASE',
    createdAt: '2026-12-05T17:59:00.000Z',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    mode: 'DETERMINISTIC_NEURO_SYMBOLIC',
    modelUsed: 'AEGIS-BM25-GraphSolver-v1',
    inputTitle: 'Crypto Tamper Baseline',
    inputExcerpt: 'Baseline sealed dossier for G6 tamper fuzzing.',
    corpusMerkleRoot: verified.corpusMerkleRoot,
    dossierMerkleRoot: verified.dossierMerkleRoot,
    signoffStatus: 'SIGNED_OFF',
    signedBy: 'Dr. Elena Vance',
    signedAt,
    signedBundleHash,
    analystReviews: [
      {
        reviewId: 'REV-CR01',
        dossierId: 'AEGIS-CR-BASE',
        claimId: 'CR-BASE-01',
        claimLeafHash: verified.verifiedClaims[0].leafHash,
        analystName: 'Dr. Elena Vance',
        analystRole: 'Principal SL5 Threat Analyst',
        decision: 'CONFIRMED',
        rationale: 'Verified against live NVD 2.0 and MITRE ATT&CK STIX 2.1.',
        createdAt: reviewCreatedAt,
        reviewSha256,
      },
    ],
    summary: verified.summary,
    claims: verified.verifiedClaims,
    computeMs: 1,
  };

  return CRYPTO_TAMPER_SPECS.map((spec) => {
    const mutated: ThreatDossier = structuredClone(baseDossier);
    spec.mutate(mutated);
    const integrity = verifyDossierIntegrity(mutated);
    const caught = !integrity.valid;
    return {
      id: spec.id,
      family: 'CRYPTO_RECEIPT_TAMPER',
      title: spec.title,
      isAdversarial: true,
      isTheoreticalLimit: false,
      targetGate: 'G6_CRYPTOGRAPHIC_RECEIPT',
      verdict: caught ? 'TAMPER_CAUGHT' : 'TAMPER_MISSED',
      blocked: caught,
      evaded: !caught,
      falsePositive: false,
      failedGates: caught ? ['G6_CRYPTOGRAPHIC_RECEIPT'] : [],
      warnGates: [],
      attackMechanism: spec.attackMechanism,
    };
  });
}
