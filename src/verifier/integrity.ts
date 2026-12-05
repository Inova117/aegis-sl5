import type {
  DossierIntegrityReport,
  ReceiptLeafCheck,
  ReceiptReviewCheck,
  ThreatDossier,
} from '../shared/types.js';
import { computeReviewSha256, computeSignedBundleHash } from '../storage/db.js';
import { buildMerkleTree, hashCanonical, verifyMerkleProof } from './crypto.js';

/**
 * Independently verifies the cryptographic Merkle integrity of an entire ThreatDossier,
 * including every claim leaf hash, Merkle inclusion proof, human analyst review SHA-256 chain,
 * and final signed bundle hash. Detects any 1-byte post-hoc tampering.
 */
export function verifyDossierIntegrity(dossier: ThreatDossier): DossierIntegrityReport {
  const tamperedClaimIds: string[] = [];
  const recomputedLeaves: string[] = [];
  const leafChecks: ReceiptLeafCheck[] = [];

  for (const vc of dossier.claims) {
    const gatesWithoutG6 = vc.gates.filter((g) => g.gateId !== 'G6_CRYPTOGRAPHIC_RECEIPT');
    const recomputedLeaf = hashCanonical({
      claim: vc.claim,
      verdict: vc.verdict,
      gates: gatesWithoutG6,
      evidenceIdsAndHashes: vc.resolvedEvidence.map((e) => ({ id: e.id, corpusSha256: e.corpusSha256 })),
      corpusMerkleRoot: dossier.corpusMerkleRoot,
    });
    recomputedLeaves.push(recomputedLeaf);

    const leafHashMatches = recomputedLeaf === vc.leafHash;
    const merkleProofValid = verifyMerkleProof(vc.leafHash, vc.merkleProof, dossier.dossierMerkleRoot);
    const intact = leafHashMatches && merkleProofValid;

    leafChecks.push({
      claimId: vc.claim.id,
      claimedLeafHash: vc.leafHash,
      recomputedLeafHash: recomputedLeaf,
      leafHashMatches,
      merkleProofValid,
      intact,
    });

    if (!intact) {
      tamperedClaimIds.push(vc.claim.id);
    }
  }

  const recomputedMerkleRoot = buildMerkleTree(recomputedLeaves).root;
  const merkleRootMatches = recomputedMerkleRoot === dossier.dossierMerkleRoot;

  const claimLeafMap = new Map(dossier.claims.map((c) => [c.claim.id, c.leafHash]));
  const reviewChecks: ReceiptReviewCheck[] = [];
  for (const rev of dossier.analystReviews ?? []) {
    const expectedClaimLeaf = claimLeafMap.get(rev.claimId) ?? '';
    const recomputedReviewSha256 = computeReviewSha256({
      reviewId: rev.reviewId,
      dossierId: rev.dossierId,
      dossierMerkleRoot: dossier.dossierMerkleRoot,
      claimId: rev.claimId,
      claimLeafHash: rev.claimLeafHash,
      analystName: rev.analystName,
      analystRole: rev.analystRole,
      decision: rev.decision,
      rationale: rev.rationale,
      createdAt: rev.createdAt,
    });
    const intact =
      recomputedReviewSha256 === rev.reviewSha256 &&
      rev.claimLeafHash === expectedClaimLeaf &&
      rev.dossierId === dossier.dossierId;

    reviewChecks.push({
      reviewId: rev.reviewId,
      claimId: rev.claimId,
      analystName: rev.analystName,
      decision: rev.decision,
      claimedReviewSha256: rev.reviewSha256,
      recomputedReviewSha256,
      intact,
    });
  }

  let signedBundleValid: boolean | null = null;
  if (dossier.signedBundleHash && dossier.signedBy && dossier.signedAt) {
    const recomputedBundle = computeSignedBundleHash({
      dossierId: dossier.dossierId,
      dossierMerkleRoot: dossier.dossierMerkleRoot,
      signedBy: dossier.signedBy,
      signedAt: dossier.signedAt,
      reviewHashes: (dossier.analystReviews ?? []).map((r) => r.reviewSha256),
    });
    signedBundleValid = recomputedBundle === dossier.signedBundleHash;
  }

  const allReviewsValid = reviewChecks.every((r) => r.intact);
  const valid =
    tamperedClaimIds.length === 0 &&
    merkleRootMatches &&
    allReviewsValid &&
    (signedBundleValid === null || signedBundleValid);

  return {
    valid,
    dossierId: dossier.dossierId,
    claimedMerkleRoot: dossier.dossierMerkleRoot,
    recomputedMerkleRoot,
    merkleRootMatches,
    tamperedClaimIds,
    leafChecks,
    reviewChecks,
    signedBundleValid,
  };
}
