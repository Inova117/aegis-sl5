import type { AnalystDecision } from '../shared/types.js';
import { buildMerkleTree, hashCanonical } from '../verifier/crypto.js';

export function computeReviewSha256(params: {
  reviewId: string;
  dossierId: string;
  dossierMerkleRoot: string;
  claimId: string;
  claimLeafHash: string;
  analystName: string;
  analystRole: string;
  decision: AnalystDecision;
  rationale: string;
  createdAt: string;
}): string {
  return hashCanonical(params);
}

export function computeSignedBundleHash(params: {
  dossierId: string;
  dossierMerkleRoot: string;
  signedBy: string;
  signedAt: string;
  reviewHashes: string[];
}): string {
  const reviewsMerkleRoot = buildMerkleTree(params.reviewHashes).root;
  return hashCanonical({
    dossierId: params.dossierId,
    dossierMerkleRoot: params.dossierMerkleRoot,
    signedBy: params.signedBy,
    signedAt: params.signedAt,
    reviewsMerkleRoot,
  });
}
