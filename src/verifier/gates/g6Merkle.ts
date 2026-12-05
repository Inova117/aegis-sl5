import type {
  AtomicClaimInput,
  ClaimVerdict,
  GateCheckResult,
  ResolvedEvidenceItem,
} from '../../shared/types.js';
import { hashCanonical } from '../crypto.js';

export function evaluateGate6MerkleReceipt(
  claim: AtomicClaimInput,
  verdict: ClaimVerdict,
  gatesWithoutG6: GateCheckResult[],
  resolvedEvidence: ResolvedEvidenceItem[],
  corpusMerkleRoot: string,
): { leafHash: string; gate: GateCheckResult } {
  const receiptPayload = {
    claim,
    verdict,
    gates: gatesWithoutG6,
    evidenceIdsAndHashes: resolvedEvidence.map((e) => ({ id: e.id, corpusSha256: e.corpusSha256 })),
    corpusMerkleRoot,
  };
  const leafHash = hashCanonical(receiptPayload);

  return {
    leafHash,
    gate: {
      gateId: 'G6_CRYPTOGRAPHIC_RECEIPT',
      label: 'SHA-256 Merkle Provenance Receipt',
      status: verdict === 'REJECTED' ? 'WARN' : 'PASS',
      detail: `Sealed canonical SHA-256 leaf receipt ${leafHash.slice(0, 16)}… anchored to corpus root ${corpusMerkleRoot.slice(0, 12)}….`,
      quantitativeCheck: { leafHashPrefix: leafHash.slice(0, 16), verdict },
    },
  };
}
