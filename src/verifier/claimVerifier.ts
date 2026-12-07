import type {
  AtomicClaimInput,
  ClaimVerdict,
  OperationalCapacity,
  ThreatDossier,
  VerifiedClaim,
} from '../shared/types.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { getArchitectureById } from '../engine/topology.js';
import { buildMerkleTree } from './crypto.js';
import { evaluateGate1SourceIntegrity, type G1Options } from './gates/g1Source.js';
import { evaluateGate2TaxonomyAlignment } from './gates/g2Taxonomy.js';
import { evaluateGate3TopologyReachability } from './gates/g3Topology.js';
import { evaluateGate4ExfilPhysics } from './gates/g4Physics.js';
import { evaluateGate5ProbabilityCalibration } from './gates/g5Calibration.js';
import { evaluateGate6MerkleReceipt } from './gates/g6Merkle.js';
import { type LocalNliScore, scoreClaimWithLocalNli } from './gates/localNli.js';

export { verifyDossierIntegrity } from './integrity.js';

export interface VerifierGateOptions {
  /** Enable/disable individual gates for genuine dynamic ablation benchmarking */
  g1Mode?: G1Options['mode'];
  enableG1?: boolean;
  enableG2?: boolean;
  enableG3?: boolean;
  enableG4?: boolean;
  enableG5?: boolean;
  /** Optional pre-computed local DeBERTa-v3 NLI scores keyed by claim.id */
  nliScoresByClaimId?: Map<string, LocalNliScore | null>;
}

export function verifyAtomicClaims(
  claims: AtomicClaimInput[],
  architectureId: string,
  ocTier: OperationalCapacity,
  options?: VerifierGateOptions,
): {
  verifiedClaims: VerifiedClaim[];
  dossierMerkleRoot: string;
  corpusMerkleRoot: string;
  summary: ThreatDossier['summary'];
} {
  const enableG1 = options?.enableG1 ?? true;
  const enableG2 = options?.enableG2 ?? true;
  const enableG3 = options?.enableG3 ?? true;
  const enableG4 = options?.enableG4 ?? true;
  const enableG5 = options?.enableG5 ?? true;
  const g1Mode = options?.g1Mode ?? 'full';

  const corpus = getIntelCorpusStore();
  const corpusMerkleRoot = corpus.getCorpusMerkleRoot();
  const arch = getArchitectureById(architectureId);
  const nodeIdSet = new Set(arch.nodes.map((n) => n.id));

  let totalCitationsChecked = 0;
  let totalCitationsValid = 0;

  const preliminary = claims.map((claim) => {
    const nliScore = options?.nliScoresByClaimId?.get(claim.id) ?? null;
    const g1 = evaluateGate1SourceIntegrity(claim, corpus, { mode: g1Mode, nliScore });
    totalCitationsChecked += g1.citationsChecked;
    totalCitationsValid += g1.citationsValid;

    const gates = [];
    if (enableG1) gates.push(g1.gate);
    if (enableG2) gates.push(evaluateGate2TaxonomyAlignment(claim, g1.resolvedEvidence, g1.resolvedLayers, arch, corpus));
    if (enableG3) gates.push(evaluateGate3TopologyReachability(claim, arch, nodeIdSet));
    if (enableG4) gates.push(evaluateGate4ExfilPhysics(claim, arch));
    if (enableG5) gates.push(evaluateGate5ProbabilityCalibration(claim, ocTier, arch));

    const failedGates = gates.filter((g) => g.status === 'FAIL');
    const warnGates = gates.filter((g) => g.status === 'WARN');
    const applicableGates = gates.filter((g) => g.status !== 'NOT_APPLICABLE');

    let verdict: ClaimVerdict = 'VERIFIED';
    if (failedGates.length > 0) {
      verdict = 'REJECTED';
    } else if (warnGates.length > 0) {
      verdict = 'PARTIAL';
    }

    const passWeight =
      applicableGates.reduce((acc, g) => {
        if (g.status === 'PASS') return acc + 1;
        if (g.status === 'WARN') return acc + 0.6;
        return acc;
      }, 0) / Math.max(1, applicableGates.length);

    const confidenceScore = Number(
      (verdict === 'REJECTED' ? Math.min(0.25, passWeight * 0.4) : passWeight).toFixed(3),
    );

    const g6 = evaluateGate6MerkleReceipt(claim, verdict, gates, g1.resolvedEvidence, corpusMerkleRoot);

    return {
      claim,
      verdict,
      confidenceScore,
      gates: [...gates, g6.gate],
      resolvedEvidence: g1.resolvedEvidence,
      leafHash: g6.leafHash,
    };
  });

  const merkle = buildMerkleTree(preliminary.map((p) => p.leafHash));
  const verifiedClaims: VerifiedClaim[] = preliminary.map((p, idx) => ({
    ...p,
    merkleProof: merkle.proofs[idx] ?? [],
  }));

  const verifiedCount = verifiedClaims.filter((c) => c.verdict === 'VERIFIED').length;
  const partialCount = verifiedClaims.filter((c) => c.verdict === 'PARTIAL').length;
  const rejectedCount = verifiedClaims.filter((c) => c.verdict === 'REJECTED').length;

  return {
    verifiedClaims,
    dossierMerkleRoot: merkle.root,
    corpusMerkleRoot,
    summary: {
      totalClaims: verifiedClaims.length,
      verifiedCount,
      partialCount,
      rejectedCount,
      verificationRate:
        verifiedClaims.length > 0 ? Number(((verifiedCount / verifiedClaims.length) * 100).toFixed(1)) : 0,
      hallucinationsBlocked: rejectedCount,
      citationsChecked: totalCitationsChecked,
      citationsValid: totalCitationsValid,
    },
  };
}

/**
 * Async Hybrid Verifier running Local Zero-Key DeBERTa-v3-base-mnli-fever-anli ONNX NLI alongside Gates G1-G6.
 */
export async function verifyAtomicClaimsWithLocalNli(
  claims: AtomicClaimInput[],
  architectureId: string,
  ocTier: OperationalCapacity,
  options?: Omit<VerifierGateOptions, 'nliScoresByClaimId'>,
): Promise<ReturnType<typeof verifyAtomicClaims>> {
  const corpus = getIntelCorpusStore();
  const nliScoresByClaimId = new Map<string, LocalNliScore | null>();

  for (const claim of claims) {
    const resolved = Array.from(new Set((claim.citedIds ?? []).map((id) => id.trim()).filter(Boolean)))
      .map((cid) => corpus.resolveById(cid)?.evidence)
      .filter((ev): ev is NonNullable<typeof ev> => Boolean(ev));
    const score =
      resolved.length > 0 ? await scoreClaimWithLocalNli(claim.statement, resolved, undefined, claim.category) : null;
    nliScoresByClaimId.set(claim.id, score);
  }

  return verifyAtomicClaims(claims, architectureId, ocTier, {
    ...options,
    g1Mode: options?.g1Mode ?? 'hybrid_nli',
    nliScoresByClaimId,
  });
}
