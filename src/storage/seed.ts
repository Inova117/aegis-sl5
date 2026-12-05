import { synthesizeClaimsDeterministic } from '../llm/deterministicSynthesizer.js';
import { logger } from '../shared/logger.js';
import type { ThreatDossier } from '../shared/types.js';
import { verifyAtomicClaims } from '../verifier/claimVerifier.js';
import { getAegisDatabase } from './db.js';

export const REFERENCE_SEED_DOSSIER_ID = 'AEGIS-REF-SL5-01';

const REFERENCE_TITLE = 'NVIDIAScape Container Escape & Checkpoint Cloud Mirror Theft';
const REFERENCE_ADVISORY =
  'An OC5 adversary compromises the CI/CD build server via CVE-2024-27198 (T1195.002, AML.T0010.004) to push a poisoned PyTorch container into the Slurm scheduler. Once scheduled, the workload exploits CVE-2025-23266 (NVIDIAScape, T1611, T1574.006) and CVE-2024-0132 to escape onto bare-metal H100 nodes, read live 2T FP8 weights in HBM (AML.T0044), and mirror SafeTensors checkpoints via a 10 Gbps cloud mirror over 48 hours (AML.T0025).';

/**
 * Idempotently seeds exactly one deterministic reference dossier when the SQLite
 * ledger is empty, ensuring clean fresh-boot UX with zero duplicate records across restarts.
 */
export function ensureReferenceDossierSeeded(): ThreatDossier | null {
  const db = getAegisDatabase();
  if (db.countDossiers() > 0) {
    return null;
  }

  const started = performance.now();
  const candidateClaims = synthesizeClaimsDeterministic(REFERENCE_ADVISORY, 'frontier-100k-training', 'OC5');
  const verified = verifyAtomicClaims(candidateClaims, 'frontier-100k-training', 'OC5');

  const dossier: ThreatDossier = {
    dossierId: REFERENCE_SEED_DOSSIER_ID,
    createdAt: '2026-12-05T00:00:00.000Z',
    architectureId: 'frontier-100k-training',
    ocTier: 'OC5',
    mode: 'DETERMINISTIC_NEURO_SYMBOLIC',
    modelUsed: 'AEGIS-BM25-GraphSolver-v1 (Deterministic Zero-Key)',
    inputTitle: REFERENCE_TITLE,
    inputExcerpt: REFERENCE_ADVISORY.slice(0, 420),
    corpusMerkleRoot: verified.corpusMerkleRoot,
    dossierMerkleRoot: verified.dossierMerkleRoot,
    signoffStatus: 'DRAFT',
    summary: verified.summary,
    claims: verified.verifiedClaims,
    computeMs: Number((performance.now() - started).toFixed(2)),
  };

  db.saveDossier(dossier);
  logger.info('SQLITE_SEED', 'Seeded deterministic reference dossier on clean database', {
    dossierId: dossier.dossierId,
    merkleRoot: dossier.dossierMerkleRoot.slice(0, 16),
  });
  return dossier;
}
