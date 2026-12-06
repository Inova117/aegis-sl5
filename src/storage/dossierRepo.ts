import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AnalystClaimReview,
  AnalystDecision,
  DossierListItem,
  DossierSignoffStatus,
  ThreatDossier,
} from '../shared/types.js';
import { computeReviewSha256, computeSignedBundleHash } from './hashing.js';
import { extractDossierFtsFields } from './schema.js';

export interface DossierFtsHit extends DossierListItem {
  snippet: string;
  bm25Rank: number;
}

function buildSafeFtsQuery(raw: string): string {
  const tokens = raw
    .trim()
    .split(/\s+/)
    .map((t) => t.replace(/["'()*^:]/g, '').trim())
    .filter((t) => t.length >= 2)
    .slice(0, 12);
  if (tokens.length === 0) return '';
  return tokens.map((tok) => `"${tok}"*`).join(' AND ');
}

export class DossierRepository {
  constructor(private readonly db: DatabaseSync) {}

  private runImmediateTx<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const result = fn();
      this.db.exec('COMMIT;');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // already rolled back
      }
      throw err;
    }
  }

  public saveDossier(dossier: ThreatDossier): ThreatDossier {
    const signoffStatus: DossierSignoffStatus = dossier.signoffStatus ?? 'DRAFT';
    const normalized: ThreatDossier = {
      ...dossier,
      signoffStatus,
      analystReviews: dossier.analystReviews ?? [],
    };
    const { claimsText, evidenceIds } = extractDossierFtsFields(normalized);

    return this.runImmediateTx(() => {
      this.db
        .prepare(`
          INSERT OR REPLACE INTO threat_dossiers (
            dossier_id, created_at, architecture_id, oc_tier, mode, model_used,
            input_title, corpus_merkle_root, dossier_merkle_root,
            signoff_status, signed_by, signed_at, signed_bundle_hash,
            verified_count, rejected_count, total_claims, dossier_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          normalized.dossierId,
          normalized.createdAt,
          normalized.architectureId,
          normalized.ocTier,
          normalized.mode,
          normalized.modelUsed,
          normalized.inputTitle,
          normalized.corpusMerkleRoot,
          normalized.dossierMerkleRoot,
          signoffStatus,
          normalized.signedBy ?? null,
          normalized.signedAt ?? null,
          normalized.signedBundleHash ?? null,
          normalized.summary.verifiedCount,
          normalized.summary.rejectedCount,
          normalized.summary.totalClaims,
          JSON.stringify(normalized),
        );

      this.db.prepare('DELETE FROM dossiers_fts WHERE dossier_id = ?').run(normalized.dossierId);
      this.db
        .prepare(`
          INSERT INTO dossiers_fts (dossier_id, input_title, architecture_id, oc_tier, claims_text, evidence_ids)
          VALUES (?, ?, ?, ?, ?, ?)
        `)
        .run(
          normalized.dossierId,
          normalized.inputTitle,
          normalized.architectureId,
          normalized.ocTier,
          claimsText,
          evidenceIds,
        );

      return normalized;
    });
  }

  public getDossier(dossierId: string): ThreatDossier | null {
    const row = this.db
      .prepare(
        `SELECT dossier_json, signoff_status, signed_by, signed_at, signed_bundle_hash
         FROM threat_dossiers WHERE dossier_id = ?`,
      )
      .get(dossierId) as
      | {
          dossier_json: string;
          signoff_status: DossierSignoffStatus;
          signed_by: string | null;
          signed_at: string | null;
          signed_bundle_hash: string | null;
        }
      | undefined;

    if (!row) return null;
    const base = JSON.parse(row.dossier_json) as ThreatDossier;
    const reviews = this.listClaimReviews(dossierId);

    return {
      ...base,
      signoffStatus: row.signoff_status,
      signedBy: row.signed_by ?? undefined,
      signedAt: row.signed_at ?? undefined,
      signedBundleHash: row.signed_bundle_hash ?? undefined,
      analystReviews: reviews,
    };
  }

  public listDossiers(limit = 30): DossierListItem[] {
    const rows = this.db
      .prepare(
        `SELECT d.dossier_id, d.created_at, d.architecture_id, d.oc_tier, d.mode,
                d.input_title, d.dossier_merkle_root, d.signoff_status, d.signed_bundle_hash,
                d.verified_count, d.rejected_count, d.total_claims,
                (SELECT COUNT(*) FROM claim_reviews r WHERE r.dossier_id = d.dossier_id) AS review_count
         FROM threat_dossiers d
         ORDER BY d.created_at DESC
         LIMIT ?`,
      )
      .all(limit) as Array<{
      dossier_id: string;
      created_at: string;
      architecture_id: string;
      oc_tier: ThreatDossier['ocTier'];
      mode: ThreatDossier['mode'];
      input_title: string;
      dossier_merkle_root: string;
      signoff_status: DossierSignoffStatus;
      signed_bundle_hash: string | null;
      verified_count: number;
      rejected_count: number;
      total_claims: number;
      review_count: number;
    }>;

    return rows.map((r) => ({
      dossierId: r.dossier_id,
      createdAt: r.created_at,
      architectureId: r.architecture_id,
      ocTier: r.oc_tier,
      mode: r.mode,
      inputTitle: r.input_title,
      dossierMerkleRoot: r.dossier_merkle_root,
      signoffStatus: r.signoff_status,
      signedBundleHash: r.signed_bundle_hash,
      verifiedCount: r.verified_count,
      rejectedCount: r.rejected_count,
      totalClaims: r.total_claims,
      reviewCount: Number(r.review_count),
    }));
  }

  public searchDossiersFts(rawQuery: string, limit = 20): DossierFtsHit[] {
    const matchExpr = buildSafeFtsQuery(rawQuery);
    if (!matchExpr) return [];

    const rows = this.db
      .prepare(
        `SELECT d.dossier_id, d.created_at, d.architecture_id, d.oc_tier, d.mode,
                d.input_title, d.dossier_merkle_root, d.signoff_status, d.signed_bundle_hash,
                d.verified_count, d.rejected_count, d.total_claims,
                (SELECT COUNT(*) FROM claim_reviews r WHERE r.dossier_id = d.dossier_id) AS review_count,
                snippet(dossiers_fts, 4, '[', ']', '…', 18) AS hit_snippet,
                bm25(dossiers_fts) AS rank_score
         FROM dossiers_fts
         JOIN threat_dossiers d ON d.dossier_id = dossiers_fts.dossier_id
         WHERE dossiers_fts MATCH ?
         ORDER BY rank_score ASC, d.created_at DESC
         LIMIT ?`,
      )
      .all(matchExpr, limit) as Array<{
      dossier_id: string;
      created_at: string;
      architecture_id: string;
      oc_tier: ThreatDossier['ocTier'];
      mode: ThreatDossier['mode'];
      input_title: string;
      dossier_merkle_root: string;
      signoff_status: DossierSignoffStatus;
      signed_bundle_hash: string | null;
      verified_count: number;
      rejected_count: number;
      total_claims: number;
      review_count: number;
      hit_snippet: string;
      rank_score: number;
    }>;

    return rows.map((r) => ({
      dossierId: r.dossier_id,
      createdAt: r.created_at,
      architectureId: r.architecture_id,
      ocTier: r.oc_tier,
      mode: r.mode,
      inputTitle: r.input_title,
      dossierMerkleRoot: r.dossier_merkle_root,
      signoffStatus: r.signoff_status,
      signedBundleHash: r.signed_bundle_hash,
      verifiedCount: r.verified_count,
      rejectedCount: r.rejected_count,
      totalClaims: r.total_claims,
      reviewCount: Number(r.review_count),
      snippet: r.hit_snippet || r.input_title,
      bm25Rank: Number(Number(r.rank_score).toFixed(4)),
    }));
  }

  public countDossiers(): number {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM threat_dossiers').get() as { cnt: number };
    return Number(row?.cnt ?? 0);
  }

  public addClaimReview(input: {
    dossierId: string;
    claimId: string;
    analystName: string;
    analystRole: string;
    decision: AnalystDecision;
    rationale: string;
  }): AnalystClaimReview {
    return this.runImmediateTx(() => {
      const dossier = this.getDossier(input.dossierId);
      if (!dossier) {
        throw new Error(`Dossier '${input.dossierId}' not found`);
      }
      const targetClaim = dossier.claims.find((c) => c.claim.id === input.claimId);
      if (!targetClaim) {
        throw new Error(`Claim '${input.claimId}' not found in dossier '${input.dossierId}'`);
      }

      const reviewId = `REV-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      const createdAt = new Date().toISOString();
      const reviewSha256 = computeReviewSha256({
        reviewId,
        dossierId: dossier.dossierId,
        dossierMerkleRoot: dossier.dossierMerkleRoot,
        claimId: targetClaim.claim.id,
        claimLeafHash: targetClaim.leafHash,
        analystName: input.analystName.trim(),
        analystRole: input.analystRole.trim(),
        decision: input.decision,
        rationale: input.rationale.trim(),
        createdAt,
      });

      this.db
        .prepare(
          `INSERT INTO claim_reviews (
            review_id, dossier_id, claim_id, claim_leaf_hash,
            analyst_name, analyst_role, decision, rationale, created_at, review_sha256
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          reviewId,
          dossier.dossierId,
          targetClaim.claim.id,
          targetClaim.leafHash,
          input.analystName.trim(),
          input.analystRole.trim(),
          input.decision,
          input.rationale.trim(),
          createdAt,
          reviewSha256,
        );

      this.db
        .prepare(
          `UPDATE threat_dossiers
           SET signoff_status = 'IN_REVIEW', signed_bundle_hash = NULL, signed_at = NULL, signed_by = NULL
           WHERE dossier_id = ?`,
        )
        .run(dossier.dossierId);

      return {
        reviewId,
        dossierId: dossier.dossierId,
        claimId: targetClaim.claim.id,
        claimLeafHash: targetClaim.leafHash,
        analystName: input.analystName.trim(),
        analystRole: input.analystRole.trim(),
        decision: input.decision,
        rationale: input.rationale.trim(),
        createdAt,
        reviewSha256,
      };
    });
  }

  public listClaimReviews(dossierId: string): AnalystClaimReview[] {
    const rows = this.db
      .prepare(
        `SELECT review_id, dossier_id, claim_id, claim_leaf_hash,
                analyst_name, analyst_role, decision, rationale, created_at, review_sha256
         FROM claim_reviews
         WHERE dossier_id = ?
         ORDER BY created_at ASC`,
      )
      .all(dossierId) as Array<{
      review_id: string;
      dossier_id: string;
      claim_id: string;
      claim_leaf_hash: string;
      analyst_name: string;
      analyst_role: string;
      decision: AnalystDecision;
      rationale: string;
      created_at: string;
      review_sha256: string;
    }>;

    return rows.map((r) => ({
      reviewId: r.review_id,
      dossierId: r.dossier_id,
      claimId: r.claim_id,
      claimLeafHash: r.claim_leaf_hash,
      analystName: r.analyst_name,
      analystRole: r.analyst_role,
      decision: r.decision,
      rationale: r.rationale,
      createdAt: r.created_at,
      reviewSha256: r.review_sha256,
    }));
  }

  public finalizeDossierSignoff(dossierId: string, signedBy: string): ThreatDossier {
    return this.runImmediateTx(() => {
      const dossier = this.getDossier(dossierId);
      if (!dossier) {
        throw new Error(`Dossier '${dossierId}' not found`);
      }
      const reviews = dossier.analystReviews ?? [];
      const signedAt = new Date().toISOString();
      const signedBundleHash = computeSignedBundleHash({
        dossierId: dossier.dossierId,
        dossierMerkleRoot: dossier.dossierMerkleRoot,
        signedBy: signedBy.trim(),
        signedAt,
        reviewHashes: reviews.map((r) => r.reviewSha256),
      });

      this.db
        .prepare(
          `UPDATE threat_dossiers
           SET signoff_status = 'SIGNED_OFF', signed_by = ?, signed_at = ?, signed_bundle_hash = ?
           WHERE dossier_id = ?`,
        )
        .run(signedBy.trim(), signedAt, signedBundleHash, dossier.dossierId);

      return this.getDossier(dossier.dossierId)!;
    });
  }
}
