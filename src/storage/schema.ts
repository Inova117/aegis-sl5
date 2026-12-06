import type { DatabaseSync } from 'node:sqlite';
import type { ThreatDossier } from '../shared/types.js';

interface Migration {
  version: number;
  name: string;
  up: (db: DatabaseSync) => void;
}

export function extractDossierFtsFields(dossier: ThreatDossier): {
  claimsText: string;
  evidenceIds: string;
} {
  const claimsText = dossier.claims
    .map((vc) => `${vc.claim.id} ${vc.verdict} ${vc.claim.statement}`)
    .join(' | ');
  const evidenceSet = new Set<string>();
  for (const vc of dossier.claims) {
    for (const cid of vc.claim.citedIds) evidenceSet.add(cid);
    for (const ev of vc.resolvedEvidence) evidenceSet.add(ev.id);
  }
  return {
    claimsText,
    evidenceIds: Array.from(evidenceSet).join(' '),
  };
}

const MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: 'initial_aegis_sl5_tables_and_indexes',
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS threat_dossiers (
          dossier_id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          architecture_id TEXT NOT NULL,
          oc_tier TEXT NOT NULL,
          mode TEXT NOT NULL,
          model_used TEXT NOT NULL,
          input_title TEXT NOT NULL,
          corpus_merkle_root TEXT NOT NULL,
          dossier_merkle_root TEXT NOT NULL,
          signoff_status TEXT NOT NULL DEFAULT 'DRAFT',
          signed_by TEXT,
          signed_at TEXT,
          signed_bundle_hash TEXT,
          verified_count INTEGER NOT NULL DEFAULT 0,
          rejected_count INTEGER NOT NULL DEFAULT 0,
          total_claims INTEGER NOT NULL DEFAULT 0,
          dossier_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS claim_reviews (
          review_id TEXT PRIMARY KEY,
          dossier_id TEXT NOT NULL,
          claim_id TEXT NOT NULL,
          claim_leaf_hash TEXT NOT NULL,
          analyst_name TEXT NOT NULL,
          analyst_role TEXT NOT NULL,
          decision TEXT NOT NULL,
          rationale TEXT NOT NULL,
          created_at TEXT NOT NULL,
          review_sha256 TEXT NOT NULL,
          FOREIGN KEY (dossier_id) REFERENCES threat_dossiers(dossier_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_dossiers_created ON threat_dossiers(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_claim_reviews_dossier ON claim_reviews(dossier_id, created_at);

        CREATE TABLE IF NOT EXISTS custom_architectures (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          architecture_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_custom_arch_updated ON custom_architectures(updated_at DESC);

        CREATE TABLE IF NOT EXISTS benchmark_runs (
          run_id TEXT PRIMARY KEY,
          executed_at TEXT NOT NULL,
          corpus_merkle_root TEXT NOT NULL,
          evaluation_scope TEXT NOT NULL,
          scenario_count INTEGER NOT NULL,
          report_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_benchmark_runs_executed ON benchmark_runs(executed_at DESC);
      `);
    },
  },
  {
    version: 2,
    name: 'add_sqlite_fts5_forensic_dossiers_index',
    up: (db) => {
      db.exec(`
        CREATE VIRTUAL TABLE IF NOT EXISTS dossiers_fts USING fts5(
          dossier_id UNINDEXED,
          input_title,
          architecture_id,
          oc_tier,
          claims_text,
          evidence_ids,
          tokenize = 'porter unicode61'
        );
      `);

      // Backfill any pre-existing dossiers into FTS5 index
      const existing = db.prepare('SELECT dossier_json FROM threat_dossiers').all() as Array<{ dossier_json: string }>;
      const insertFts = db.prepare(`
        INSERT INTO dossiers_fts (dossier_id, input_title, architecture_id, oc_tier, claims_text, evidence_ids)
        VALUES (?, ?, ?, ?, ?, ?)
      `);
      for (const row of existing) {
        try {
          const dossier = JSON.parse(row.dossier_json) as ThreatDossier;
          const { claimsText, evidenceIds } = extractDossierFtsFields(dossier);
          insertFts.run(
            dossier.dossierId,
            dossier.inputTitle,
            dossier.architectureId,
            dossier.ocTier,
            claimsText,
            evidenceIds,
          );
        } catch {
          // Skip malformed legacy row if any
        }
      }
    },
  },
];

export const LATEST_SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1].version;

export function migrateAegisSchema(db: DatabaseSync): number {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>;
  const applied = new Set(appliedRows.map((r) => Number(r.version)));

  for (const m of MIGRATIONS) {
    if (applied.has(m.version)) continue;
    db.exec('BEGIN IMMEDIATE;');
    try {
      m.up(db);
      db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
        m.version,
        m.name,
        new Date().toISOString(),
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
  }

  const maxRow = db.prepare('SELECT MAX(version) AS v FROM schema_migrations').get() as { v: number | null };
  return Number(maxRow?.v ?? 0);
}
