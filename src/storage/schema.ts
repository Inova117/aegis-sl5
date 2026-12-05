import type { DatabaseSync } from 'node:sqlite';

export function migrateAegisSchema(db: DatabaseSync): void {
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
}
