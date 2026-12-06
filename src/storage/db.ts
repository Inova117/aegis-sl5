import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  AnalystClaimReview,
  AnalystDecision,
  BenchmarkReport,
  DatacenterArchitecture,
  DossierListItem,
  ThreatDossier,
} from '../shared/types.js';
import { ArchBenchmarkRepository } from './archBenchmarkRepo.js';
import { type DossierFtsHit, DossierRepository } from './dossierRepo.js';
import { computeReviewSha256, computeSignedBundleHash } from './hashing.js';
import { migrateAegisSchema } from './schema.js';

export { computeReviewSha256, computeSignedBundleHash, type DossierFtsHit };

export class AegisDatabase {
  private db: DatabaseSync;
  private closed = false;
  public readonly dbPath: string;
  public readonly schemaVersion: number;
  private readonly dossiers: DossierRepository;
  private readonly archBench: ArchBenchmarkRepository;

  constructor(dbPath?: string) {
    this.dbPath =
      dbPath ??
      process.env.AEGIS_DB_PATH ??
      path.resolve(process.cwd(), 'data/aegis-sl5.sqlite');

    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    }

    this.db = new DatabaseSync(this.dbPath);
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
    }
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.schemaVersion = migrateAegisSchema(this.db);

    this.dossiers = new DossierRepository(this.db);
    this.archBench = new ArchBenchmarkRepository(this.db);
  }

  public isHealthy(): boolean {
    if (this.closed) return false;
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.dbPath !== ':memory:') {
        this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      }
    } catch {
      // Best-effort WAL checkpoint before close
    } finally {
      this.db.close();
    }
  }

  public saveDossier(dossier: ThreatDossier): ThreatDossier {
    return this.dossiers.saveDossier(dossier);
  }

  public getDossier(dossierId: string): ThreatDossier | null {
    return this.dossiers.getDossier(dossierId);
  }

  public listDossiers(limit = 30): DossierListItem[] {
    return this.dossiers.listDossiers(limit);
  }

  public searchDossiersFts(query: string, limit = 20): DossierFtsHit[] {
    return this.dossiers.searchDossiersFts(query, limit);
  }

  public countDossiers(): number {
    return this.dossiers.countDossiers();
  }

  public addClaimReview(input: {
    dossierId: string;
    claimId: string;
    analystName: string;
    analystRole: string;
    decision: AnalystDecision;
    rationale: string;
  }): AnalystClaimReview {
    return this.dossiers.addClaimReview(input);
  }

  public listClaimReviews(dossierId: string): AnalystClaimReview[] {
    return this.dossiers.listClaimReviews(dossierId);
  }

  public finalizeDossierSignoff(dossierId: string, signedBy: string): ThreatDossier {
    return this.dossiers.finalizeDossierSignoff(dossierId, signedBy);
  }

  public upsertCustomArchitecture(arch: DatacenterArchitecture): DatacenterArchitecture {
    return this.archBench.upsertCustomArchitecture(arch);
  }

  public listCustomArchitectures(): DatacenterArchitecture[] {
    return this.archBench.listCustomArchitectures();
  }

  public getCustomArchitecture(id: string): DatacenterArchitecture | null {
    return this.archBench.getCustomArchitecture(id);
  }

  public deleteCustomArchitecture(id: string): boolean {
    return this.archBench.deleteCustomArchitecture(id);
  }

  public saveBenchmarkRun(report: BenchmarkReport): void {
    this.archBench.saveBenchmarkRun(report);
  }

  public listBenchmarkRuns(limit = 15) {
    return this.archBench.listBenchmarkRuns(limit);
  }
}

let singletonDb: AegisDatabase | null = null;

export function getAegisDatabase(): AegisDatabase {
  if (!singletonDb) {
    singletonDb = new AegisDatabase();
  }
  return singletonDb;
}

export function closeAegisDatabase(): void {
  if (singletonDb) {
    singletonDb.close();
    singletonDb = null;
  }
}

export function resetAegisDatabaseForTests(customPath = ':memory:'): AegisDatabase {
  if (singletonDb) {
    try {
      singletonDb.close();
    } catch {
      // ignore
    }
  }
  singletonDb = new AegisDatabase(customPath);
  return singletonDb;
}
