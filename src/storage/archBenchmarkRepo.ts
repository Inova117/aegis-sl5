import type { DatabaseSync } from 'node:sqlite';
import type { BenchmarkReport, DatacenterArchitecture } from '../shared/types.js';

export class ArchBenchmarkRepository {
  constructor(private readonly db: DatabaseSync) {}

  public upsertCustomArchitecture(arch: DatacenterArchitecture): DatacenterArchitecture {
    const now = new Date().toISOString();
    const normalized: DatacenterArchitecture = { ...arch, isCustom: true };
    const existing = this.db
      .prepare(`SELECT created_at FROM custom_architectures WHERE id = ?`)
      .get(normalized.id) as { created_at: string } | undefined;

    this.db
      .prepare(
        `INSERT OR REPLACE INTO custom_architectures (id, name, created_at, updated_at, architecture_json)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(normalized.id, normalized.name, existing?.created_at ?? now, now, JSON.stringify(normalized));

    return normalized;
  }

  public listCustomArchitectures(): DatacenterArchitecture[] {
    const rows = this.db
      .prepare(`SELECT architecture_json FROM custom_architectures ORDER BY updated_at DESC`)
      .all() as Array<{ architecture_json: string }>;

    return rows.map((r) => ({
      ...(JSON.parse(r.architecture_json) as DatacenterArchitecture),
      isCustom: true,
    }));
  }

  public getCustomArchitecture(id: string): DatacenterArchitecture | null {
    const row = this.db
      .prepare(`SELECT architecture_json FROM custom_architectures WHERE id = ?`)
      .get(id) as { architecture_json: string } | undefined;
    if (!row) return null;
    return { ...(JSON.parse(row.architecture_json) as DatacenterArchitecture), isCustom: true };
  }

  public deleteCustomArchitecture(id: string): boolean {
    const info = this.db.prepare(`DELETE FROM custom_architectures WHERE id = ?`).run(id);
    return Number(info.changes) > 0;
  }

  public saveBenchmarkRun(report: BenchmarkReport): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO benchmark_runs (
          run_id, executed_at, corpus_merkle_root, evaluation_scope, scenario_count, report_json
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        report.runId,
        report.executedAt,
        report.corpusMerkleRoot,
        report.evaluationScope,
        report.scenarioCount,
        JSON.stringify(report),
      );
  }

  public listBenchmarkRuns(limit = 15): Array<{
    runId: string;
    executedAt: string;
    evaluationScope: BenchmarkReport['evaluationScope'];
    scenarioCount: number;
    corpusMerkleRoot: string;
  }> {
    const rows = this.db
      .prepare(
        `SELECT run_id, executed_at, evaluation_scope, scenario_count, corpus_merkle_root
         FROM benchmark_runs ORDER BY executed_at DESC LIMIT ?`,
      )
      .all(limit) as Array<{
      run_id: string;
      executed_at: string;
      evaluation_scope: BenchmarkReport['evaluationScope'];
      scenario_count: number;
      corpus_merkle_root: string;
    }>;

    return rows.map((r) => ({
      runId: r.run_id,
      executedAt: r.executed_at,
      evaluationScope: r.evaluation_scope,
      scenarioCount: r.scenario_count,
      corpusMerkleRoot: r.corpus_merkle_root,
    }));
  }
}
