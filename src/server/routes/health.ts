import type { Hono } from 'hono';
import { getIntelCorpusStore } from '../../intel/corpus.js';
import { getAegisDatabase } from '../../storage/db.js';

const PROCESS_STARTED_AT = Date.now();

export function registerHealthRoutes(app: Hono): void {
  app.get('/api/health', (c) => {
    const store = getIntelCorpusStore();
    const corpus = store.getCorpus();
    const db = getAegisDatabase();
    const sqliteHealthy = db.isHealthy();

    return c.json({
      status: sqliteHealthy ? 'ok' : 'degraded',
      service: 'AEGIS-SL5 Threat Intelligence & Threat Modelling Engine',
      version: '2.0.0',
      uptimeSec: Number(((Date.now() - PROCESS_STARTED_AT) / 1000).toFixed(1)),
      corpusGeneratedAt: corpus.generatedAt,
      corpusMerkleRoot: corpus.corpusMerkleRoot,
      storage: {
        engine: 'node:sqlite (WAL + FTS5)',
        schemaVersion: db.schemaVersion,
        healthy: sqliteHealthy,
        persistedDossiers: sqliteHealthy ? db.listDossiers(1000).length : 0,
        customArchitectures: sqliteHealthy ? db.listCustomArchitectures().length : 0,
        benchmarkRuns: sqliteHealthy ? db.listBenchmarkRuns(100).length : 0,
      },
      recordCounts: {
        atlasTechniques: corpus.atlasTechniques.length,
        attackTechniques: corpus.attackTechniques.length,
        aptGroups: corpus.aptGroups.length,
        cisaKevs: corpus.cisaKevs.length,
        aiDcCves: corpus.aiDcCves.length,
      },
      envByokConfigured: {
        openai: Boolean(process.env.OPENAI_API_KEY),
        anthropic: Boolean(process.env.ANTHROPIC_API_KEY),
        gemini: Boolean(process.env.GEMINI_API_KEY),
        openrouter: Boolean(process.env.OPENROUTER_API_KEY),
      },
    });
  });

  app.get('/api/ready', (c) => {
    try {
      const db = getAegisDatabase();
      const store = getIntelCorpusStore();
      const sqliteOk = db.isHealthy();
      const merkleRoot = store.getCorpusMerkleRoot();
      const corpusOk = /^[a-f0-9]{64}$/.test(merkleRoot);
      const ready = sqliteOk && corpusOk;

      return c.json(
        {
          ready,
          version: '2.0.0',
          uptimeSec: Number(((Date.now() - PROCESS_STARTED_AT) / 1000).toFixed(1)),
          checks: {
            sqlite: sqliteOk ? 'ok' : 'fail',
            corpusMerkle: corpusOk ? 'ok' : 'fail',
          },
          corpusMerkleRoot: merkleRoot,
        },
        ready ? 200 : 503,
      );
    } catch (err) {
      return c.json(
        {
          ready: false,
          error: err instanceof Error ? err.message : 'Readiness check failed',
        },
        503,
      );
    }
  });
}
