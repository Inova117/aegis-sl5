import { describe, expect, it } from 'vitest';
import { buildGateRejectionMatrix, runLevel1LexicalNoGates } from '../src/benchmark/ablationRunner.js';
import { BENCHMARK_SCENARIOS } from '../src/benchmark/scenarios.js';
import { createScoreAccumulator, finalizePipelineMetrics } from '../src/benchmark/scoring.js';
import { DEFENSIVE_CONTROLS } from '../src/engine/controls.js';
import { OC_PROFILES } from '../src/engine/ocProfiles.js';
import { createApp } from '../src/server/index.js';
import { logger } from '../src/shared/logger.js';
import { BoundedLruCache } from '../src/shared/lruCache.js';
import { resetAegisDatabaseForTests } from '../src/storage/db.js';
import { REFERENCE_SEED_DOSSIER_ID, ensureReferenceDossierSeeded } from '../src/storage/seed.js';
import { verifyDossierIntegrity } from '../src/verifier/claimVerifier.js';

describe('AEGIS-SL5 V4 Modular Architecture & Staff Hygiene', () => {
  it('exports complete RAND OC1-OC5 profiles and 12 SL4/SL5 controls from modular engine files', () => {
    expect(Object.keys(OC_PROFILES)).toEqual(['OC1', 'OC2', 'OC3', 'OC4', 'OC5']);
    expect(DEFENSIVE_CONTROLS).toHaveLength(12);
    for (const ctrl of DEFENSIVE_CONTROLS) {
      expect(ctrl.annualizedCostUsd).toBeGreaterThan(0);
      expect(ctrl.hardeningLogOddsDelta).toBeGreaterThan(0);
    }
  });

  it('ablationRunner and scoring modules operate independently and deterministically', () => {
    const l1 = runLevel1LexicalNoGates(BENCHMARK_SCENARIOS.slice(0, 6), 200, 42);
    expect(l1.metrics.scenariosEvaluated).toBe(6);
    expect(l1.metrics.citationPrecision).toBeGreaterThan(80);

    const matrix = buildGateRejectionMatrix(BENCHMARK_SCENARIOS);
    expect(matrix).toHaveLength(7);
  });

  it('scoring accumulator handles empty metrics gracefully without NaN', () => {
    const acc = createScoreAccumulator();
    const res = finalizePipelineMetrics(
      'lexical_no_gates',
      'Empty Test',
      'OFFLINE_STRUCTURAL_ABLATION',
      0,
      acc,
      100,
      1,
    );
    expect(Number.isNaN(res.citationPrecision)).toBe(false);
    expect(Number.isNaN(res.f1Score)).toBe(false);
    expect(res.meanLatencyMs).toBe(0);
  });

  it('structured logger remains silent in Vitest runs without throwing', () => {
    expect(() => {
      logger.debug('TEST', 'debug message');
      logger.info('TEST', 'info message', { ok: true });
      logger.warn('TEST', 'warn message');
      logger.error('TEST', 'error message');
    }).not.toThrow();
  });

  it('enforces HTTP security headers, X-Request-Id tracing, and /api/ready checks', async () => {
    resetAegisDatabaseForTests(':memory:');
    const app = createApp();
    const res = await app.request('/api/ready', { headers: { 'X-Request-Id': 'req-sre-01' } });
    expect(res.status).toBe(200);
    expect(res.headers.get('x-request-id')).toBe('req-sre-01');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('strict-origin-when-cross-origin');
    expect(res.headers.get('permissions-policy')).toContain('camera=()');
    expect(res.headers.get('content-security-policy')).toContain("default-src 'self'");

    const body = (await res.json()) as { ready: boolean; checks: { sqlite: string; corpusMerkle: string } };
    expect(body.ready).toBe(true);
    expect(body.checks.sqlite).toBe('ok');
    expect(body.checks.corpusMerkle).toBe('ok');
  });

  it('idempotently seeds exactly one deterministic intact reference dossier on clean database', () => {
    const db = resetAegisDatabaseForTests(':memory:');
    const first = ensureReferenceDossierSeeded();
    const second = ensureReferenceDossierSeeded();

    expect(first).not.toBeNull();
    expect(first!.dossierId).toBe(REFERENCE_SEED_DOSSIER_ID);
    expect(second).toBeNull();
    expect(db.countDossiers()).toBe(1);

    const loaded = db.getDossier(REFERENCE_SEED_DOSSIER_ID)!;
    expect(verifyDossierIntegrity(loaded).valid).toBe(true);
  });

  it('V7: runs versioned schema_migrations (v2), SQLite FTS5 forensic dossier search, and OpenAPI 3.1.0 endpoint', async () => {
    const db = resetAegisDatabaseForTests(':memory:');
    expect(db.schemaVersion).toBe(2);

    ensureReferenceDossierSeeded();
    const directHits = db.searchDossiersFts('NVIDIAScape', 10);
    expect(directHits.length).toBeGreaterThanOrEqual(1);
    expect(directHits[0].dossierId).toBe(REFERENCE_SEED_DOSSIER_ID);
    expect(directHits[0].snippet.length).toBeGreaterThan(0);

    const app = createApp();
    const searchRes = await app.request('/api/dossiers/search?q=CVE-2025-23266&limit=5');
    expect(searchRes.status).toBe(200);
    const searchBody = (await searchRes.json()) as {
      engine: string;
      totalHits: number;
      hits: Array<{ dossierId: string }>;
    };
    expect(searchBody.engine).toBe('sqlite-fts5');
    expect(searchBody.totalHits).toBeGreaterThanOrEqual(1);
    expect(searchBody.hits[0].dossierId).toBe(REFERENCE_SEED_DOSSIER_ID);

    const openapiRes = await app.request('/api/openapi.json');
    expect(openapiRes.status).toBe(200);
    const openapi = (await openapiRes.json()) as {
      openapi: string;
      paths: Record<string, unknown>;
    };
    expect(openapi.openapi).toBe('3.1.0');
    expect(openapi.paths['/api/dossiers/search']).toBeDefined();
    expect(openapi.paths['/api/redteam']).toBeDefined();
    expect(openapi.paths['/monograph']).toBeDefined();

    const monoRes = await app.request('/monograph');
    expect(monoRes.status).toBe(200);
    const monoHtml = await monoRes.text();
    expect(monoHtml).toContain('AEGIS-SL5');
    expect(monoHtml).toContain('Appendix A');

    const apiMonoRes = await app.request('/api/monograph');
    expect(apiMonoRes.status).toBe(200);
  });

  it('V7: BoundedLruCache enforces strict maxEntries eviction and TTL expiration', () => {
    let fakeNow = 1_000;
    const cache = new BoundedLruCache<string, number>(2, 500, () => fakeNow);

    cache.set('a', 1);
    cache.set('b', 2);
    expect(cache.get('a')).toBe(1); // 'a' becomes MRU, 'b' is LRU
    cache.set('c', 3); // evicts 'b'
    expect(cache.size).toBe(2);
    expect(cache.get('b')).toBeUndefined();
    expect(cache.get('a')).toBe(1);
    expect(cache.get('c')).toBe(3);

    fakeNow += 600; // exceed 500ms TTL
    expect(cache.get('a')).toBeUndefined();
    expect(cache.get('c')).toBeUndefined();
    expect(cache.size).toBe(0);
  });
});
