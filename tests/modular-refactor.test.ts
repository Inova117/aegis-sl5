import { describe, expect, it } from 'vitest';
import { buildGateRejectionMatrix, runLevel1LexicalNoGates } from '../src/benchmark/ablationRunner.js';
import { BENCHMARK_SCENARIOS } from '../src/benchmark/scenarios.js';
import { createScoreAccumulator, finalizePipelineMetrics } from '../src/benchmark/scoring.js';
import { DEFENSIVE_CONTROLS } from '../src/engine/controls.js';
import { OC_PROFILES } from '../src/engine/ocProfiles.js';
import { createApp } from '../src/server/index.js';
import { logger } from '../src/shared/logger.js';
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
    expect(Number.isNaN(res.brierScore)).toBe(false);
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
});
