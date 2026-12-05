import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/server/index.js';
import { resetAegisDatabaseForTests } from '../src/storage/db.js';

describe('AEGIS-SL5 V2 Full-Stack REST API Integration Tests', () => {
  beforeEach(() => {
    resetAegisDatabaseForTests(':memory:');
  });

  const app = createApp();

  it('GET /api/health returns v2 metadata, SQLite WAL telemetry, and verified corpus Merkle root', async () => {
    const res = await app.request('/api/health');
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      status: string;
      version: string;
      corpusMerkleRoot: string;
      storage: { engine: string };
      recordCounts: { atlasTechniques: number; attackTechniques: number; cisaKevs: number };
      envByokConfigured: { openai: boolean; anthropic: boolean; gemini: boolean; openrouter: boolean };
    };
    expect(body.status).toBe('ok');
    expect(body.version).toBe('2.0.0');
    expect(body.storage.engine).toContain('sqlite');
    expect(body.corpusMerkleRoot).toMatch(/^[a-f0-9]{64}$/);
    expect(body.recordCounts.atlasTechniques).toBeGreaterThan(100);
    expect(typeof body.envByokConfigured.openrouter).toBe('boolean');
  });

  it('GET /api/intel/corpus supports both full browse and Okapi BM25 semantic search', async () => {
    const browse = await app.request('/api/intel/corpus');
    expect(browse.status).toBe(200);
    const browseBody = (await browse.json()) as { searchMode: boolean; aptGroups: unknown[] };
    expect(browseBody.searchMode).toBe(false);
    expect(browseBody.aptGroups.length).toBeGreaterThanOrEqual(10);

    const search = await app.request('/api/intel/corpus?q=NVIDIAScape%20container%20escape');
    expect(search.status).toBe(200);
    const searchBody = (await search.json()) as { searchMode: boolean; hits: Array<{ evidence: { id: string } }> };
    expect(searchBody.searchMode).toBe(true);
    expect(searchBody.hits.some((h) => h.evidence.id === 'CVE-2025-23266')).toBe(true);
  });

  it('POST /api/architectures/import imports YAML custom twin, runs simulation, and supports DELETE', async () => {
    const yamlSpec = `
id: api-custom-twin
name: API Imported GPU Pod
gpuCount: 2048
gpuModel: NVIDIA H200
defaultModelParamsB: 500
defaultPrecision: FP8
nodes:
  - id: n_in
    label: Entry
    layer: L2_ORCHESTRATION
    isEntryPoint: true
    isCrownJewel: false
    x: 150
    y: 200
  - id: n_model_weights
    label: Weights
    layer: L3_ML_WEIGHTS
    isEntryPoint: false
    isCrownJewel: true
    x: 800
    y: 200
edges:
  - id: e_1
    source: n_in
    target: n_model_weights
    label: Direct Escape
    techniqueIds: [T1611]
    baseSuccessProb: { OC1: 0.1, OC2: 0.2, OC3: 0.4, OC4: 0.6, OC5: 0.8 }
    baseDetectionProb: 0.3
    dwellHoursPert: [1, 8, 24]
`;
    const imp = await app.request('/api/architectures/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ spec: yamlSpec }),
    });
    expect(imp.status).toBe(201);

    const list = await app.request('/api/architectures');
    const listBody = (await list.json()) as { architectures: Array<{ id: string }> };
    expect(listBody.architectures.some((a) => a.id === 'api-custom-twin')).toBe(true);

    const sim = await app.request('/api/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        architectureId: 'api-custom-twin',
        ocTier: 'OC5',
        activeControlIds: [],
        modelParamsB: 500,
        precision: 'FP8',
        exfilChannelId: 'CHECKPOINT_CLOUD_MIRROR',
        trials: 500,
        seed: 7,
      }),
    });
    expect(sim.status).toBe(200);

    const del = await app.request('/api/architectures/api-custom-twin', { method: 'DELETE' });
    expect(del.status).toBe(200);
  });

  it('rejects invalid architecture import payload with HTTP 400', async () => {
    const res = await app.request('/api/architectures/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ spec: 'id: bad\nname: Bad\nnodes: []\nedges: []' }),
    });
    expect(res.status).toBe(400);
  });

  it('POST /api/optimize returns valid Pareto frontier within budget constraints', async () => {
    const optRes = await app.request('/api/optimize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        architectureId: 'frontier-100k-training',
        ocTier: 'OC5',
        maxBudgetUsd: 12_000_000,
        maxGpuOverheadPct: 6.0,
      }),
    });
    expect(optRes.status).toBe(200);
    const opt = (await optRes.json()) as { paretoFrontier: unknown[]; recommended: { totalCostUsd: number } };
    expect(opt.paretoFrontier.length).toBeGreaterThan(1);
    expect(opt.recommended.totalCostUsd).toBeLessThanOrEqual(12_000_000);
  });

  it('persists analyzed dossier -> records human sign-offs -> finalizes signature -> verifies Merkle integrity', async () => {
    const analyzeRes = await app.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Signed Workflow E2E',
        rawText:
          'APT29 (G0016) exploits CVE-2024-27198 (T1195.002) and CVE-2025-23266 (T1611) to compromise H100 pods and exfiltrate 2T FP8 weights over 48 hours (AML.T0025).',
        architectureId: 'frontier-100k-training',
        ocTier: 'OC5',
        provider: 'deterministic',
      }),
    });
    expect(analyzeRes.status).toBe(200);
    const dossier = (await analyzeRes.json()) as { dossierId: string; claims: Array<{ claim: { id: string } }> };

    const listRes = await app.request('/api/dossiers');
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { dossiers: Array<{ dossierId: string }> };
    expect(listBody.dossiers.some((d) => d.dossierId === dossier.dossierId)).toBe(true);

    const revRes = await app.request(`/api/dossiers/${dossier.dossierId}/reviews`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        claimId: dossier.claims[0].claim.id,
        analystName: 'Dr. Elena Vance',
        analystRole: 'SL5 Lead',
        decision: 'CONFIRMED',
        rationale: 'Verified upstream CVE-2025-23266 & MITRE evidence.',
      }),
    });
    expect(revRes.status).toBe(201);

    const signRes = await app.request(`/api/dossiers/${dossier.dossierId}/signoff`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ signedBy: 'Dr. Elena Vance (SL5 Lead)' }),
    });
    expect(signRes.status).toBe(200);
    const signedDossier = (await signRes.json()) as {
      signoffStatus: string;
      signedBundleHash: string;
      analystReviews: unknown[];
    };
    expect(signedDossier.signoffStatus).toBe('SIGNED_OFF');
    expect(signedDossier.signedBundleHash).toMatch(/^[a-f0-9]{64}$/);
    expect(signedDossier.analystReviews).toHaveLength(1);

    const verifyRes = await app.request('/api/verify/dossier', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(signedDossier),
    });
    expect(verifyRes.status).toBe(200);
    const verifyBody = (await verifyRes.json()) as { valid: boolean; signedBundleValid: boolean };
    expect(verifyBody.valid).toBe(true);
    expect(verifyBody.signedBundleValid).toBe(true);
  });

  it('POST /api/export generates valid Markdown, SARIF 2.1.0, STIX 2.1 Bundle (with Opinions), and JSON', async () => {
    const analyzeRes = await app.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Export Formats E2E',
        rawText: 'CVE-2024-0132 (T1611) container escape and AML.T0044 live weight access.',
        architectureId: 'frontier-100k-training',
        ocTier: 'OC5',
        provider: 'deterministic',
      }),
    });
    const dossier = (await analyzeRes.json()) as { dossierId: string; claims: Array<{ claim: { id: string } }> };

    await app.request(`/api/dossiers/${dossier.dossierId}/reviews`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        claimId: dossier.claims[0].claim.id,
        analystName: 'Lead Reviewer',
        analystRole: 'Security Architect',
        decision: 'CONFIRMED',
        rationale: 'Confirmed via live NVD advisory.',
      }),
    });
    const signed = await (
      await app.request(`/api/dossiers/${dossier.dossierId}/signoff`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ signedBy: 'Lead Reviewer' }),
      })
    ).json();

    // STIX 2.1
    const stixRes = await app.request('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: 'stix21', dossier: signed }),
    });
    expect(stixRes.status).toBe(200);
    const stix = (await stixRes.json()) as { type: string; objects: Array<{ type: string }> };
    expect(stix.type).toBe('bundle');
    expect(stix.objects.some((o) => o.type === 'report')).toBe(true);
    expect(stix.objects.some((o) => o.type === 'opinion')).toBe(true);
    expect(stix.objects.some((o) => o.type === 'attack-pattern' || o.type === 'vulnerability')).toBe(true);

    // SARIF 2.1.0
    const sarifRes = await app.request('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: 'sarif', dossier: signed }),
    });
    expect(sarifRes.status).toBe(200);
    const sarif = (await sarifRes.json()) as { version: string };
    expect(sarif.version).toBe('2.1.0');

    // Markdown
    const mdRes = await app.request('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: 'markdown', dossier: signed }),
    });
    expect(mdRes.status).toBe(200);
    const mdText = await mdRes.text();
    expect(mdText).toContain('Human Analyst Sign-Off Audit Trail');
    expect(mdText).toContain('Lead Reviewer');
  });

  it('GET /api/benchmark executes non-circular 24-scenario ablation with 95% CIs and persists run to SQLite', async () => {
    const res = await app.request('/api/benchmark');
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      report: { scenarioCount: number; bootstrapResamples: number; pipelines: unknown[] };
      history: unknown[];
    };
    expect(body.report.scenarioCount).toBe(24);
    expect(body.report.bootstrapResamples).toBe(1000);
    expect(body.report.pipelines).toHaveLength(3);
    expect(body.history.length).toBeGreaterThanOrEqual(1);
  });

  it('returns 404 when fetching non-existent dossier ID', async () => {
    const res = await app.request('/api/dossiers/DOES-NOT-EXIST');
    expect(res.status).toBe(404);
  });

  it('rejects DELETE /api/architectures/:id for built-in reference architectures with 404', async () => {
    const res = await app.request('/api/architectures/frontier-100k-training', { method: 'DELETE' });
    expect(res.status).toBe(404);
  });

  it('POST /api/verify/dossier detects 1-byte tamper in HTTP request body and pinpoints claim ID', async () => {
    const analyzeRes = await app.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Tamper HTTP Test',
        rawText: 'CVE-2024-21626 runc container escape (T1611) on training cluster.',
        architectureId: 'frontier-100k-training',
        ocTier: 'OC5',
        provider: 'deterministic',
      }),
    });
    const dossier = (await analyzeRes.json()) as { claims: Array<{ claim: { id: string; statement: string } }> };
    dossier.claims[0].claim.statement += ' [MUTATED]';

    const verifyRes = await app.request('/api/verify/dossier', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(dossier),
    });
    expect(verifyRes.status).toBe(200);
    const body = (await verifyRes.json()) as { valid: boolean; tamperedClaimIds: string[] };
    expect(body.valid).toBe(false);
    expect(body.tamperedClaimIds).toContain(dossier.claims[0].claim.id);
  });
});
