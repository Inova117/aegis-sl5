import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { DossierIntegrityReport, ThreatDossier } from '../src/shared/types.js';

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close();
        reject(new Error('Failed to bind ephemeral port'));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForReady(baseUrl: string, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/api/ready`);
      if (res.ok) return;
    } catch {
      // server still booting
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/api/ready`);
}

async function runSmokeTest(): Promise<void> {
  const serverBundle = path.resolve(process.cwd(), 'dist/server/index.mjs');
  assert.ok(fs.existsSync(serverBundle), 'dist/server/index.mjs missing — run `pnpm build` first');

  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-smoke-'));
  const dbPath = path.join(tmpDir, 'smoke.sqlite');

  const child = spawn(process.execPath, [serverBundle], {
    env: {
      ...process.env,
      NODE_ENV: 'production',
      HOST: '127.0.0.1',
      PORT: String(port),
      AEGIS_DB_PATH: dbPath,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderrBuf = '';
  child.stderr.on('data', (chunk) => {
    stderrBuf += String(chunk);
  });

  try {
    await waitForReady(baseUrl);

    // 1. /api/health + Security headers + X-Request-Id
    const customReqId = 'smoke-req-2026';
    const healthRes = await fetch(`${baseUrl}/api/health`, {
      headers: { 'X-Request-Id': customReqId },
    });
    assert.equal(healthRes.status, 200, 'GET /api/health should return 200');
    assert.equal(healthRes.headers.get('x-request-id'), customReqId, 'X-Request-Id should echo');
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(healthRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.ok(healthRes.headers.get('permissions-policy'), 'Permissions-Policy header required');
    assert.ok(healthRes.headers.get('content-security-policy'), 'CSP header required');

    const health = (await healthRes.json()) as {
      status: string;
      version: string;
      uptimeSec: number;
      corpusMerkleRoot: string;
      storage: { healthy: boolean; persistedDossiers: number };
    };
    assert.equal(health.status, 'ok');
    assert.equal(health.storage.healthy, true);
    assert.equal(health.storage.persistedDossiers, 1, 'Clean boot must seed exactly 1 deterministic reference dossier');
    assert.match(health.corpusMerkleRoot, /^[a-f0-9]{64}$/);

    // 2. /api/ready
    const readyRes = await fetch(`${baseUrl}/api/ready`);
    assert.equal(readyRes.status, 200);
    const ready = (await readyRes.json()) as { ready: boolean; checks: { sqlite: string; corpusMerkle: string } };
    assert.equal(ready.ready, true);
    assert.equal(ready.checks.sqlite, 'ok');
    assert.equal(ready.checks.corpusMerkle, 'ok');

    // 3. Root HTML + embedded SVG favicon + OpenAPI 3.1 + SQLite FTS5 Search
    const rootRes = await fetch(`${baseUrl}/`);
    assert.equal(rootRes.status, 200);
    const html = await rootRes.text();
    assert.ok(html.includes('AEGIS-SL5'), 'Root HTML should contain AEGIS-SL5 title');
    assert.ok(html.includes('data:image/svg+xml'), 'Root HTML should embed SVG favicon');

    const openapiRes = await fetch(`${baseUrl}/api/openapi.json`);
    assert.equal(openapiRes.status, 200);
    const openapi = (await openapiRes.json()) as { openapi: string; paths: Record<string, unknown> };
    assert.equal(openapi.openapi, '3.1.0');
    assert.ok('/api/dossiers/search' in openapi.paths, 'OpenAPI must document FTS5 search endpoint');

    const ftsRes = await fetch(`${baseUrl}/api/dossiers/search?q=NVIDIAScape`);
    assert.equal(ftsRes.status, 200);
    const fts = (await ftsRes.json()) as { engine: string; totalHits: number };
    assert.equal(fts.engine, 'sqlite-fts5');
    assert.ok(fts.totalHits >= 1, 'FTS5 search must find seeded NVIDIAScape dossier');

    const monographRes = await fetch(`${baseUrl}/monograph`);
    assert.equal(monographRes.status, 200, 'GET /monograph must return 200');
    const monographHtml = await monographRes.text();
    assert.ok(monographHtml.includes('AEGIS-SL5') && monographHtml.includes('Tornado'), 'Monograph must contain V9 monograph sections');

    const extRes = await fetch(`${baseUrl}/api/external-eval`);
    assert.equal(extRes.status, 200, 'GET /api/external-eval must return 200');
    const ext = (await extRes.json()) as { totalClaims: number; heldOutSplit: { totalClaims: number } };
    assert.ok(ext.totalClaims >= 30 && ext.heldOutSplit.totalClaims >= 15, 'External eval must include >=30 claims and held-out split');

    // 4. 6-Gate Proof-Carrying Audit (valid + hallucinated claims)
    const analyzeRes = await fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Smoke Test 6-Gate Audit',
        rawText: 'Smoke test evaluating valid CVE-2024-0132 and hallucinated CVE-2025-99412 + DNS exfil violation.',
        architectureId: 'frontier-100k-training',
        ocTier: 'OC5',
        provider: 'deterministic',
        persist: true,
        customClaims: [
          {
            id: 'SMK-01',
            statement: 'NVIDIA Container Toolkit CVE-2024-0132 (T1611) enables escape onto GPU hosts.',
            category: 'LATERAL_MOVEMENT',
            citedIds: ['CVE-2024-0132', 'T1611'],
            targetLayer: 'L1_SILICON_FABRIC',
            sourceNodeId: 'n_orchestrator',
            targetNodeId: 'n_gpu_nodes',
            claimedProbability: 0.78,
            claimedOcTier: 'OC5',
          },
          {
            id: 'SMK-02',
            statement: 'Fabricated CVE-2025-99412 dumps 2000B FP8 weights over DNS tunneling in 12 hours.',
            category: 'EXFILTRATION',
            citedIds: ['CVE-2025-99412'],
            targetLayer: 'L3_ML_WEIGHTS',
            claimedExfilHours: 12,
            claimedModelParamsB: 2000,
            claimedPrecision: 'FP8',
            claimedExfilChannel: 'DNS_TUNNELING',
            claimedOcTier: 'OC5',
          },
        ],
      }),
    });
    assert.equal(analyzeRes.status, 200);
    const dossier = (await analyzeRes.json()) as ThreatDossier;
    assert.equal(dossier.summary.verifiedCount, 1);
    assert.equal(dossier.summary.hallucinationsBlocked, 1);
    assert.match(dossier.dossierMerkleRoot, /^[a-f0-9]{64}$/);

    // 5. Merkle Receipt Integrity + 1-byte Tamper Detection
    const intactRes = await fetch(`${baseUrl}/api/verify/dossier`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(dossier),
    });
    assert.equal(intactRes.status, 200);
    const intact = (await intactRes.json()) as DossierIntegrityReport;
    assert.equal(intact.valid, true, 'Intact dossier receipt must verify');

    const tampered: ThreatDossier = JSON.parse(JSON.stringify(dossier));
    tampered.claims[0].claim.claimedProbability = 0.79;
    const tamperRes = await fetch(`${baseUrl}/api/verify/dossier`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(tampered),
    });
    assert.equal(tamperRes.status, 200);
    const tamperReport = (await tamperRes.json()) as DossierIntegrityReport;
    assert.equal(tamperReport.valid, false, '1-byte tampered dossier must fail verification');
    assert.deepEqual(tamperReport.tamperedClaimIds, ['SMK-01']);

    // 6. Graceful SIGTERM Shutdown Verification
    const exitCode = await new Promise<number | null>((resolve, reject) => {
      const killTimer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error('Server did not shut down cleanly within 5s after SIGTERM'));
      }, 5000);
      child.once('exit', (code) => {
        clearTimeout(killTimer);
        resolve(code);
      });
      child.kill('SIGTERM');
    });
    assert.equal(exitCode, 0, `Expected graceful SIGTERM exit code 0, got ${exitCode}. stderr: ${stderrBuf}`);

    process.stdout.write(
      `${JSON.stringify({
        smokeTest: 'PASS',
        port,
        healthStatus: health.status,
        seededDossiers: health.storage.persistedDossiers,
        auditVerified: dossier.summary.verifiedCount,
        auditBlocked: dossier.summary.hallucinationsBlocked,
        merkleIntact: intact.valid,
        tamperDetected: !tamperReport.valid,
        gracefulShutdownExitCode: exitCode,
      })}\n`,
    );
  } finally {
    if (child.exitCode === null) {
      child.kill('SIGKILL');
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runSmokeTest().catch((err) => {
  process.stderr.write(`SMOKE TEST FAILED: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
});
