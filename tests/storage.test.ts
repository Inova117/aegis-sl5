import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { runEmpiricalBenchmark } from '../src/benchmark/harness.js';
import { DATACENTER_ARCHITECTURES } from '../src/engine/topology.js';
import { runThreatIntelligencePipeline } from '../src/llm/pipeline.js';
import { AegisDatabase, resetAegisDatabaseForTests } from '../src/storage/db.js';
import { verifyDossierIntegrity } from '../src/verifier/claimVerifier.js';

describe('AEGIS-SL5 SQLite WAL Persistence & Human Analyst Sign-Off Ledger', () => {
  let db: AegisDatabase;

  beforeEach(() => {
    db = resetAegisDatabaseForTests(':memory:');
  });

  it('persists and retrieves ThreatDossiers in SQLite with accurate summary metadata', async () => {
    const dossier = await runThreatIntelligencePipeline({
      title: 'SQLite Persistence Audit',
      rawText: 'Adversary exploits CVE-2024-0132 (T1611) on GPU nodes to read live weights (AML.T0044).',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      provider: 'deterministic',
    });

    db.saveDossier(dossier);
    const loaded = db.getDossier(dossier.dossierId);
    expect(loaded).not.toBeNull();
    expect(loaded!.dossierMerkleRoot).toBe(dossier.dossierMerkleRoot);
    expect(loaded!.signoffStatus).toBe('DRAFT');

    const list = db.listDossiers(10);
    expect(list.some((d) => d.dossierId === dossier.dossierId)).toBe(true);
  });

  it('records cryptographically chained human analyst claim reviews (CONFIRMED/DISPUTED/NEEDS_ESCALATION)', async () => {
    const dossier = await runThreatIntelligencePipeline({
      title: 'Analyst Review Test',
      rawText: 'OpenBMC firmware implant (T1542.001, T1195.003) on bare-metal B200 training pods.',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      provider: 'deterministic',
    });
    db.saveDossier(dossier);

    const rev1 = db.addClaimReview({
      dossierId: dossier.dossierId,
      claimId: dossier.claims[0].claim.id,
      analystName: 'Dr. Elena Vance',
      analystRole: 'SL5 Lead',
      decision: 'CONFIRMED',
      rationale: 'Cross-checked against live MITRE ATT&CK STIX 2.1 and firmware threat model.',
    });
    const rev2 = db.addClaimReview({
      dossierId: dossier.dossierId,
      claimId: dossier.claims[1].claim.id,
      analystName: 'Marcus Chen',
      analystRole: 'Hardware Security Engineer',
      decision: 'NEEDS_ESCALATION',
      rationale: 'Requires physical OEM intake verification before next training run.',
    });

    expect(rev1.reviewSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(rev2.reviewSha256).toMatch(/^[a-f0-9]{64}$/);

    const updated = db.getDossier(dossier.dossierId)!;
    expect(updated.signoffStatus).toBe('IN_REVIEW');
    expect(updated.analystReviews).toHaveLength(2);

    const integrity = verifyDossierIntegrity(updated);
    expect(integrity.valid).toBe(true);
    expect(integrity.reviewChecks).toHaveLength(2);
    expect(integrity.reviewChecks.every((r) => r.intact)).toBe(true);
  });

  it('detects tampering inside a human analyst review rationale or decision', async () => {
    const dossier = await runThreatIntelligencePipeline({
      title: 'Review Tamper Test',
      rawText: 'CVE-2024-27198 TeamCity CI/CD takeover (T1195.002).',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC4',
      provider: 'deterministic',
    });
    db.saveDossier(dossier);
    db.addClaimReview({
      dossierId: dossier.dossierId,
      claimId: dossier.claims[0].claim.id,
      analystName: 'Analyst A',
      analystRole: 'SL5 Reviewer',
      decision: 'DISPUTED',
      rationale: 'Disputed pending HSM telemetry check.',
    });

    const loaded = db.getDossier(dossier.dossierId)!;
    const tampered = structuredClone(loaded);
    tampered.analystReviews![0].decision = 'CONFIRMED';

    const check = verifyDossierIntegrity(tampered);
    expect(check.valid).toBe(false);
    expect(check.reviewChecks[0].intact).toBe(false);
  });

  it('finalizes cryptographically signed dossier bundle and detects forged signedBundleHash', async () => {
    const dossier = await runThreatIntelligencePipeline({
      title: 'Final Signoff Test',
      rawText: 'Coerced insider NVMe weight copy in 2 hours (T1052.001, AML.T0025, RAND-SL5).',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      provider: 'deterministic',
    });
    db.saveDossier(dossier);
    db.addClaimReview({
      dossierId: dossier.dossierId,
      claimId: dossier.claims[0].claim.id,
      analystName: 'CISO Review Board',
      analystRole: 'CISO',
      decision: 'CONFIRMED',
      rationale: 'Verified physical custody gap; approved HSM sharding + two-person rule.',
    });

    const signed = db.finalizeDossierSignoff(dossier.dossierId, 'CISO Review Board');
    expect(signed.signoffStatus).toBe('SIGNED_OFF');
    expect(signed.signedBundleHash).toMatch(/^[a-f0-9]{64}$/);

    const validCheck = verifyDossierIntegrity(signed);
    expect(validCheck.valid).toBe(true);
    expect(validCheck.signedBundleValid).toBe(true);

    const forged = structuredClone(signed);
    forged.signedBy = 'Impersonated Signer';
    const forgedCheck = verifyDossierIntegrity(forged);
    expect(forgedCheck.valid).toBe(false);
    expect(forgedCheck.signedBundleValid).toBe(false);
  });

  it('invalidates prior final sign-off automatically when a new analyst review is appended', async () => {
    const dossier = await runThreatIntelligencePipeline({
      title: 'Re-Review Invalidation Test',
      rawText: 'CVE-2024-3400 PAN-OS gateway compromise (T1190, T1133).',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC5',
      provider: 'deterministic',
    });
    db.saveDossier(dossier);
    const signed = db.finalizeDossierSignoff(dossier.dossierId, 'Lead Analyst');
    expect(signed.signoffStatus).toBe('SIGNED_OFF');

    db.addClaimReview({
      dossierId: dossier.dossierId,
      claimId: dossier.claims[0].claim.id,
      analystName: 'Second Reviewer',
      analystRole: 'Red Team',
      decision: 'DISPUTED',
      rationale: 'Found additional firewall segmentation mitigating edge.',
    });

    const after = db.getDossier(dossier.dossierId)!;
    expect(after.signoffStatus).toBe('IN_REVIEW');
    expect(after.signedBundleHash).toBeUndefined();
  });

  it('rejects reviews referencing non-existent dossierId or unknown claimId', async () => {
    expect(() =>
      db.addClaimReview({
        dossierId: 'NO-SUCH-DOSSIER',
        claimId: 'CLM-01',
        analystName: 'A',
        analystRole: 'B',
        decision: 'CONFIRMED',
        rationale: 'test rationale',
      }),
    ).toThrow(/not found/i);

    const dossier = await runThreatIntelligencePipeline({
      title: 'Claim Check',
      rawText: 'CVE-2023-48022 ShadowRay Ray Jobs API takeover (T1190).',
      architectureId: 'frontier-100k-training',
      ocTier: 'OC4',
      provider: 'deterministic',
    });
    db.saveDossier(dossier);

    expect(() =>
      db.addClaimReview({
        dossierId: dossier.dossierId,
        claimId: 'NON-EXISTENT-CLAIM',
        analystName: 'A',
        analystRole: 'B',
        decision: 'CONFIRMED',
        rationale: 'test rationale',
      }),
    ).toThrow(/not found/i);
  });

  it('persists, lists, updates, and deletes custom datacenter architectures', () => {
    const custom = {
      ...structuredClone(DATACENTER_ARCHITECTURES[2]),
      id: 'custom-test-pod',
      name: 'Custom Test Pod',
    };
    db.upsertCustomArchitecture(custom);
    expect(db.listCustomArchitectures().map((a) => a.id)).toContain('custom-test-pod');
    expect(db.getCustomArchitecture('custom-test-pod')?.isCustom).toBe(true);
    expect(db.deleteCustomArchitecture('custom-test-pod')).toBe(true);
    expect(db.getCustomArchitecture('custom-test-pod')).toBeNull();
  });

  it('persists and retrieves empirical benchmark runs', () => {
    const report = runEmpiricalBenchmark({ bootstrapResamples: 200, bootstrapSeed: 123 });
    db.saveBenchmarkRun(report);
    const runs = db.listBenchmarkRuns(10);
    expect(runs.length).toBeGreaterThanOrEqual(1);
    expect(runs[0].runId).toBe(report.runId);
    expect(runs[0].scenarioCount).toBe(24);
  });

  it('persists dossiers and reviews durably across on-disk SQLite WAL close & reopen', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-wal-test-'));
    const dbFile = path.join(tmpDir, 'test.sqlite');
    try {
      const db1 = new AegisDatabase(dbFile);
      const dossier = await runThreatIntelligencePipeline({
        title: 'WAL Durability Check',
        rawText: 'CVE-2025-23266 NVIDIAScape escape (T1611) targeting H100 hosts.',
        architectureId: 'frontier-100k-training',
        ocTier: 'OC5',
        provider: 'deterministic',
      });
      db1.saveDossier(dossier);
      db1.addClaimReview({
        dossierId: dossier.dossierId,
        claimId: dossier.claims[0].claim.id,
        analystName: 'Durability Auditor',
        analystRole: 'SL5 Auditor',
        decision: 'CONFIRMED',
        rationale: 'Persisted across WAL checkpoint.',
      });
      db1.finalizeDossierSignoff(dossier.dossierId, 'Durability Auditor');
      db1.close();

      const db2 = new AegisDatabase(dbFile);
      const reloaded = db2.getDossier(dossier.dossierId);
      expect(reloaded).not.toBeNull();
      expect(reloaded!.signoffStatus).toBe('SIGNED_OFF');
      expect(reloaded!.analystReviews).toHaveLength(1);
      expect(verifyDossierIntegrity(reloaded!).valid).toBe(true);
      db2.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
