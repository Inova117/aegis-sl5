import fs from 'node:fs';
import path from 'node:path';
import type { ThreatDossier } from '../src/shared/types.js';
import { verifyDossierIntegrity } from '../src/verifier/claimVerifier.js';

function main() {
  const fileArg = process.argv[2];
  if (!fileArg) {
    process.stderr.write('Usage: pnpm verify:receipt <path-to-exported-dossier.json>\n');
    process.exit(2);
  }

  const fullPath = path.resolve(process.cwd(), fileArg);
  if (!fs.existsSync(fullPath)) {
    process.stderr.write(`[AEGIS-SL5] Receipt file not found: ${fullPath}\n`);
    process.exit(2);
  }

  const raw = JSON.parse(fs.readFileSync(fullPath, 'utf-8')) as ThreatDossier | { dossier?: ThreatDossier };
  const dossier: ThreatDossier | undefined = 'dossierMerkleRoot' in raw ? raw : raw.dossier;

  if (!dossier || !Array.isArray(dossier.claims)) {
    process.stderr.write('[AEGIS-SL5] Invalid ThreatDossier JSON structure.\n');
    process.exit(2);
  }

  const report = verifyDossierIntegrity(dossier);
  const lines = [
    '',
    '[AEGIS-SL5] Independent Cryptographic Receipt Verification',
    `  File:               ${fullPath}`,
    `  Dossier ID:         ${report.dossierId}`,
    `  Claimed Root:       ${report.claimedMerkleRoot}`,
    `  Recomputed Root:    ${report.recomputedMerkleRoot}`,
    `  Root Match:         ${report.merkleRootMatches ? 'PASS' : 'FAIL'}`,
  ];
  if (report.signedBundleValid !== null) {
    lines.push(`  Signed Bundle Hash: ${report.signedBundleValid ? 'PASS' : 'FAIL'}`);
  }
  lines.push('');

  for (const lc of report.leafChecks) {
    const status = lc.intact ? 'PASS' : 'TAMPERED';
    lines.push(
      `  [${status}] ${lc.claimId} | leafMatch=${lc.leafHashMatches} | merkleProof=${lc.merkleProofValid} | claimed=${lc.claimedLeafHash.slice(0, 14)}… recomputed=${lc.recomputedLeafHash.slice(0, 14)}…`,
    );
  }

  if (report.reviewChecks.length > 0) {
    lines.push('', '  Human Analyst Review Chain:');
    for (const rc of report.reviewChecks) {
      lines.push(
        `  [${rc.intact ? 'PASS' : 'TAMPERED'}] ${rc.reviewId} (${rc.claimId}) by ${rc.analystName} [${rc.decision}] sha=${rc.recomputedReviewSha256.slice(0, 14)}…`,
      );
    }
  }

  process.stdout.write(`${lines.join('\n')}\n`);

  if (report.valid) {
    process.stdout.write('\nVERDICT: CRYPTOGRAPHICALLY INTACT (0 tampered claims/reviews).\n\n');
    process.exit(0);
  } else {
    process.stderr.write(
      `\nVERDICT: TAMPERING DETECTED! Compromised claim leaf(s): ${report.tamperedClaimIds.join(', ') || 'Root/Review mismatch'}.\n\n`,
    );
    process.exit(1);
  }
}

main();
