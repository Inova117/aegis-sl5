import assert from 'node:assert/strict';
import {
  EXPECTED_THIRD_PARTY_CLAIMS_SHA256,
  runThirdPartyBlindEval,
} from '../src/benchmark/thirdPartyBlindEval.js';

async function main(): Promise<void> {
  const report = await runThirdPartyBlindEval();
  assert.equal(
    report.hashVerified,
    true,
    `Third-party blind benchmark SHA-256 mismatch! Expected ${EXPECTED_THIRD_PARTY_CLAIMS_SHA256}, got ${report.claimsSha256}`,
  );
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}

main().catch((err) => {
  process.stderr.write(`THIRD-PARTY BLIND EVAL FAILED: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
});
