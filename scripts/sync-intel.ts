import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syncLiveIntelCorpus } from '../src/intel/sync.js';
import { logger } from '../src/shared/logger.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.resolve(__dirname, '../data/verified-intel/corpus.json');

async function main() {
  logger.info('AEGIS-SL5', 'Synchronizing live upstream authoritative threat intelligence feeds...');
  const started = Date.now();
  const corpus = await syncLiveIntelCorpus(outPath);
  const elapsed = Date.now() - started;

  logger.info('AEGIS-SL5', `Sync complete in ${elapsed}ms -> ${outPath}`);
  logger.info('AEGIS-SL5', `Corpus Merkle Root: ${corpus.corpusMerkleRoot}`);
  for (const m of corpus.manifests) {
    logger.info(
      'AEGIS-SL5',
      `  - ${m.id}: ${m.recordCount} records | sha256=${m.sha256.slice(0, 16)}... | etag=${m.etag ?? 'none'}`,
    );
  }
  logger.info(
    'AEGIS-SL5',
    `  Totals: ATLAS=${corpus.atlasTechniques.length}, ATT&CK=${corpus.attackTechniques.length}, APTs=${corpus.aptGroups.length}, CISA KEV(DC)=${corpus.cisaKevs.length}, AI-DC CVEs=${corpus.aiDcCves.length}`,
  );
}

main().catch((err) => {
  logger.error('AEGIS-SL5', `Failed to sync intel feeds: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
