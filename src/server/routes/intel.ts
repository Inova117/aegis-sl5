import type { Hono } from 'hono';
import { getIntelCorpusStore } from '../../intel/corpus.js';

export function registerIntelRoutes(app: Hono): void {
  app.get('/api/intel/corpus', (c) => {
    const store = getIntelCorpusStore();
    const corpus = store.getCorpus();
    const q = (c.req.query('q') ?? '').trim();
    const source = c.req.query('source') ?? 'all';

    if (q.length > 0) {
      const allowedSources =
        source === 'all'
          ? undefined
          : ([source] as Array<'mitre-atlas' | 'mitre-attack' | 'cisa-kev' | 'ai-dc-cves' | 'rand-sl5'>);
      const hits = store.searchBM25(q, { limit: 40, sources: allowedSources });
      return c.json({
        generatedAt: corpus.generatedAt,
        corpusMerkleRoot: corpus.corpusMerkleRoot,
        manifests: corpus.manifests,
        searchMode: true,
        query: q,
        hits,
      });
    }

    return c.json({
      generatedAt: corpus.generatedAt,
      corpusMerkleRoot: corpus.corpusMerkleRoot,
      manifests: corpus.manifests,
      searchMode: false,
      atlasTechniques: corpus.atlasTechniques,
      attackTechniques: corpus.attackTechniques,
      aptGroups: corpus.aptGroups,
      cisaKevs: corpus.cisaKevs,
      aiDcCves: corpus.aiDcCves,
    });
  });

  app.post('/api/intel/sync', async (c) => {
    try {
      const store = getIntelCorpusStore();
      const diff = await store.refreshLive();
      return c.json({
        status: 'synced',
        previousRoot: diff.previousRoot,
        newRoot: diff.newRoot,
        changed: diff.changed,
        generatedAt: diff.corpus.generatedAt,
        manifests: diff.corpus.manifests,
      });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : 'Upstream threat intelligence sync failed' },
        502,
      );
    }
  });
}
