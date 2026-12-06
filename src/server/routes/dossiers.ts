import type { Hono } from 'hono';
import { z } from 'zod';
import { AtomicClaimSchema, runThreatIntelligencePipeline } from '../../llm/pipeline.js';
import type { ThreatDossier } from '../../shared/types.js';
import { getAegisDatabase } from '../../storage/db.js';
import { verifyDossierIntegrity } from '../../verifier/claimVerifier.js';
import { exportAuditMarkdown, exportAuditSarif, exportAuditStix21 } from '../exporter.js';

const AnalyzeSchema = z.object({
  title: z.string().optional(),
  rawText: z.string().min(12),
  architectureId: z.string().default('frontier-100k-training'),
  ocTier: z.enum(['OC1', 'OC2', 'OC3', 'OC4', 'OC5']).default('OC5'),
  provider: z.enum(['deterministic', 'openai', 'anthropic', 'gemini', 'openrouter']).default('deterministic'),
  apiKey: z.string().optional(),
  model: z.string().optional(),
  customClaims: z.array(AtomicClaimSchema).optional(),
  persist: z.boolean().default(true),
});

const ReviewSchema = z.object({
  claimId: z.string().min(1),
  analystName: z.string().min(2).max(80),
  analystRole: z.string().min(2).max(80).default('SL5 Threat Analyst'),
  decision: z.enum(['CONFIRMED', 'DISPUTED', 'NEEDS_ESCALATION']),
  rationale: z.string().min(4).max(1200),
});

const SignoffSchema = z.object({
  signedBy: z.string().min(2).max(100),
});

export function registerDossierRoutes(app: Hono): void {
  app.post('/api/analyze', async (c) => {
    try {
      const body = await c.req.json();
      const parsed = AnalyzeSchema.parse(body);
      const dossier = await runThreatIntelligencePipeline(parsed);
      const persisted = parsed.persist ? getAegisDatabase().saveDossier(dossier) : dossier;
      return c.json(persisted);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Threat analysis failed' }, 400);
    }
  });

  app.get('/api/dossiers', (c) => {
    const limit = Math.min(100, Math.max(1, Number(c.req.query('limit') || 30)));
    return c.json({ dossiers: getAegisDatabase().listDossiers(limit) });
  });

  app.get('/api/dossiers/search', (c) => {
    const q = (c.req.query('q') ?? '').trim();
    const limit = Math.min(50, Math.max(1, Number(c.req.query('limit') || 20)));
    const started = performance.now();
    const hits = q.length > 0 ? getAegisDatabase().searchDossiersFts(q, limit) : [];
    const elapsedMs = Number((performance.now() - started).toFixed(3));
    return c.json({
      query: q,
      engine: 'sqlite-fts5',
      elapsedMs,
      totalHits: hits.length,
      hits,
    });
  });

  app.get('/api/dossiers/:id', (c) => {
    const id = c.req.param('id');
    const dossier = getAegisDatabase().getDossier(id);
    if (!dossier) return c.json({ error: `Dossier '${id}' not found` }, 404);
    return c.json(dossier);
  });

  app.post('/api/dossiers/:id/reviews', async (c) => {
    try {
      const dossierId = c.req.param('id');
      const body = await c.req.json();
      const parsed = ReviewSchema.parse(body);
      const review = getAegisDatabase().addClaimReview({ dossierId, ...parsed });
      const updatedDossier = getAegisDatabase().getDossier(dossierId);
      return c.json({ review, dossier: updatedDossier }, 201);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Failed to record analyst review' }, 400);
    }
  });

  app.post('/api/dossiers/:id/signoff', async (c) => {
    try {
      const dossierId = c.req.param('id');
      const body = await c.req.json();
      const parsed = SignoffSchema.parse(body);
      const signedDossier = getAegisDatabase().finalizeDossierSignoff(dossierId, parsed.signedBy);
      return c.json(signedDossier);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Failed to finalize signed dossier' }, 400);
    }
  });

  app.post('/api/verify/dossier', async (c) => {
    try {
      const raw = (await c.req.json()) as ThreatDossier | { dossier?: ThreatDossier };
      const dossier = 'dossierMerkleRoot' in raw ? raw : raw.dossier;
      if (!dossier || !Array.isArray(dossier.claims)) {
        return c.json({ error: 'Payload must be a valid ThreatDossier JSON or { dossier } bundle.' }, 400);
      }
      const result = verifyDossierIntegrity(dossier);
      return c.json(result);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid dossier payload' }, 400);
    }
  });

  app.post('/api/export', async (c) => {
    try {
      const body = (await c.req.json()) as {
        format: 'markdown' | 'sarif' | 'stix21' | 'json';
        simulation?: Parameters<typeof exportAuditMarkdown>[0]['simulation'];
        dossier?: ThreatDossier;
      };
      if (body.format === 'sarif') {
        if (!body.dossier) return c.json({ error: 'SARIF export requires a verified ThreatDossier.' }, 400);
        return c.json(exportAuditSarif(body.dossier));
      }
      if (body.format === 'stix21') {
        if (!body.dossier) return c.json({ error: 'STIX 2.1 export requires a verified ThreatDossier.' }, 400);
        return c.json(exportAuditStix21(body.dossier));
      }
      if (body.format === 'markdown') {
        const md = exportAuditMarkdown({ simulation: body.simulation, dossier: body.dossier });
        return c.text(md, 200, { 'Content-Type': 'text/markdown; charset=utf-8' });
      }
      return c.json({
        exportedAt: new Date().toISOString(),
        tool: 'AEGIS-SL5 v2.0.0',
        simulation: body.simulation ?? null,
        dossier: body.dossier ?? null,
      });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Export failed' }, 400);
    }
  });
}
