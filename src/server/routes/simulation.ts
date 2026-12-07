import type { Hono } from 'hono';
import { z } from 'zod';
import { optimizeDefensivePortfolio } from '../../engine/optimizer.js';
import { EXFIL_CHANNELS } from '../../engine/physics.js';
import { runMonteCarloSimulation } from '../../engine/probabilistic.js';
import { runTornadoSensitivity } from '../../engine/sensitivity.js';
import { DEFENSIVE_CONTROLS, OC_PROFILES, getAllArchitectures } from '../../engine/topology.js';
import { parseAndValidateArchitectureSpec } from '../../engine/topologyImport.js';
import { getAegisDatabase } from '../../storage/db.js';

const SimulateSchema = z.object({
  architectureId: z.string().default('frontier-100k-training'),
  ocTier: z.enum(['OC1', 'OC2', 'OC3', 'OC4', 'OC5']).default('OC5'),
  activeControlIds: z.array(z.string()).default([]),
  modelParamsB: z.number().min(1).max(100_000).default(2000),
  precision: z.enum(['FP32', 'FP16', 'FP8', 'INT4']).default('FP8'),
  exfilChannelId: z
    .enum([
      'INFINIBAND_RDMA_EGRESS',
      'CHECKPOINT_CLOUD_MIRROR',
      'HTTPS_COVERT_C2',
      'DNS_TUNNELING',
      'NVLINK_TELEMETRY_SIDECHANNEL',
      'INSIDER_ENCRYPTED_NVME',
      'API_LOGPROB_DISTILLATION',
      'BMC_OOB_MANAGEMENT',
    ])
    .default('CHECKPOINT_CLOUD_MIRROR'),
  trials: z.number().int().min(200).max(25_000).default(5000),
  seed: z.number().int().default(20261205),
});

const OptimizeSchema = z.object({
  architectureId: z.string().default('frontier-100k-training'),
  ocTier: z.enum(['OC1', 'OC2', 'OC3', 'OC4', 'OC5']).default('OC5'),
  maxBudgetUsd: z.number().min(0).max(100_000_000).default(12_000_000),
  maxGpuOverheadPct: z.number().min(0).max(25).default(6.0),
  lockedControlIds: z.array(z.string()).optional(),
});

export function registerSimulationRoutes(app: Hono): void {
  app.get('/api/architectures', (c) => {
    return c.json({
      architectures: getAllArchitectures(),
      controls: DEFENSIVE_CONTROLS,
      ocProfiles: Object.values(OC_PROFILES),
      exfilChannels: Object.values(EXFIL_CHANNELS),
    });
  });

  app.post('/api/architectures/import', async (c) => {
    try {
      const contentType = c.req.header('content-type') ?? '';
      let payload: unknown;
      if (contentType.includes('application/json')) {
        const body = (await c.req.json()) as { spec?: string; architecture?: unknown };
        payload = body.spec !== undefined ? body.spec : body.architecture !== undefined ? body.architecture : body;
      } else {
        payload = await c.req.text();
      }
      const validated = parseAndValidateArchitectureSpec(payload);
      const saved = getAegisDatabase().upsertCustomArchitecture(validated);
      return c.json({ status: 'imported', architecture: saved }, 201);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid datacenter topology specification' }, 400);
    }
  });

  app.delete('/api/architectures/:id', (c) => {
    const id = c.req.param('id');
    const deleted = getAegisDatabase().deleteCustomArchitecture(id);
    if (!deleted) {
      return c.json({ error: `Custom architecture '${id}' not found (built-in architectures cannot be deleted)` }, 404);
    }
    return c.json({ status: 'deleted', id });
  });

  app.post('/api/simulate', async (c) => {
    try {
      const body = await c.req.json();
      const parsed = SimulateSchema.parse(body);
      const result = runMonteCarloSimulation(parsed);
      return c.json(result);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid simulation payload' }, 400);
    }
  });

  app.post('/api/optimize', async (c) => {
    try {
      const body = await c.req.json();
      const parsed = OptimizeSchema.parse(body);
      const result = optimizeDefensivePortfolio(parsed);
      return c.json(result);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid optimization payload' }, 400);
    }
  });

  app.post('/api/sensitivity', async (c) => {
    try {
      const body = await c.req.json();
      const parsed = SimulateSchema.parse(body);
      const report = runTornadoSensitivity({
        architectureId: parsed.architectureId,
        ocTier: parsed.ocTier,
        activeControlIds: parsed.activeControlIds,
        modelParamsB: parsed.modelParamsB,
        precision: parsed.precision,
        exfilChannelId: parsed.exfilChannelId,
        trialsPerScenario: Math.min(10_000, Math.max(500, parsed.trials)),
        seed: parsed.seed,
      });
      return c.json(report);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid sensitivity payload' }, 400);
    }
  });
}
