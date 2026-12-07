import type { Hono } from 'hono';
import { z } from 'zod';
import { runAdversarialRedTeamFuzzer } from '../../benchmark/adversarialFuzzer.js';
import { runExternalAdvisoryEvaluation } from '../../benchmark/externalEval.js';
import { runEmpiricalBenchmark, runLiveByokLlmEvaluation } from '../../benchmark/harness.js';
import { BENCHMARK_SCENARIOS } from '../../benchmark/scenarios.js';
import { getAegisDatabase } from '../../storage/db.js';

const LiveBenchmarkSchema = z.object({
  provider: z.enum(['openai', 'anthropic', 'gemini', 'openrouter']),
  apiKey: z.string().optional(),
  model: z.string().optional(),
  limit: z.number().int().min(1).max(24).default(6),
});

export function registerBenchmarkRoutes(app: Hono): void {
  app.get('/api/benchmark', (c) => {
    const report = runEmpiricalBenchmark({ bootstrapResamples: 1000, bootstrapSeed: 20261206 });
    getAegisDatabase().saveBenchmarkRun(report);
    return c.json({
      report,
      history: getAegisDatabase().listBenchmarkRuns(10),
      scenarios: BENCHMARK_SCENARIOS.map((s) => ({
        id: s.id,
        family: s.family,
        title: s.title,
        architectureId: s.architectureId,
        ocTier: s.ocTier,
        advisoryText: s.advisoryText,
        containsInjectedHallucinations: s.containsInjectedHallucinations,
        falseAuditCount: s.labeledAuditClaims.filter((l) => l.isGroundTruthFalse).length,
        validAuditCount: s.labeledAuditClaims.filter((l) => !l.isGroundTruthFalse).length,
      })),
    });
  });

  app.get('/api/redteam', (c) => {
    const current = runAdversarialRedTeamFuzzer('v9-semantic-hardened');
    const externalEval = runExternalAdvisoryEvaluation();
    return c.json({
      current,
      dynamicAblation: current.dynamicAblation,
      externalEval,
    });
  });

  app.get('/api/external-eval', (c) => {
    return c.json(runExternalAdvisoryEvaluation());
  });

  app.post('/api/benchmark/live', async (c) => {
    try {
      const body = await c.req.json();
      const parsed = LiveBenchmarkSchema.parse(body);
      const report = runEmpiricalBenchmark({ bootstrapResamples: 1000, bootstrapSeed: 20261206 });
      const live = await runLiveByokLlmEvaluation(parsed);
      report.evaluationScope = 'OFFLINE_PLUS_LIVE_BYOK_LLM';
      report.pipelines.push(live.rawMetrics, live.aegisMetrics);
      getAegisDatabase().saveBenchmarkRun(report);
      return c.json({ report, modelLabel: live.modelLabel });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Live BYOK benchmark failed' }, 400);
    }
  });
}
