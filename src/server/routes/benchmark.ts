import type { Hono } from 'hono';
import { z } from 'zod';
import { runAdversarialRedTeamFuzzer } from '../../benchmark/adversarialFuzzer.js';
import { runExternalAdvisoryEvaluation } from '../../benchmark/externalEval.js';
import { runEmpiricalBenchmark, runLiveByokLlmEvaluation } from '../../benchmark/harness.js';
import { BENCHMARK_SCENARIOS } from '../../benchmark/scenarios.js';
import { type V10BenchmarkReport, runV10FullBenchmark } from '../../benchmark/v10Benchmark.js';
import { getAegisDatabase } from '../../storage/db.js';

let cachedV10NliReport: V10BenchmarkReport | null = null;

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

  app.get('/api/redteam', async (c) => {
    const current = runAdversarialRedTeamFuzzer('v10.0-compositional-nli');
    const externalEval = runExternalAdvisoryEvaluation();
    const v10Benchmark = cachedV10NliReport ?? (await runV10FullBenchmark({ includeLocalNli: false }));
    return c.json({
      current,
      dynamicAblation: current.dynamicAblation,
      externalEval,
      v10Benchmark,
    });
  });

  app.get('/api/benchmark/v10', async (c) => {
    const includeLocalNli = c.req.query('nli') !== '0';
    if (includeLocalNli && cachedV10NliReport) {
      return c.json(cachedV10NliReport);
    }
    const report = await runV10FullBenchmark({ includeLocalNli });
    if (includeLocalNli) {
      cachedV10NliReport = report;
    }
    return c.json(report);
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
