import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type LiveLlmScenarioTrace,
  runEmpiricalBenchmark,
  runLiveByokLlmEvaluation,
} from '../src/benchmark/harness.js';
import { logger } from '../src/shared/logger.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(__dirname, '../data/verified-intel');
const outPath = path.resolve(outDir, 'benchmark-results.json');

type LiveProvider = 'openai' | 'anthropic' | 'gemini' | 'openrouter';

export interface BenchmarkCliArgs {
  providers: LiveProvider[];
  models: string[];
  limit?: number;
}

const VALID_PROVIDERS = new Set<LiveProvider>(['openai', 'anthropic', 'gemini', 'openrouter']);

export function parseBenchmarkCliArgs(argv: string[]): BenchmarkCliArgs {
  const providers: LiveProvider[] = [];
  const models: string[] = [];
  let limit: number | undefined;

  for (let i = 0; i < argv.length; i++) {
    if ((argv[i] === '--provider' || argv[i] === '--providers') && argv[i + 1]) {
      for (const raw of argv[++i].split(',')) {
        const clean = raw.trim().toLowerCase() as LiveProvider;
        if (VALID_PROVIDERS.has(clean) && !providers.includes(clean)) {
          providers.push(clean);
        }
      }
    } else if ((argv[i] === '--model' || argv[i] === '--models') && argv[i + 1]) {
      for (const raw of argv[++i].split(',')) {
        const clean = raw.trim();
        if (clean) models.push(clean);
      }
    } else if (argv[i] === '--limit' && argv[i + 1]) {
      limit = Number(argv[++i]);
    }
  }
  return { providers, models, limit };
}

async function main() {
  const cli = parseBenchmarkCliArgs(process.argv.slice(2));
  logger.info('AEGIS-SL5', 'Executing 24-scenario non-circular empirical ablation (1,000 Bootstrap CI resamples)...');
  const report = runEmpiricalBenchmark({ bootstrapResamples: 1000, bootstrapSeed: 20261206 });

  const allTraces: LiveLlmScenarioTrace[] = [];

  if (cli.providers.length > 0) {
    report.evaluationScope = 'OFFLINE_PLUS_LIVE_BYOK_LLM';

    for (const provider of cli.providers) {
      const modelList =
        provider === 'openrouter' && cli.models.length > 0
          ? cli.models
          : [cli.models.length === 1 ? cli.models[0] : undefined];

      for (const model of modelList) {
        logger.info(
          'AEGIS-SL5',
          `Running Level 4 Live BYOK LLM evaluation via provider=${provider}${model ? ` model=${model}` : ''}...`,
        );
        const live = await runLiveByokLlmEvaluation({
          provider,
          model,
          limit: cli.limit,
        });
        report.pipelines.push(live.rawMetrics, live.aegisMetrics);
        allTraces.push(...live.traces);
      }
    }
  }

  await fs.mkdir(outDir, { recursive: true });
  await fs.writeFile(outPath, JSON.stringify(report, null, 2), 'utf-8');

  if (allTraces.length > 0) {
    const tracesPath = path.resolve(outDir, `llm-traces-${report.runId.toLowerCase()}.json`);
    await fs.writeFile(
      tracesPath,
      JSON.stringify(
        {
          runId: report.runId,
          executedAt: report.executedAt,
          corpusMerkleRoot: report.corpusMerkleRoot,
          traceCount: allTraces.length,
          traces: allTraces,
        },
        null,
        2,
      ),
      'utf-8',
    );
    logger.info('AEGIS-SL5', `Saved reproducible raw LLM traces -> ${tracesPath}`);
  }

  const header = `\nRun ID: ${report.runId} | Scope: ${report.evaluationScope} | Scenarios: ${report.scenarioCount} | Bootstrap: ${report.bootstrapResamples}x | Time: ${report.computeMs}ms\nCorpus Merkle Root: ${report.corpusMerkleRoot}\n`;
  process.stdout.write(header);
  for (const p of report.pipelines) {
    process.stdout.write(
      `  ${p.pipelineId.padEnd(26)} | Cite=${p.citationPrecision}% [${p.citationPrecisionCi95.ciLow}-${p.citationPrecisionCi95.ciHigh}] | F1=${p.techniqueF1}% | HallucRej=${p.hallucinationRejectionRate}% [${p.hallucinationRejectionCi95.ciLow}-${p.hallucinationRejectionCi95.ciHigh}] | FP=${p.falsePositiveRejectionRate}% | Topo=${p.topologicalValidityRate}% | Phys=${p.physicsBoundAccuracy}% | Brier=${p.brierScore} [${p.brierScoreCi95.ciLow}-${p.brierScoreCi95.ciHigh}]\n`,
    );
  }
  logger.info('AEGIS-SL5', `Saved reproducible benchmark artifact -> ${outPath}`);
}

const isDirectRun = process.argv[1]?.includes('run-benchmark');
if (isDirectRun) {
  main().catch((err) => {
    logger.error('AEGIS-SL5', `Benchmark failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
