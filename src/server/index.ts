import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { logger } from '../shared/logger.js';
import { closeAegisDatabase } from '../storage/db.js';
import { ensureReferenceDossierSeeded } from '../storage/seed.js';
import { requestLoggerMiddleware } from './middleware/requestLogger.js';
import { securityHeadersMiddleware } from './middleware/security.js';
import { registerBenchmarkRoutes } from './routes/benchmark.js';
import { registerDossierRoutes } from './routes/dossiers.js';
import { registerHealthRoutes } from './routes/health.js';
import { registerIntelRoutes } from './routes/intel.js';
import { registerMonographRoute } from './routes/monograph.js';
import { registerOpenApiRoute } from './routes/openapi.js';
import { registerSimulationRoutes } from './routes/simulation.js';

export function createApp() {
  const app = new Hono();

  app.use('*', securityHeadersMiddleware);
  app.use('*', requestLoggerMiddleware);
  app.use('/api/*', cors());

  registerHealthRoutes(app);
  registerOpenApiRoute(app);
  registerMonographRoute(app);
  registerSimulationRoutes(app);
  registerIntelRoutes(app);
  registerDossierRoutes(app);
  registerBenchmarkRoutes(app);

  // Serve built client assets when dist/client exists
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const clientDistCandidates = [
    path.resolve(process.cwd(), 'dist/client'),
    path.resolve(__dirname, '../../dist/client'),
    path.resolve(__dirname, '../client'),
  ];
  const clientDist = clientDistCandidates.find((p) => fs.existsSync(path.join(p, 'index.html')));

  if (clientDist) {
    const relDist = path.relative(process.cwd(), clientDist);
    app.use('/assets/*', serveStatic({ root: relDist }));
    app.get('*', (c) => {
      const html = fs.readFileSync(path.join(clientDist, 'index.html'), 'utf-8');
      return c.html(html);
    });
  }

  return app;
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith('src/server/index.ts') ||
    process.argv[1].endsWith('dist/server/index.mjs') ||
    process.argv[1].includes('server/index'));

if (isDirectRun) {
  const port = Number(process.env.PORT || 3085);
  const host = process.env.HOST || '127.0.0.1';
  ensureReferenceDossierSeeded();
  const app = createApp();

  const server = serve({ fetch: app.fetch, port, hostname: host }, () => {
    logger.info('AEGIS-SL5', 'HTTP server listening', { host, port, env: process.env.NODE_ENV ?? 'development' });
  });

  let shuttingDown = false;
  const gracefulShutdown = (signal: NodeJS.Signals) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info('AEGIS-SL5', 'Graceful shutdown initiated', { signal });

    const forceTimer = setTimeout(() => {
      logger.error('AEGIS-SL5', 'Graceful shutdown timed out; forcing exit');
      try {
        closeAegisDatabase();
      } catch {
        // ignore
      }
      process.exit(1);
    }, 8000);
    forceTimer.unref();

    server.close(() => {
      try {
        closeAegisDatabase();
        logger.info('AEGIS-SL5', 'HTTP server and SQLite WAL closed cleanly', { signal });
      } catch (err) {
        logger.error('AEGIS-SL5', 'Error closing SQLite database', {
          error: err instanceof Error ? err.message : String(err),
        });
      } finally {
        clearTimeout(forceTimer);
        process.exit(0);
      }
    });
  };

  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
}
