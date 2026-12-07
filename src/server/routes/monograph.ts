import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Context, Hono } from 'hono';

function resolveMonographPath(): string | null {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(process.cwd(), 'submission/AEGIS-SL5-Monograph.html'),
    path.resolve(__dirname, '../../../submission/AEGIS-SL5-Monograph.html'),
    path.resolve(__dirname, '../../submission/AEGIS-SL5-Monograph.html'),
  ];
  return candidates.find((p) => fs.existsSync(p)) ?? null;
}

function serveMonograph(c: Context) {
  const monographPath = resolveMonographPath();
  if (!monographPath) {
    return c.json(
      {
        error: 'Monograph artifact not built yet. Run `pnpm run build:paper-html` to compile submission/AEGIS-SL5-Monograph.html.',
      },
      404,
    );
  }
  const html = fs.readFileSync(monographPath, 'utf-8');
  c.header('Cache-Control', 'public, max-age=60');
  return c.html(html);
}

export function registerMonographRoute(app: Hono): void {
  app.get('/monograph', serveMonograph);
  app.get('/api/monograph', serveMonograph);
}
