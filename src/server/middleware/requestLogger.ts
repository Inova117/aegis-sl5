import crypto from 'node:crypto';
import type { MiddlewareHandler } from 'hono';
import { logger } from '../../shared/logger.js';

export const requestLoggerMiddleware: MiddlewareHandler = async (c, next) => {
  const incomingId = c.req.header('x-request-id')?.trim();
  const requestId =
    incomingId && /^[a-zA-Z0-9._-]{4,64}$/.test(incomingId)
      ? incomingId
      : crypto.randomUUID();

  c.header('X-Request-Id', requestId);
  const started = performance.now();
  await next();
  const durationMs = Number((performance.now() - started).toFixed(2));

  logger.info('HTTP', `${c.req.method} ${c.req.path}`, {
    requestId,
    method: c.req.method,
    path: c.req.path,
    status: c.res.status,
    durationMs,
  });
};
