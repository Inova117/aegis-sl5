export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LEVEL_WEIGHT: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

function isSilentInTests(): boolean {
  return Boolean(process.env.VITEST) && process.env.AEGIS_LOG_IN_TESTS !== '1';
}

function activeMinWeight(): number {
  const env = (process.env.AEGIS_LOG_LEVEL ?? 'info').toLowerCase() as LogLevel;
  return LEVEL_WEIGHT[env] ?? LEVEL_WEIGHT.info;
}

function emit(level: LogLevel, scope: string, msg: string, meta?: Record<string, unknown>): void {
  if (isSilentInTests()) return;
  if (level !== 'error' && LEVEL_WEIGHT[level] < activeMinWeight()) return;
  const record = {
    ts: new Date().toISOString(),
    level,
    scope,
    msg,
    ...(meta ?? {}),
  };
  const line = `${JSON.stringify(record)}\n`;
  if (level === 'warn' || level === 'error') {
    process.stderr.write(line);
  } else {
    process.stdout.write(line);
  }
}

export const logger = {
  debug(scope: string, message: string, meta?: Record<string, unknown>): void {
    emit('debug', scope, message, meta);
  },
  info(scope: string, message: string, meta?: Record<string, unknown>): void {
    emit('info', scope, message, meta);
  },
  warn(scope: string, message: string, meta?: Record<string, unknown>): void {
    emit('warn', scope, message, meta);
  },
  error(scope: string, message: string, meta?: Record<string, unknown>): void {
    emit('error', scope, message, meta);
  },
};
