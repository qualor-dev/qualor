const LEVELS = ['debug', 'info', 'warn', 'error'];

export function readConfig(env) {
  if (!env.DATABASE_URL) {
    throw new Error('DATABASE_URL is not set');
  }
  const port = Number(env.PORT ?? 3000);
  const level = LEVELS.includes(env.LOG_LEVEL) ? env.LOG_LEVEL : 'info';
  return { port, databaseUrl: env.DATABASE_URL, level };
}
