import path from 'node:path';
import { resolveBinary } from '../src/analyzers/binary';

/** `env` with a `PATH` that has no `tool`, whatever this machine has installed. */
export function withoutTool(
  tool: string,
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string | undefined> {
  const dirs = (env['PATH'] ?? env['Path'] ?? '').split(path.delimiter);
  const PATH = dirs
    .filter((dir) => resolveBinary(tool, { root: '/nowhere', env: { PATH: dir } }) === null)
    .join(path.delimiter);
  const rest = Object.entries(env).filter(([key]) => key.toUpperCase() !== 'PATH');
  return { ...Object.fromEntries(rest), PATH };
}
