import type * as fs from 'node:fs';
import path from 'node:path';
import { resolveBinary } from '../src/analyzers/binary';

/** `/opt/qualor` or below it, also as `path.join` writes it on Windows. */
const IN_IMAGE = /^(?:[a-z]:)?[\\/]opt[\\/]qualor(?:[\\/]|$)/i;

/**
 * `node:fs` of a machine without the scanner image: `/opt/qualor`, where CI installs the
 * analyzers, does not exist. For a test of what `qualor scan` does when a tool is missing:
 *
 *     vi.mock('node:fs', async (original) =>
 *       (await import('../../test/no-image')).withoutImage(await original()));
 *
 * `on` turns it on for some tests of a file only.
 */
export function withoutImage(actual: typeof fs, on: () => boolean = () => true): typeof fs {
  const hidden = (p: unknown): boolean => typeof p === 'string' && on() && IN_IMAGE.test(p);
  const existsSync: typeof fs.existsSync = (p) => !hidden(p) && actual.existsSync(p);
  const statSync = ((p: fs.PathLike, options?: fs.StatSyncOptions) => {
    if (hidden(p)) throw Object.assign(new Error(`ENOENT: ${String(p)}`), { code: 'ENOENT' });
    return actual.statSync(p, options);
  }) as typeof fs.statSync;
  return { ...actual, existsSync, statSync };
}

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
