import type * as fs from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { resolveBinary } from '../src/analyzers/binary';

const image = vi.hoisted(() => ({ hidden: true }));

/** A machine with every tool in /opt/qualor/bin, as in CI's `test` job, whatever this one has. */
vi.mock('node:fs', async (original) => {
  const actual = await original<typeof fs>();
  const statSync = ((p: fs.PathLike, o?: fs.StatSyncOptions) =>
    /[\\/]opt[\\/]qualor[\\/]bin[\\/]/.test(String(p))
      ? { isFile: () => true, mode: 0o755 }
      : actual.statSync(p, o)) as typeof fs.statSync;
  const { withoutImage } = await import('./no-image');
  return withoutImage({ ...actual, statSync }, () => image.hidden);
});

describe('withoutImage', () => {
  it('hides the tools of /opt/qualor/bin from the code under test, and only when it is on', () => {
    const find = () => resolveBinary('gitleaks', { root: '/nowhere', env: { PATH: '' } });
    image.hidden = false;
    expect(find()).toMatch(/gitleaks/);
    image.hidden = true;
    expect(find()).toBeNull();
  });
});
