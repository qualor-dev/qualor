import { describe, expect, it } from 'vitest';
import { memorySnapshot } from '../../test/review';
import { diffDigest } from '../review/job-context';
import { MaskedFiles } from '../review/masked-files';
import { Masker } from '../review/masker';
import type { SnapshotChange } from '../review/snapshot-reader';
import { newToolPolicy } from '../review/tool-conversation';
import { checkContext } from './context';

const PATCH = ['@@ -1,2 +1,3 @@', ' first', '+second', ' third', ''].join('\n');
const change = (over: Partial<SnapshotChange> & { path: string }): SnapshotChange => ({
  oldPath: null,
  status: 'modified',
  patch: null,
  since: null,
  ...over,
});

async function built(
  changes: SnapshotChange[],
  files: Record<string, string>,
  over: { excludePaths?: string[] } = {},
) {
  const reader = memorySnapshot({ changes, files });
  const masker = new Masker();
  try {
    const masked = new MaskedFiles(reader, { masker });
    const policy = newToolPolicy({ excludePaths: [], masked, masker });
    return await checkContext({
      reader,
      files: masked,
      masker,
      policy,
      excludePaths: over.excludePaths ?? [],
      allowance: 200_000,
      window: 1_000_000,
    });
  } finally {
    await masker.close();
  }
}

describe('checkContext', () => {
  it("the check's context is built for an unchanged and for an empty diff, with the digest and the added lines", async () => {
    const changes = [change({ path: 'src/a.ts', patch: PATCH })];
    const files = { 'src/a.ts': 'first\nsecond\nthird\n' };
    const one = await built(changes, files);
    // The same diff again is no skip: the check has no "unchanged" to be skipped for.
    const again = await built(changes, files);
    expect(one.diffDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(again.diffDigest).toBe(one.diffDigest);
    expect(one.diffDigest).toBe(diffDigest(changes, one.context.reviewed));
    expect(one.context.reviewed.map((c) => c.path)).toEqual(['src/a.ts']);
    expect(one.context.analyzer).toEqual([]);
    expect(one.context.prior).toEqual([]);
    expect([...(one.changedLines('src/a.ts') ?? [])]).toEqual([2]);

    const empty = await built([], {});
    expect(empty.context.reviewed).toEqual([]);
    expect(empty.diffDigest).toBe(diffDigest([], []));
    expect(empty.diffDigest).not.toBe(one.diffDigest);
    expect(empty.changedLines('src/a.ts')).toBeNull();
  });

  it('an added file without a usable patch counts every line, and any other file none', async () => {
    const result = await built(
      [
        change({ path: 'src/new.ts', status: 'added' }),
        change({ path: 'src/old.ts', status: 'modified' }),
        change({ path: 'src/broken.ts', status: 'added', patch: '@@ nonsense' }),
      ],
      { 'src/new.ts': 'a\nb\nc\n', 'src/old.ts': 'a\nb\n', 'src/broken.ts': 'x\ny\n' },
    );
    expect([...(result.changedLines('src/new.ts') ?? [])]).toEqual([1, 2, 3]);
    expect([...(result.changedLines('src/old.ts') ?? [])]).toEqual([]);
    expect([...(result.changedLines('src/broken.ts') ?? [])]).toEqual([1, 2]);
    expect(result.changedLines('src/other.ts')).toBeNull();
  });
});
