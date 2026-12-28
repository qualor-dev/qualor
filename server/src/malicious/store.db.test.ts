import { asc, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { budgetMs } from '../../test/perf';
import { maliciousPackages } from '../db/schema';
import type { MalwareType } from './ecosystems';
import type { MalwareRecord } from './osv';
import { applyChanges, findMalicious, packageKey, replaceEcosystem } from './store';

const WHOLE = { introduced: '0', fixed: null, lastAffected: null };
const record = (id: string, name: string, more: Partial<MalwareRecord> = {}): MalwareRecord => ({
  id,
  type: 'npm',
  name,
  affected: { versions: [], ranges: [WHOLE] },
  publishedAt: '2026-01-02T03:04:05.000Z',
  ...more,
});
async function* stream(...records: MalwareRecord[]) {
  for (const one of records) {
    await Promise.resolve();
    yield one;
  }
}

describe('the store of malicious packages', () => {
  let t: TestDatabase;
  beforeAll(async () => {
    t = await createTestDatabase();
  });
  afterAll(() => t.close());
  beforeEach(() => t.db.delete(maliciousPackages));

  const rows = async () =>
    (
      await t.db
        .select()
        .from(maliciousPackages)
        .orderBy(asc(maliciousPackages.name), asc(maliciousPackages.malwareId))
    ).map((r) => `${r.purlType} ${r.name} ${r.malwareId}`);
  const replace = (type: MalwareType, ...records: MalwareRecord[]) =>
    t.db.transaction((tx) => replaceEcosystem(tx, type, stream(...records)));
  const change = (changes: Parameters<typeof applyChanges>[2]) =>
    t.db.transaction((tx) => applyChanges(tx, 'npm', changes));

  it('replaces one ecosystem and leaves the others', async () => {
    await replace('pypi', record('MAL-2026-1', 'a', { type: 'pypi' }));
    expect(await replace('npm', record('MAL-2026-2', 'b'), record('MAL-2026-3', 'c'))).toEqual({
      count: 2,
      changed: 2,
    });
    expect(
      await replace(
        'npm',
        record('MAL-2026-3', 'c'),
        record('MAL-2026-4', 'c', { affected: { versions: ['1'], ranges: [] } }),
      ),
    ).toEqual({ count: 2, changed: 2 }); // one gone, one new
    expect(await rows()).toEqual(['pypi a MAL-2026-1', 'npm c MAL-2026-3', 'npm c MAL-2026-4']);
  });

  it('says that nothing changed when nothing did', async () => {
    const one = record('MAL-2026-2', 'b', { affected: { versions: ['1', '2'], ranges: [WHOLE] } });
    await replace('npm', one);
    expect(await replace('npm', one)).toEqual({ count: 1, changed: 0 });
    expect(await change([{ id: one.id, records: [one] }])).toBe(0);
    // The same record twice in one file counts once.
    expect(await replace('npm', one, one)).toEqual({ count: 1, changed: 0 });
  });

  it('keeps what it had when the new list breaks off', async () => {
    await replace('npm', record('MAL-2026-2', 'b'));
    async function* broken() {
      yield* stream(...Array.from({ length: 6000 }, (_, i) => record(`MAL-2026-${i}`, `p${i}`)));
      throw new Error('cut');
    }
    await expect(t.db.transaction((tx) => replaceEcosystem(tx, 'npm', broken()))).rejects.toThrow(
      'cut',
    );
    expect(await rows()).toEqual(['npm b MAL-2026-2']);
  });

  it('applies changed, new and withdrawn records', async () => {
    await replace('npm', record('MAL-2026-1', 'a'), record('MAL-2026-2', 'b'));
    const versions = { versions: ['1.0.0'], ranges: [] };
    const changed = await change([
      { id: 'MAL-2026-1', records: [record('MAL-2026-1', 'a', { affected: versions })] },
      { id: 'MAL-2026-2', records: [] },
      { id: 'MAL-2026-3', records: [record('MAL-2026-3', 'c')] },
      { id: 'MAL-2026-9', records: [] },
    ]);
    expect(changed).toBe(3);
    expect(await rows()).toEqual(['npm a MAL-2026-1', 'npm c MAL-2026-3']);
    // A record that names another package now.
    expect(await change([{ id: 'MAL-2026-3', records: [record('MAL-2026-3', 'd')] }])).toBe(2);
    expect(await rows()).toEqual(['npm a MAL-2026-1', 'npm d MAL-2026-3']);
  });

  it('finds the records of a package, by its normalised name and its version', async () => {
    await replace('npm', record('MAL-2026-5', 'evil'), record('MAL-2026-1', 'evil'));
    const bounded = { versions: ['2.0.0'], ranges: [{ ...WHOLE, fixed: '1.0.3' }] };
    await replace('pypi', record('MAL-2026-7', 'foo-bar', { type: 'pypi', affected: bounded }));
    const packages = [
      { type: 'npm', name: 'evil', version: '1.0.0' },
      { type: 'npm', name: 'Evil', version: '1.0.0' },
      { type: 'pypi', name: 'evil', version: '1.0.0' },
      { type: 'pypi', name: 'Foo_Bar', version: '1.0.2' },
      { type: 'pypi', name: 'foo.bar', version: '1.0.3' },
      { type: 'pypi', name: 'foo.bar', version: '2.0' },
    ] as const;
    const found = await findMalicious(t.db, packages);
    expect(packages.map((p) => found.get(packageKey(p))?.map((m) => m.id))).toEqual([
      ['MAL-2026-1', 'MAL-2026-5'],
      undefined,
      undefined,
      ['MAL-2026-7'],
      undefined,
      ['MAL-2026-7'],
    ]);
    expect(found.get(packageKey(packages[3]))?.[0]?.publishedAt).toBe('2026-01-02T03:04:05.000Z');
    expect(await findMalicious(t.db, [])).toEqual(new Map());
  });

  it('looks up a large inventory in a large list at once', async () => {
    await t.db.execute(sql`
      INSERT INTO malicious_packages (purl_type, name, malware_id, ranges)
      SELECT 'npm', 'bad-' || i, 'MAL-2026-' || i, ${JSON.stringify([WHOLE])}::jsonb
        FROM generate_series(1, 200000) AS i`);
    const packages = Array.from({ length: 50_000 }, (_, i) => ({
      type: 'npm' as const,
      name: i % 1000 === 0 ? `bad-${i + 1}` : `good-${i}`,
      version: '1.0.0',
    }));
    const started = performance.now();
    expect((await findMalicious(t.db, packages)).size).toBe(50);
    expect(performance.now() - started).toBeLessThan(budgetMs(5000));
  });
});
