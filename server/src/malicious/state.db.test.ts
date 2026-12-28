import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { instanceSettings } from '../db/schema';
import { MALICIOUS_STATE_KEY, readMaliciousState, updateMaliciousState } from './state';

const EMPTY = {
  source: null,
  cursor: null,
  etag: null,
  url: null,
  count: null,
  loadedAt: null,
  lastCheckAt: null,
  lastError: null,
  requestedAt: null,
};

describe('the state of the malicious package lists', () => {
  let t: TestDatabase;
  beforeAll(async () => {
    t = await createTestDatabase();
  });
  afterAll(() => t.close());

  it('has an empty state for every ecosystem before the first load', async () => {
    const state = await readMaliciousState(t.db);
    expect(Object.keys(state).sort()).toEqual(
      ['cargo', 'composer', 'gem', 'golang', 'maven', 'npm', 'nuget', 'pypi'].sort(),
    );
    expect(state.npm).toEqual(EMPTY);
  });

  it('changes one ecosystem at a time, also when two do it together', async () => {
    await Promise.all([
      updateMaliciousState(t.db, 'npm', (s) => ({ ...s, count: 3 })),
      updateMaliciousState(t.db, 'pypi', (s) => ({ ...s, cursor: '2026-12-28T00:00:00Z' })),
    ]);
    const state = await readMaliciousState(t.db);
    expect([state.npm.count, state.pypi.cursor]).toEqual([3, '2026-12-28T00:00:00Z']);
  });

  it('reads around a damaged entry', async () => {
    await t.db
      .update(instanceSettings)
      .set({ value: { npm: { count: 'many', cursor: 'x' }, pypi: 7, gem: { count: 5 } } })
      .where(eq(instanceSettings.key, MALICIOUS_STATE_KEY));
    const state = await readMaliciousState(t.db);
    expect(state.npm).toEqual({ ...EMPTY, cursor: 'x' });
    expect(state.pypi).toEqual(EMPTY);
    expect(state.gem.count).toBe(5);
  });
});
