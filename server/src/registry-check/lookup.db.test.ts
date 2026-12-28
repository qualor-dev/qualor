import type { DependencyEntry } from '@qualor/shared';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { startDepsDevHost, type DepsDevHost } from '../../test/deps-dev-host';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { engine, reportWith } from '../../test/reports';
import { instanceSettings, packagePublications } from '../db/schema';
import { LONG_AGO } from './client';
import { factKey, lookUpPackages, type LookupDeps } from './lookup';

const NOW = new Date('2026-12-28T12:00:00Z');
const OLD = '2020-01-01T00:00:00Z';

describe('lookUpPackages', () => {
  let t: TestDatabase;
  let host: DepsDevHost;
  let logs: unknown[][];

  const dep = (name: string, more: Partial<DependencyEntry> = {}): DependencyEntry => ({
    ecosystem: 'npm',
    path: 'package-lock.json',
    name,
    version: '1.0.0',
    licenses: [],
    direct: true,
    ...more,
  });
  const settings = async (registryCheck: { enabled: boolean; exclude: string[] }) => {
    await t.db.delete(instanceSettings);
    await t.db.insert(instanceSettings).values({ key: 'vulndb', value: { registryCheck } });
  };
  const lookUp = (dependencies: DependencyEntry[], more: Partial<LookupDeps> = {}) => {
    const log = (...args: unknown[]) => logs.push(args);
    return lookUpPackages(
      {
        db: t.db,
        client: host.client,
        now: () => NOW,
        logger: { debug: log, info: log, warn: log },
        ...more,
      },
      reportWith({ dependencies, engines: [engine('trivy-licenses')], findings: [] }),
    );
  };
  const answers = async (...args: Parameters<typeof lookUp>) => {
    const facts = await lookUp(...args);
    if (!facts.enabled) return facts;
    return { missing: facts.missing, byKey: Object.fromEntries(facts.byKey) };
  };

  beforeAll(async () => {
    t = await createTestDatabase();
    host = await startDepsDevHost();
  });
  beforeEach(async () => {
    logs = [];
    host.packages.clear();
    host.asked();
    // What the lookup asks for itself before it believes that a package does not exist.
    for (const known of ['npm react', 'pypi requests', 'maven junit:junit']) {
      host.packages.set(known, [OLD]);
    }
    await t.db.delete(packagePublications);
    await settings({ enabled: true, exclude: [] });
  });
  afterAll(async () => {
    await host.close();
    await t.close();
  });

  it('asks nothing while it is switched off, which it is by default', async () => {
    await t.db.delete(instanceSettings);
    expect(await lookUp([dep('left-pad')])).toEqual({ enabled: false });
    await settings({ enabled: false, exclude: [] });
    expect(await lookUp([dep('left-pad')])).toEqual({ enabled: false });
    expect(host.asked()).toEqual([]);
  });

  it('asks once for each name of a direct dependency in a registry it knows', async () => {
    host.packages.set('npm left-pad', [OLD]);
    host.packages.set('pypi flask-login', ['2026-12-20T00:00:00Z']);
    const got = await answers([
      dep('left-pad'),
      dep('left-pad', { version: '2.0.0', path: 'web/pnpm-lock.yaml', ecosystem: 'pnpm' }),
      dep('deep', { direct: false }),
      dep('unmarked', { direct: undefined }),
      dep('github.com/acme/private', { ecosystem: 'gomod' }),
      dep('openssl', { ecosystem: 'deb' }),
      // A requirements file marks nothing: its names are written by hand.
      dep('Flask_Login', { ecosystem: 'pip', direct: undefined }),
    ]);
    expect(host.asked()).toEqual(['npm left-pad', 'pypi flask-login']);
    expect(got).toEqual({
      missing: 0,
      byKey: {
        [factKey('npm', 'left-pad')]: new Date(OLD),
        [factKey('pypi', 'flask-login')]: new Date('2026-12-20T00:00:00Z'),
      },
    });
  });

  it('never sends an excluded name, nor logs any name', async () => {
    await settings({ enabled: true, exclude: ['@acme/*', 'Billing_*'] });
    const got = await answers([
      dep('@acme/ui'),
      dep('billing.core', { ecosystem: 'pip' }),
      dep('made-up'),
    ]);
    expect(host.asked()).toEqual(['npm made-up', 'npm react']);
    expect(got).toEqual({ missing: 0, byKey: { [factKey('npm', 'made-up')]: 'not_found' } });
    expect(JSON.stringify(logs)).not.toMatch(/acme|billing|made-up/);
    expect(JSON.stringify(await t.db.select().from(packagePublications))).not.toMatch(
      /acme|billing/i,
    );
  });

  it('keeps a date for good, and asks for an unknown name again after a day', async () => {
    host.packages.set('npm left-pad', [OLD]);
    const both = [dep('left-pad'), dep('made-up')];
    const first = await answers(both);
    host.asked();
    expect(await answers(both)).toEqual(first);
    expect(host.asked()).toEqual([]);
    const later = (hours: number) => ({ now: () => new Date(NOW.getTime() + hours * 3_600_000) });
    await lookUp(both, later(23));
    expect(host.asked()).toEqual([]);
    host.packages.set('npm made-up', ['2026-12-29T00:00:00Z']);
    const got = await answers(both, later(25));
    expect(host.asked()).toEqual(['npm made-up']);
    expect(got).toMatchObject({
      byKey: { [factKey('npm', 'made-up')]: new Date('2026-12-29T00:00:00Z') },
    });
  });

  it('asks again after a day about a package that did not say since when it exists', async () => {
    host.packages.set('npm undated', [null]);
    const one = [dep('undated')];
    const known = (first: Date) => ({ missing: 0, byKey: { [factKey('npm', 'undated')]: first } });
    expect(await answers(one)).toEqual(known(LONG_AGO));
    host.packages.set('npm undated', ['2026-12-27T00:00:00Z']);
    host.asked();
    const later = (hours: number) => ({ now: () => new Date(NOW.getTime() + hours * 3_600_000) });
    expect(await answers(one, later(23))).toEqual(known(LONG_AGO));
    expect(host.asked()).toEqual([]);
    expect(await answers(one, later(25))).toEqual(known(new Date('2026-12-27T00:00:00Z')));
    // Now it is known for good.
    host.asked();
    expect(await answers(one, later(99))).toEqual(known(new Date('2026-12-27T00:00:00Z')));
    expect(host.asked()).toEqual([]);
  });

  it('believes the newest answer about a package without a date', async () => {
    host.packages.set('npm undated', [null]);
    await answers([dep('undated')]);
    host.packages.delete('npm undated');
    const later = (hours: number) => ({ now: () => new Date(NOW.getTime() + hours * 3_600_000) });
    const gone = { missing: 0, byKey: { [factKey('npm', 'undated')]: 'not_found' } };
    expect(await answers([dep('undated')], later(25))).toEqual(gone);
    expect(await answers([dep('undated')], later(26))).toEqual(gone);
  });

  it('does not believe that a package is unknown when a well-known one is unknown too', async () => {
    host.packages.delete('npm react');
    expect(await answers([dep('made-up'), dep('left-pad')])).toEqual({ missing: 2, byKey: {} });
    expect(await t.db.select().from(packagePublications)).toEqual([]);
  });

  it('counts a name that the API does not take, in every analysis, and waits for no answer', async () => {
    host.packages.set('npm odd', { status: 400 });
    for (let i = 0; i < 2; i += 1) {
      const got = await lookUp([dep('odd')]);
      expect(got).toEqual({
        enabled: true,
        at: NOW,
        byKey: new Map(),
        missing: 0,
        refused: ['odd'],
      });
      expect(host.asked()).toEqual(['npm odd', 'npm react']);
    }
    expect(await t.db.select().from(packagePublications)).toEqual([]);
    // When it takes no name at all, it is not the API that answers.
    host.packages.set('npm react', { status: 400 });
    host.packages.set('npm other', { status: 400 });
    expect(await answers([dep('other')])).toEqual({ missing: 1, byKey: {} });
  });

  it('counts what was not answered, and keeps the answers it has', async () => {
    host.packages.set('npm left-pad', [OLD]);
    host.packages.set('npm busy', { status: 503 });
    host.packages.set('npm slow', 'silent');
    const got = await answers([dep('left-pad'), dep('busy'), dep('slow')], { totalMs: 300 });
    expect(got).toEqual({ missing: 2, byKey: { [factKey('npm', 'left-pad')]: new Date(OLD) } });
  });

  it('asks for at most so many names in one analysis', async () => {
    for (const name of ['a1', 'a2', 'a3']) host.packages.set(`npm ${name}`, [OLD]);
    const got = await answers([dep('a1'), dep('a2'), dep('a3')], { maxNames: 2 });
    expect(got).toMatchObject({ missing: 1 });
    expect(host.asked()).toHaveLength(2);
    // The next analysis goes on from there.
    expect(await answers([dep('a1'), dep('a2'), dep('a3')], { maxNames: 2 })).toMatchObject({
      missing: 0,
    });
  });

  it('never fails: a database error is an answer that is missing', async () => {
    const db = {
      select: () => {
        throw new Error('gone');
      },
    } as unknown as LookupDeps['db'];
    expect(await lookUp([dep('left-pad')], { db })).toEqual({
      enabled: true,
      at: NOW,
      missing: null,
      refused: [],
      byKey: new Map(),
    });
  });
});
