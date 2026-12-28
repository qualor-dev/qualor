import { existsSync } from 'node:fs';
import { mkdtemp, readdir, rm, utimes, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { asc, eq, sql } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestDatabase, type TestDatabase } from '../../test/db';
import { malware, startOsvHost, type OsvHost } from '../../test/osv-host';
import { zipOf } from '../../test/zip-writer';
import {
  analyses,
  branchDependencies,
  branches,
  instanceSettings,
  jobs,
  maliciousPackages,
  organizations,
  projects,
} from '../db/schema';
import { parseInternalHosts } from '../scm/url';
import {
  DEFAULT_VULNDB_SETTINGS,
  VULNDB_SETTINGS_KEY,
  type VulndbSettings,
} from '../vulndb/settings';
import { VULNDB_UPDATE_QUEUE } from '../vulndb/state';
import { requestMissingEcosystems } from './request';
import { MALICIOUS_STATE_KEY, readMaliciousState } from './state';
import { loadEcosystemFile, updateMalicious, type MaliciousUpdateDeps } from './update';

const T1 = '2026-12-01T10:00:00.100000Z';
const T2 = '2026-12-02T10:00:00.200000Z';
const T3 = '2026-12-03T10:00:00.300000Z';
const T4 = '2026-12-04T10:00:00.400000Z';
const A = malware('MAL-2026-1', 'bad-a', T1);
const B = malware('MAL-2026-2', 'bad-b', T2);
const C = malware('MAL-2026-3', 'bad-c', T3);
const D = malware('MAL-2026-4', 'bad-d', T3);
const LIST = 'npm/modified_id.csv';
const ZIP = 'npm/all.zip';

let t: TestDatabase;
let osv: OsvHost;
let dir: string;
let now: Date;
let rechecks: unknown[];
let logs: string[];
let target: { branchId: string; analysisId: string };

const mirror = (): VulndbSettings => ({
  ...DEFAULT_VULNDB_SETTINGS,
  source: {
    kind: 'mirror',
    repository: 'mirror.corp.example/trivy-db:2',
    username: null,
    passwordEnc: null,
    kevUrl: null,
    epssUrl: null,
    maliciousUrl: osv.base,
  },
});
const deps = (more: Partial<MaliciousUpdateDeps> = {}): MaliciousUpdateDeps => ({
  db: t.db,
  config: { vulndb: { dir, internalHosts: parseInternalHosts(osv.host) } },
  ...osv.client,
  enqueueRecheck: async (_db, scope) => {
    await Promise.resolve();
    rechecks.push(scope);
  },
  now: () => now,
  logger: {
    info: (_data: unknown, text?: string) => void logs.push(`info ${text}`),
    warn: (_data: unknown, text?: string) => void logs.push(`warn ${text}`),
  } as MaliciousUpdateDeps['logger'],
  ...more,
});
const run = (more: Partial<MaliciousUpdateDeps> = {}, settings = mirror()) =>
  updateMalicious(deps(more), settings);
const stateOf = async (type: 'npm' | 'pypi' = 'npm') => (await readMaliciousState(t.db))[type];
const names = async (): Promise<string[]> =>
  (
    await t.db
      .select({ name: maliciousPackages.name })
      .from(maliciousPackages)
      .orderBy(asc(maliciousPackages.name))
  ).map((r) => r.name);
const uses = async (ecosystem: string): Promise<void> => {
  await t.db.insert(branchDependencies).values({
    ...target,
    path: 'lock',
    ecosystem,
    name: `${ecosystem}-package`,
    version: '1.0.0',
    licenses: [],
  });
};

beforeAll(async () => {
  t = await createTestDatabase();
  osv = await startOsvHost();
  const [org] = await t.db.insert(organizations).values({ key: 'acme', name: 'Acme' }).returning();
  const [project] = await t.db
    .insert(projects)
    .values({ organizationId: org!.id, key: 'shop', name: 'Shop' })
    .returning();
  const [branch] = await t.db
    .insert(branches)
    .values({ projectId: project!.id, kind: 'branch', name: 'main', isMain: true })
    .returning();
  const [analysis] = await t.db
    .insert(analyses)
    .values({ projectId: project!.id, branchId: branch!.id, status: 'queued' })
    .returning();
  target = { branchId: branch!.id, analysisId: analysis!.id };
});
afterAll(async () => {
  await osv.close();
  await t.close();
});
beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'qualor-malicious-'));
  await t.db.delete(maliciousPackages);
  await t.db.delete(branchDependencies);
  await t.db.delete(jobs);
  await t.db.delete(instanceSettings).where(eq(instanceSettings.key, MALICIOUS_STATE_KEY));
  await t.db.delete(instanceSettings).where(eq(instanceSettings.key, VULNDB_SETTINGS_KEY));
  osv.files.clear();
  delete osv.hooks.before;
  osv.asked();
  now = new Date('2026-12-28T06:00:00.000Z');
  rechecks = [];
  logs = [];
});
afterEach(() => rm(dir, { recursive: true, force: true }));

describe('updateMalicious', () => {
  it('asks for nothing while no inventory has a package', async () => {
    await run();
    expect(osv.asked()).toEqual([]);
  });

  it('loads only the ecosystems of the inventories, whatever the package manager is called', async () => {
    osv.put('npm', [A, B]);
    osv.put('PyPI', [malware('MAL-2026-9', 'Bad_Py', T1, { ecosystem: 'PyPI' })]);
    await uses('pnpm');
    await uses('apk');
    await run();
    expect(osv.asked()).toEqual([LIST, ZIP]);
    expect(await names()).toEqual(['bad-a', 'bad-b']);
    expect(await stateOf()).toEqual({
      source: 'mirror',
      cursor: T2,
      etag: expect.stringMatching(/^"/) as string,
      url: osv.base,
      count: 2,
      loadedAt: now.toISOString(),
      lastCheckAt: now.toISOString(),
      lastError: null,
      requestedAt: now.toISOString(),
    });
    expect(await readdir(dir)).toEqual([]);
    await uses('pip');
    await run();
    expect(osv.asked()).toEqual([`${LIST}*`, 'PyPI/modified_id.csv', 'PyPI/all.zip']);
    expect(await names()).toEqual(['bad-a', 'bad-b', 'bad-py']);
    expect(rechecks).toEqual([{ all: true }, { all: true }]);
  });

  it('reads only the records that changed, and nothing while the list is the same', async () => {
    osv.put('npm', [A, B]);
    await uses('npm');
    await run();
    osv.asked();
    rechecks = [];

    now = new Date('2026-12-28T12:00:00.000Z');
    await run();
    expect(osv.asked()).toEqual([`${LIST}*`]);
    expect(await stateOf()).toMatchObject({
      lastCheckAt: now.toISOString(),
      loadedAt: '2026-12-28T06:00:00.000Z',
    });
    expect(rechecks).toEqual([]);

    // B is withdrawn, C is new.
    osv.put('npm', [A, { ...B, modified: T3, withdrawn: T3 }, { ...C, modified: T4 }]);
    await run();
    expect(osv.asked().sort()).toEqual(['npm/MAL-2026-2.json', 'npm/MAL-2026-3.json', `${LIST}*`]);
    expect(await names()).toEqual(['bad-a', 'bad-c']);
    expect(await stateOf()).toMatchObject({ cursor: T4, count: 2, lastError: null });
    expect(rechecks).toEqual([{ all: true }]);

    // A change that says the same as before is no reason for a re-check.
    osv.put('npm', [A, { ...C, modified: '2026-12-05T00:00:00.500000Z' }]);
    await run();
    expect(rechecks).toHaveLength(1);
  });

  it('reads the whole list of changes when the first part does not reach back far enough', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    osv.asked();
    const others = Array.from({ length: 8000 }, (_, i) => `${T4},GHSA-aaaa-bbbb-${i + 1000}`);
    osv.put('npm', [A, B], others);
    await run();
    // A is of the very time of the cursor, so it is read again.
    const records = ['npm/MAL-2026-1.json', 'npm/MAL-2026-2.json'];
    expect(osv.asked().sort()).toEqual([...records, LIST, `${LIST}*`]);
    expect(await names()).toEqual(['bad-a', 'bad-b']);
    expect(await stateOf()).toMatchObject({ cursor: T4 });
  });

  it('loads the file with all records when too many changed', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    osv.asked();
    const many = Array.from({ length: 2001 }, (_, i) => malware(`MAL-2027-${i}`, `m-${i}`, T3));
    osv.putList('npm', [A, ...many]);
    osv.putZip('npm', [A, ...many]);
    await run();
    expect(osv.asked()).toEqual([`${LIST}*`, ZIP]);
    expect(await stateOf()).toMatchObject({ count: 2002, cursor: T3 });
  });

  it('needs no single records: a mirror may hold the two files alone', async () => {
    osv.putList('npm', [A]);
    osv.putZip('npm', [A]);
    await uses('npm');
    await run();
    osv.putList('npm', [B]);
    osv.putZip('npm', [B]);
    osv.asked();
    await run();
    expect(osv.asked()).toEqual([`${LIST}*`, 'npm/MAL-2026-2.json', ZIP]);
    expect(await names()).toEqual(['bad-b']);
    await run();
    expect(osv.asked()).toEqual([`${LIST}*`]);
  });

  it('takes a refusal of a single record for a missing one, as some file stores answer', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    osv.put('npm', [A, B]);
    osv.asked();
    const refusing: MaliciousUpdateDeps['fetchHttpsFile'] = async (url, options) =>
      url.includes('/MAL-')
        ? { code: 'AUTH', message: 'refused' }
        : osv.client.fetchHttpsFile(url, options);
    await run({ fetchHttpsFile: refusing });
    expect(osv.asked()).toEqual([`${LIST}*`, ZIP]);
    expect(await names()).toEqual(['bad-a', 'bad-b']);
    expect(await stateOf()).toMatchObject({ cursor: T2, lastError: null });
  });

  it('misses no change that the list has and the file does not have yet', async () => {
    osv.put('npm', [A, B]);
    osv.putZip('npm', [A]);
    await uses('npm');
    await run();
    expect(await names()).toEqual(['bad-a']);
    expect(await stateOf()).toMatchObject({ cursor: T1, etag: null });
    await run();
    expect(await names()).toEqual(['bad-a', 'bad-b']);
    expect(await stateOf()).toMatchObject({ cursor: T2 });
  });

  it('starts again with the list of another address', async () => {
    osv.put('npm', [A, B]);
    await uses('npm');
    await run();
    osv.asked();
    // The other one does not have B.
    osv.put('npm', [A]);
    await t.db.execute(sql`
      UPDATE instance_settings SET value = jsonb_set(value, '{npm,url}', '"https://other.example"')
       WHERE key = ${MALICIOUS_STATE_KEY}`);
    await run();
    expect(osv.asked()).toEqual([LIST, ZIP]);
    expect(await names()).toEqual(['bad-a']);
    expect(await stateOf()).toMatchObject({ url: osv.base, lastError: null });
  });

  it('forgets nothing when the source goes back to an older list', async () => {
    osv.put('npm', [A, B]);
    await uses('npm');
    await run();
    osv.put('npm', [A]);
    await run();
    expect(await names()).toEqual(['bad-a', 'bad-b']);
    expect(await stateOf()).toMatchObject({ cursor: T2, lastError: null });
  });

  it('refuses a file with many unreadable records, and keeps the rows it has', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    await t.db.delete(instanceSettings).where(eq(instanceSettings.key, MALICIOUS_STATE_KEY));
    const damaged = [1, 2, 3].map((n) => ({ name: `MAL-2026-10${n}.json`, text: '{}' }));
    osv.putZip('npm', [B, C], damaged);
    await run();
    expect(await names()).toEqual(['bad-a']);
    expect(await stateOf()).toMatchObject({
      loadedAt: null,
      lastError: {
        code: 'INVALID_DATA',
        message: '3 of 5 records in the file of npm cannot be read',
      },
    });
    // A single one is left out, and what was known of it stays.
    osv.putZip('npm', [B, C], [{ name: 'MAL-2026-1.json', text: '{}' }]);
    await run();
    expect(await names()).toEqual(['bad-a', 'bad-b', 'bad-c']);
    expect(await stateOf()).toMatchObject({ lastError: null, count: 3 });
    expect(logs).toContain('warn malicious package records could not be read');
  });

  it('reads a record again until its change can be read', async () => {
    osv.put('npm', [A, B]);
    await uses('npm');
    await run();
    const changed = [A, B, C, D].map((r) => ({ ...r, modified: T4 }));
    osv.put('npm', changed);
    // No record at all; and one that a cache in between still has as it was.
    osv.files.set('npm/MAL-2026-1.json', Buffer.from('{}'));
    osv.putRecord('npm', { ...B, withdrawn: T1 });
    await run();
    expect(await names()).toEqual(['bad-a', 'bad-b', 'bad-c', 'bad-d']);
    expect(await stateOf()).toMatchObject({ cursor: T2, etag: null, count: 4, lastError: null });
    expect(logs).toContain('warn malicious package records could not be read');

    osv.putRecord('npm', { ...A, modified: T4, withdrawn: T4 });
    osv.putRecord('npm', { ...B, modified: T4 });
    await run();
    expect(await names()).toEqual(['bad-b', 'bad-c', 'bad-d']);
    expect(await stateOf()).toMatchObject({ cursor: T4, lastError: null });
  });

  it('takes most of the changed records being unreadable for an error', async () => {
    osv.put('npm', [A, B]);
    await uses('npm');
    await run();
    osv.put(
      'npm',
      [A, B, C].map((r) => ({ ...r, modified: T4 })),
    );
    // Another record under this name says nothing about the one that was asked for.
    const other = osv.files.get('npm/MAL-2026-3.json')!;
    osv.files.set('npm/MAL-2026-1.json', other);
    osv.putRecord('npm', B);
    await run();
    // The good one counts all the same.
    expect(await names()).toEqual(['bad-a', 'bad-b', 'bad-c']);
    expect(await stateOf()).toMatchObject({
      cursor: T2,
      lastError: {
        code: 'INVALID_DATA',
        message: '2 of 3 changed records of npm cannot be read, or are older than the list says',
      },
    });
  });

  it('takes an old copy of a record that it does not know yet', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    osv.put('npm', [A, { ...B, modified: T4 }]);
    osv.putRecord('npm', B);
    await run();
    expect(await names()).toEqual(['bad-a', 'bad-b']);
    expect(await stateOf()).toMatchObject({ cursor: T1, lastError: null });
  });

  it('refuses a list from the future, which would hide every change until then', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    osv.put('npm', [A, { ...B, modified: '2099-01-01T00:00:00.500000Z' }]);
    await run();
    expect(await stateOf()).toMatchObject({
      cursor: T1,
      lastError: {
        code: 'INVALID_DATA',
        message: 'npm/modified_id.csv names a change in the future: 2099-01-01T00:00:00.500000Z',
      },
    });
  });

  it('records what is wrong with one ecosystem and goes on with the next', async () => {
    osv.put('PyPI', [malware('MAL-2026-9', 'bad-py', T1, { ecosystem: 'PyPI' })]);
    await uses('npm');
    await uses('pip');
    await run();
    expect(await names()).toEqual(['bad-py']);
    expect((await stateOf()).lastError).toEqual({
      code: 'NOT_FOUND',
      message: `${osv.host} has no file npm/modified_id.csv`,
    });
    osv.files.set(LIST, Buffer.from('<html>Sign in</html>'));
    await run();
    expect((await stateOf()).lastError).toMatchObject({ code: 'INVALID_DATA' });
    osv.putList('npm', [A]);
    osv.files.set(ZIP, Buffer.from('<html>Sign in</html>'));
    await run();
    expect((await stateOf()).lastError).toMatchObject({ code: 'INVALID_ZIP' });
    expect(await readdir(dir)).toEqual([]);
    osv.putZip('npm', [malware('MAL-2026-9', 'bad-py', T1, { ecosystem: 'PyPI' })]);
    await run();
    expect((await stateOf()).lastError).toEqual({
      code: 'INVALID_DATA',
      message: 'The file has no malicious packages of npm',
    });
    osv.putZip('npm', [A]);
    await run();
    expect(await stateOf()).toMatchObject({ lastError: null, count: 1 });
  });

  it('does not take an empty file for the end of all malware', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    osv.putList('npm', [B]);
    osv.putZip('npm', []);
    await run();
    expect(await names()).toEqual(['bad-a']);
    expect((await stateOf()).lastError).toMatchObject({ code: 'INVALID_DATA' });
  });

  it('accepts an ecosystem that has no malware', async () => {
    osv.put('npm', [], [`${T1},GHSA-aaaa-bbbb-cccc`]);
    await uses('npm');
    await run();
    expect(await stateOf()).toMatchObject({ count: 0, cursor: T1, lastError: null });
  });

  it('stops with the server: no rows, no verdict, no file left', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    const stop = new AbortController();
    osv.hooks.before = async (file) => {
      if (file !== ZIP) return;
      stop.abort();
      await new Promise((resolve) => setTimeout(resolve, 50));
    };
    await run({ shutdown: stop.signal });
    expect(await names()).toEqual([]);
    expect(await stateOf()).toMatchObject({ lastCheckAt: null, lastError: null });
    expect(await readdir(dir)).toEqual([]);
    expect(logs).toEqual([]);
  });

  it('removes the files of a run that was killed, and no other', async () => {
    const old = path.join(dir, 'malicious-0123456789ab.zip.part');
    const young = path.join(dir, 'malicious-ba9876543210.zip.part');
    const other = path.join(dir, 'malicious-notes.zip');
    for (const file of [old, young, other]) await writeFile(file, 'x');
    const before = new Date(Date.now() - 2 * 3_600_000);
    await utimes(old, before, before);
    await utimes(other, before, before);
    await run();
    expect([old, young, other].map((file) => existsSync(file))).toEqual([false, true, true]);
  });

  it('remembers which lists the stored inventories need, also when it cannot load them', async () => {
    await uses('npm');
    await run();
    expect(await stateOf()).toMatchObject({
      requestedAt: now.toISOString(),
      lastError: { code: 'NOT_FOUND' },
    });
    await uses('pip');
    await run({}, { ...mirror(), source: { kind: 'upload' } });
    expect((await stateOf('pypi')).requestedAt).toBe(now.toISOString());
    await uses('cargo');
    await run({}, { ...mirror(), maliciousPackages: { enabled: false } });
    expect((await readMaliciousState(t.db)).cargo.requestedAt).toBeNull();
  });

  it('says that the disk is the problem when the file cannot be written', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    const file = path.join(dir, 'file');
    await writeFile(file, 'x');
    await run({ config: { vulndb: { ...deps().config.vulndb, dir: path.join(file, 'sub') } } });
    expect((await stateOf()).lastError).toMatchObject({ code: 'DISK' });
  });

  it('asks for nothing when it is switched off or the administrator uploads the data', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run({}, { ...mirror(), enabled: false });
    await run({}, { ...mirror(), maliciousPackages: { enabled: false } });
    await run({}, { ...mirror(), source: { kind: 'upload' } });
    expect(osv.asked()).toEqual([]);
  });

  it('takes nothing back when a file was loaded while it read the changes', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    await run();
    osv.put('npm', [A, C]);
    osv.hooks.before = async (file) => {
      if (file !== 'npm/MAL-2026-3.json') return;
      const upload = path.join(dir, 'upload.zip');
      osv.putZip('npm', [{ ...B, modified: T1 }]);
      await writeFile(upload, osv.files.get(ZIP)!);
      await loadEcosystemFile(deps(), { type: 'npm', path: upload, source: 'upload' });
    };
    await run();
    expect(await names()).toEqual(['bad-b']);
    expect(await stateOf()).toMatchObject({ source: 'upload', cursor: T1 });
  });
});

describe('a file that is uploaded during a download', () => {
  const uploadDuring = (file: string) => {
    osv.hooks.before = async (asked) => {
      if (asked !== file) return;
      const upload = path.join(dir, 'upload.zip');
      await writeFile(upload, zipOf([{ name: `${B.id}.json`, text: JSON.stringify(B) }]));
      await loadEcosystemFile(deps(), { type: 'npm', path: upload, source: 'upload' });
    };
  };

  it('is not replaced by the download', async () => {
    osv.put('npm', [A]);
    await uses('npm');
    uploadDuring(ZIP);
    await run();
    expect(await names()).toEqual(['bad-b']);
    expect(await stateOf()).toMatchObject({ source: 'upload', count: 1, cursor: T2 });
    expect(rechecks).toHaveLength(1);
  });

  it('is not marked with the error of the download', async () => {
    osv.putList('npm', [A]);
    await uses('npm');
    uploadDuring(ZIP);
    await run();
    expect(await names()).toEqual(['bad-b']);
    expect(await stateOf()).toMatchObject({ source: 'upload', lastError: null });
  });
});

describe('loadEcosystemFile', () => {
  const upload = async (records: Parameters<OsvHost['putZip']>[1]) => {
    osv.putZip('npm', records);
    const file = path.join(dir, 'upload.zip');
    await writeFile(file, osv.files.get(ZIP)!);
    return loadEcosystemFile(deps(), { type: 'npm', path: file, source: 'upload' });
  };

  it('stores an uploaded file, which a download replaces later', async () => {
    expect(await upload([A])).toEqual({ count: 1, changed: 1 });
    expect(await stateOf()).toMatchObject({ source: 'upload', cursor: T1, etag: null, url: null });
    expect(rechecks).toEqual([{ all: true }]);
    osv.put('npm', [A, B]);
    await uses('npm');
    await run();
    expect(osv.asked()).toEqual([LIST, ZIP]);
    expect(await names()).toEqual(['bad-a', 'bad-b']);
    expect(await stateOf()).toMatchObject({ source: 'mirror' });
  });

  it('refuses a file without malicious packages of the ecosystem', async () => {
    const problem = {
      problem: { code: 'INVALID_DATA', message: 'The file has no malicious packages of npm' },
    };
    expect(await upload([])).toEqual(problem);
    expect(await upload([malware('MAL-2026-9', 'x', T1, { ecosystem: 'PyPI' })])).toEqual(problem);
    // The state is the updates' own: whoever uploads sees the answer.
    expect((await stateOf()).lastError).toBeNull();
  });
});

describe('requestMissingEcosystems', () => {
  const request = (...types: ('npm' | 'pypi')[]) =>
    t.db.transaction((tx) => requestMissingEcosystems(tx, new Set(types)));
  const queued = async () =>
    (await t.db.select().from(jobs).where(eq(jobs.queue, VULNDB_UPDATE_QUEUE))).length;
  const settings = (value: Partial<VulndbSettings>) =>
    t.db.insert(instanceSettings).values({ key: VULNDB_SETTINGS_KEY, value });

  it('asks for an update at once, one time for each ecosystem', async () => {
    await request();
    expect(await queued()).toBe(0);
    await request('npm');
    expect(await queued()).toBe(1);
    expect((await stateOf()).requestedAt).not.toBeNull();
    // The next run knows it, also when the inventory is one of a merge request.
    osv.put('npm', [A]);
    await run();
    expect(await names()).toEqual(['bad-a']);
    await t.db.delete(jobs);
    await request('npm');
    expect(await queued()).toBe(0);
    await request('npm', 'pypi');
    expect(await queued()).toBe(1);
  });

  it('remembers what is needed while an administrator uploads the lists', async () => {
    await settings({ source: { kind: 'upload' } });
    await request('npm');
    expect(await queued()).toBe(0);
    expect((await stateOf()).requestedAt).not.toBeNull();
  });

  it.each([{ enabled: false }, { maliciousPackages: { enabled: false } }] as const)(
    'asks for nothing with %j',
    async (value) => {
      await settings(value);
      await request('npm');
      expect(await queued()).toBe(0);
      expect((await stateOf()).requestedAt).toBeNull();
    },
  );
});
