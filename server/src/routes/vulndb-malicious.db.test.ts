import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq, inArray } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  addMember,
  ADMIN_PASSWORD,
  createUser,
  login,
  organizationId,
  type Session,
  type TestContext,
} from '../../test/app';
import { whileAuditFails } from '../../test/audit-log';
import { testConfig } from '../../test/config';
import { malware, type OsvRecord } from '../../test/osv-host';
import { auditRows, ssoContext } from '../../test/sso';
import { zipOf } from '../../test/zip-writer';
import { instanceSettings, jobs, maliciousPackages } from '../db/schema';
import { MALICIOUS_STATE_KEY, readMaliciousState, updateMaliciousState } from '../malicious/state';
import {
  OFFICIAL_MALICIOUS_URL,
  readVulndbSettings,
  VULNDB_SETTINGS_KEY,
} from '../vulndb/settings';
import { VULNDB_UPDATE_QUEUE } from '../vulndb/state';
import { RECHECK_QUEUE } from '../vulnerabilities/recheck';

describe('malicious packages and the registry check on /system/vulnerability-db (API)', () => {
  const url = '/api/v0/system/vulnerability-db';
  let dir: string;
  let ctx: TestContext;
  let admin: Session;
  let orgAdmin: Session;

  const get = async () =>
    (await ctx.app.inject({ method: 'GET', url, headers: admin.headers })).json();
  const put = (payload: object) =>
    ctx.app.inject({ method: 'PUT', url, headers: admin.headers, payload });
  const zip = (...records: OsvRecord[]) =>
    zipOf(records.map((r) => ({ name: `${r.id}.json`, text: JSON.stringify(r) })));
  const upload = (
    type: string,
    body: Buffer,
    options: { session?: Session; contentType?: string; extra?: object } = {},
  ) =>
    ctx.app.inject({
      method: 'PUT',
      url: `${url}/file/malicious/${type}`,
      headers: {
        ...(options.session ?? admin).headers,
        'content-type': options.contentType ?? 'application/zip',
        ...options.extra,
      },
      payload: body,
    });
  const lastEvent = async (action: string): Promise<unknown> =>
    (await auditRows(ctx)).filter((e) => e.action === action).at(-1)?.details;
  /** The queues that have a job waiting. */
  const queued = async (): Promise<string[]> => {
    const rows = await ctx.db
      .select({ queue: jobs.queue })
      .from(jobs)
      .where(inArray(jobs.queue, [VULNDB_UPDATE_QUEUE, RECHECK_QUEUE]));
    return [...new Set(rows.map((r) => r.queue))].sort();
  };
  const forgetJobs = () =>
    ctx.db.delete(jobs).where(inArray(jobs.queue, [VULNDB_UPDATE_QUEUE, RECHECK_QUEUE]));

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'qualor-malicious-'));
    // Licensed with audit-log, to read the events.
    ctx = await ssoContext({ config: { vulndb: { ...testConfig().vulndb, dir } } });
    admin = await login(ctx, 'admin', ADMIN_PASSWORD);
    const u = await createUser(ctx, { username: 'malicious-org-admin' });
    await addMember(ctx, await organizationId(ctx, 'default'), u.id, 'admin');
    orgAdmin = await login(ctx, u.username, u.password);
  });
  beforeEach(async () => {
    await forgetJobs();
    await ctx.db.delete(maliciousPackages);
    for (const key of [VULNDB_SETTINGS_KEY, MALICIOUS_STATE_KEY]) {
      await ctx.db.delete(instanceSettings).where(eq(instanceSettings.key, key));
    }
  });
  afterAll(async () => {
    await ctx.close();
    await rm(dir, { recursive: true, force: true });
  });

  describe('settings', () => {
    it('answers the defaults: the list on, the registry check off', async () => {
      const { maliciousPackages: list, registryCheck } = await get();
      expect(registryCheck).toEqual({ enabled: false, exclude: [] });
      expect(list).toMatchObject({ enabled: true, officialUrl: OFFICIAL_MALICIOUS_URL });
      const names = list.ecosystems.map((e: { type: string; name: string }) => [e.type, e.name]);
      expect(names).toEqual([
        ['npm', 'npm'],
        ['pypi', 'PyPI'],
        ['gem', 'RubyGems'],
        ['nuget', 'NuGet'],
        ['cargo', 'crates.io'],
        ['golang', 'Go'],
        ['maven', 'Maven'],
        ['composer', 'Packagist'],
      ]);
      expect(list.ecosystems[0]).toEqual({
        type: 'npm',
        name: 'npm',
        status: 'no_data',
        needed: false,
        source: null,
        count: null,
        newestChangeAt: null,
        loadedAt: null,
        lastCheckAt: null,
        lastError: null,
      });
    });

    it('says what is wrong with a list, and how old it is', async () => {
      const at = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();
      const lastError = { code: 'NOT_FOUND', message: 'no file' };
      const set = (change: object) =>
        updateMaliciousState(ctx.db, 'npm', (state) => ({ ...state, ...change }));
      const npm = async () => (await get()).maliciousPackages.ecosystems[0];
      await set({ requestedAt: at(0), lastCheckAt: at(0), lastError });
      expect(await npm()).toMatchObject({ status: 'failed', needed: true, lastError });
      await set({ loadedAt: at(9), lastCheckAt: at(0), lastError: null, cursor: at(1), count: 5 });
      expect(await npm()).toMatchObject({ status: 'up_to_date', count: 5 });
      await set({ lastCheckAt: at(4) });
      expect(await npm()).toMatchObject({ status: 'stale' });
      await put({ maliciousPackages: { enabled: false } });
      expect(await npm()).toMatchObject({ status: 'off', count: 5 });
    });

    it('stores a change, answers it and audits the names of the fields', async () => {
      const res = await put({
        maliciousPackages: { enabled: false },
        registryCheck: { enabled: true, exclude: ['@acme/*', 'com.acme:*', '@acme/*'] },
      });
      expect(res.statusCode, res.body).toBe(200);
      const registryCheck = { enabled: true, exclude: ['@acme/*', 'com.acme:*'] };
      expect(res.json()).toMatchObject({ maliciousPackages: { enabled: false }, registryCheck });
      expect(await readVulndbSettings(ctx.db)).toMatchObject({ registryCheck });
      expect(await lastEvent('vulndb.settings_updated')).toEqual({
        changed: ['maliciousPackages.enabled', 'registryCheck.enabled', 'registryCheck.exclude'],
      });
      // One part at a time; the others stay.
      const off = await put({ registryCheck: { enabled: false } });
      expect(off.json().registryCheck).toEqual({ ...registryCheck, enabled: false });
      expect(await lastEvent('vulndb.settings_updated')).toEqual({
        changed: ['registryCheck.enabled'],
      });
    });

    it.each([
      ['more than 200', Array.from({ length: 201 }, (_, i) => `a${i}`)],
      ['a name over 214 characters', ['a'.repeat(215)]],
      ['an empty one', ['']],
      ['a line break', ['a\nb']],
      ['a space', ['a b']],
    ])('refuses excluded names: %s', async (_what, exclude) => {
      const res = await put({ registryCheck: { exclude } });
      expect(res.statusCode, res.body).toBe(422);
      expect(res.body).toContain('body.registryCheck.exclude');
    });

    it('downloads and re-checks when the list is switched on, and only re-checks when off', async () => {
      await put({ maliciousPackages: { enabled: false } });
      expect(await queued()).toEqual([RECHECK_QUEUE]);
      await forgetJobs();
      await put({ maliciousPackages: { enabled: true } });
      expect(await queued()).toEqual([RECHECK_QUEUE, VULNDB_UPDATE_QUEUE].sort());
      await forgetJobs();
      await put({ maliciousPackages: { enabled: true }, registryCheck: { enabled: true } });
      expect(await queued()).toEqual([]);
      // Nothing is downloaded while the files are uploaded, and nothing re-checked while all is off.
      await put({ source: { kind: 'upload' }, maliciousPackages: { enabled: false } });
      await put({ maliciousPackages: { enabled: true } });
      expect(await queued()).toEqual([RECHECK_QUEUE]);
      await put({ enabled: false });
      await forgetJobs();
      await put({ maliciousPackages: { enabled: false } });
      expect(await queued()).toEqual([]);
    });

    describe('with a mirror', () => {
      const repository = 'registry.corp:5000/mirror/trivy-db:2';
      const mirror = (maliciousUrl: string | null) =>
        put({ source: { kind: 'mirror', repository, maliciousUrl } });

      it('stores the address, audits the field and asks for an update', async () => {
        await put({ source: { kind: 'mirror', repository } });
        expect((await get()).source.maliciousUrl).toBeNull();
        await forgetJobs();
        const res = await mirror('https://mirror.example/osv/');
        expect(res.statusCode, res.body).toBe(200);
        expect(res.json().source.maliciousUrl).toBe('https://mirror.example/osv/');
        expect(await lastEvent('vulndb.settings_updated')).toEqual({
          changed: ['source.maliciousUrl'],
        });
        expect(await queued()).toEqual([VULNDB_UPDATE_QUEUE]);
        expect((await mirror(null)).json().source.maliciousUrl).toBeNull();
      });

      it.each([
        'http://mirror.example/osv',
        'https://u:p@mirror.example/osv',
        'https://mirror.example/osv#a',
        // The paths of the files are appended to it.
        'https://mirror.example/osv?token=a',
      ])('answers 422 for %s', async (address) => {
        const res = await mirror(address);
        expect(res.statusCode, res.body).toBe(422);
        expect(res.body).toContain('body.source.maliciousUrl');
      });
    });
  });

  describe('PUT /system/vulnerability-db/file/malicious/{type}', () => {
    const npm = [
      malware('MAL-2026-1', 'bad', '2026-12-01T00:00:00Z'),
      malware('MAL-2026-2', 'worse', '2026-12-02T00:00:00Z'),
    ];
    const names = async () =>
      (await ctx.db.select().from(maliciousPackages)).map((r) => `${r.purlType} ${r.name}`).sort();

    it('replaces the list of the ecosystem, audits it and asks for a re-check', async () => {
      const python = malware('MAL-2026-3', 'snake', '2026-12-01T00:00:00Z', { ecosystem: 'PyPI' });
      expect((await upload('pypi', zip(python))).statusCode).toBe(200);
      const body = zip(...npm);
      const res = await upload('npm', body);
      expect(res.statusCode, res.body).toBe(200);
      expect(res.json().maliciousPackages.ecosystems[0]).toMatchObject({
        status: 'up_to_date',
        needed: true,
        source: 'upload',
        count: 2,
        newestChangeAt: '2026-12-02T00:00:00Z',
        lastError: null,
      });
      expect(await names()).toEqual(['npm bad', 'npm worse', 'pypi snake']);
      expect(await lastEvent('vulndb.file_uploaded')).toEqual({
        dataset: 'malicious',
        ecosystem: 'npm',
        sizeBytes: body.length,
        builtAt: '2026-12-02T00:00:00Z',
      });
      expect(await queued()).toEqual([RECHECK_QUEUE]);

      const next = await upload('npm', zip(npm[0]!), { contentType: 'application/octet-stream' });
      expect(next.statusCode, next.body).toBe(200);
      expect(await names()).toEqual(['npm bad', 'pypi snake']);
      expect(await readdir(dir)).toEqual([]);
    });

    it('answers 422 for a file that is no list, and keeps the old one', async () => {
      await upload('npm', zip(...npm));
      const other = malware('MAL-2026-3', 'snake', '2026-12-01T00:00:00Z', { ecosystem: 'PyPI' });
      for (const body of [Buffer.from('no zip at all'), zip(), zip(other)]) {
        const res = await upload('npm', body);
        expect(res.statusCode, res.body).toBe(422);
        expect(res.json()).toMatchObject({ code: 'INVALID_DATA', detail: expect.any(String) });
      }
      expect(await names()).toEqual(['npm bad', 'npm worse']);
      expect((await readMaliciousState(ctx.db)).npm).toMatchObject({ count: 2, lastError: null });
      expect(await readdir(dir)).toEqual([]);
    });

    it('answers 413 for a declared length over the limit', async () => {
      const res = await upload('npm', zip(...npm), {
        extra: { 'content-length': String(1024 ** 3 + 1) },
      });
      expect(res.statusCode, res.body).toBe(413);
      expect(res.json().code).toBe('TOO_LARGE');
      expect(await names()).toEqual([]);
    });

    it('stores nothing when the audit fails', async () => {
      const res = await whileAuditFails(ctx, () => upload('npm', zip(...npm)));
      expect(res.statusCode, res.body).toBe(500);
      expect(await names()).toEqual([]);
      expect((await readMaliciousState(ctx.db)).npm.loadedAt).toBeNull();
      expect(await queued()).toEqual([]);
      expect(await readdir(dir)).toEqual([]);
    });

    it('refuses before it reads: another user, an unknown ecosystem, another type', async () => {
      const big = Buffer.alloc(8 * 1024 * 1024, 1);
      expect((await upload('npm', big, { session: orgAdmin })).statusCode).toBe(403);
      for (const type of ['deb', 'constructor', 'NPM']) {
        const unknown = await upload(type, big);
        expect(unknown.statusCode, unknown.body).toBe(404);
        expect(unknown.json().code).toBe('ECOSYSTEM_NOT_FOUND');
      }
      expect((await upload('npm', big, { contentType: 'application/json' })).statusCode).toBe(415);
      const anonymous = await ctx.app.inject({
        method: 'PUT',
        url: `${url}/file/malicious/npm`,
        headers: { 'content-type': 'application/zip' },
        payload: big,
      });
      expect(anonymous.statusCode).toBe(401);
    });
  });
});
