import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { testConfig } from '../../../test/config';
import { createTestDatabase, type TestDatabase } from '../../../test/db';
import { instanceSettings, jobs } from '../../db/schema';
import { ALERTS_QUEUE } from '../../vulnerabilities/alerts/jobs';
import type { fetchHttpsFile, HttpsFile, HttpsFileOptions, OciProblem } from '../oci';
import {
  DEFAULT_VULNDB_SETTINGS,
  OFFICIAL_EPSS_URL,
  OFFICIAL_KEV_URL,
  type VulndbSettings,
} from '../settings';
import { readVulndbState, updateVulndbState, VULNDB_STATE_KEY } from '../state';
import { PRIORITY_FILE_MAX_BYTES } from './parse';
import {
  PRIORITY_STATE_KEY,
  readPriorityState,
  updatePriorityState,
  type PriorityDatasetState,
} from './state';
import type * as State from './state';
import type * as Store from './store';
import { checkPriorityDatasets, storePriorityFile, type PriorityUpdateDeps } from './update';

/**
 * While `pause.ms` is set, the first replaceEpss call waits that long after it wrote its rows and
 * before it returns: the window in which a second store used to slip in between a store's rows and
 * its state.
 */
const pause = vi.hoisted(() => ({ ms: 0, calls: 0 }));
vi.mock('./store', async (importOriginal) => {
  const actual = await importOriginal<typeof Store>();
  return {
    ...actual,
    replaceEpss: async (...args: Parameters<typeof actual.replaceEpss>) => {
      const replaced = await actual.replaceEpss(...args);
      if (pause.ms > 0 && pause.calls++ === 0) {
        await new Promise((resolve) => setTimeout(resolve, pause.ms));
      }
      return replaced;
    },
  };
});

/** While `failOnce.kev` is set, the next updatePriorityState of KEV throws. */
const failOnce = vi.hoisted(() => ({ kev: false }));
vi.mock('./state', async (importOriginal) => {
  const actual = await importOriginal<typeof State>();
  return {
    ...actual,
    updatePriorityState: async (...args: Parameters<typeof actual.updatePriorityState>) => {
      if (failOnce.kev && args[1] === 'kev') {
        failOnce.kev = false;
        throw new Error('state write failed');
      }
      return actual.updatePriorityState(...args);
    },
  };
});

const A = 'CVE-2024-0001';
const B = 'CVE-2024-0002';
const C = 'CVE-2024-0003';
const KEV_RELEASED = '2026-10-30T14:22:10.123Z';
const EPSS_DATE = '2026-10-31T00:00:00Z';
const MIRROR_EPSS = 'https://mirror.corp.example/epss/current.csv.gz';
const OTHER_EPSS = 'https://files.corp.example/epss.csv.gz';
const UPDATE_FAILED = { code: 'UPDATE_FAILED', message: 'The update failed. See the server log' };

const digestOf = (bytes: Buffer): string =>
  `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

function kevFile(ids: string[], released = KEV_RELEASED): Buffer {
  return Buffer.from(
    JSON.stringify({
      catalogVersion: '2026.10.30',
      dateReleased: released,
      vulnerabilities: ids.map((cveID) => ({
        cveID,
        dateAdded: '2026-02-03',
        knownRansomwareCampaignUse: 'Unknown',
      })),
    }),
  );
}

function epssFile(ids: string[], scoreDate = EPSS_DATE): Buffer {
  const rows = ids.map((id) => `${id},0.5,0.75`).join('\n');
  return gzipSync(
    Buffer.from(
      `#model_version:v2025.03.14,score_date:${scoreDate}\ncve,epss,percentile\n${rows}\n`,
    ),
  );
}

const file = (body: Buffer, etag: string | null = null, lastModified: string | null = null) =>
  ({ kind: 'file', body, etag, lastModified }) as const;

type Answer = HttpsFile | OciProblem | (() => Promise<HttpsFile | OciProblem>);

/** A file server: one answer per URL, and the requests it was sent. */
function fakeFiles(answers: Record<string, Answer>) {
  const calls: { url: string; options: HttpsFileOptions }[] = [];
  const fetch: typeof fetchHttpsFile = async (url, options) => {
    calls.push({ url, options });
    const answer = answers[url];
    if (answer === undefined) return { code: 'NOT_FOUND', message: 'no such file' };
    return typeof answer === 'function' ? answer() : answer;
  };
  return { calls, fetch, answers };
}

let t: TestDatabase;
let now: Date;
const internalHosts = new Set(['mirror.corp.example']);
const deps = (fetch: typeof fetchHttpsFile, more: Partial<PriorityUpdateDeps> = {}) =>
  ({
    db: t.db,
    config: { ...testConfig(), vulndb: { internalHosts } },
    fetchHttpsFile: fetch,
    now: () => now,
    logger: { info: () => undefined, warn: () => undefined },
    ...more,
  }) satisfies PriorityUpdateDeps;
const mirror = (epssUrl: string | null, kevUrl: string | null = null): VulndbSettings => ({
  ...DEFAULT_VULNDB_SETTINGS,
  source: {
    kind: 'mirror',
    repository: 'mirror.corp.example/trivy-db:2',
    username: null,
    passwordEnc: null,
    kevUrl,
    epssUrl,
    maliciousUrl: null,
  },
});
const kevIds = async (): Promise<string[]> =>
  (
    await t.db.execute<{ id: string }>(
      sql`SELECT vulnerability_id AS id FROM vulnerability_kev ORDER BY 1`,
    )
  ).rows.map((r) => r.id);
const epssIds = async (): Promise<string[]> =>
  (
    await t.db.execute<{ id: string }>(
      sql`SELECT vulnerability_id AS id FROM vulnerability_epss ORDER BY 1`,
    )
  ).rows.map((r) => r.id);
const listedAt = async (id: string): Promise<string | undefined> =>
  (
    await t.db.execute<{ at: string }>(
      sql`SELECT listed_at::text AS at FROM vulnerability_kev WHERE vulnerability_id = ${id}`,
    )
  ).rows[0]?.at;

beforeAll(async () => {
  t = await createTestDatabase();
});
afterAll(async () => {
  await t.close();
});
beforeEach(async () => {
  await t.db.execute(sql`DELETE FROM vulnerability_kev`);
  await t.db.execute(sql`DELETE FROM vulnerability_epss`);
  await t.db.delete(instanceSettings).where(eq(instanceSettings.key, PRIORITY_STATE_KEY));
  await t.db.delete(instanceSettings).where(eq(instanceSettings.key, VULNDB_STATE_KEY));
  now = new Date('2026-10-31T06:00:00.000Z');
});

describe('checkPriorityDatasets', () => {
  it('fetches KEV, then EPSS, from the official URLs and stores both with their state', async () => {
    const kev = kevFile([A, B]);
    const epss = epssFile([A, B, C]);
    const files = fakeFiles({
      [OFFICIAL_KEV_URL]: file(kev, '"kev-1"', 'Thu, 30 Oct 2026 14:30:00 GMT'),
      [OFFICIAL_EPSS_URL]: file(epss),
    });
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);

    expect(files.calls.map((c) => c.url)).toEqual([OFFICIAL_KEV_URL, OFFICIAL_EPSS_URL]);
    for (const { options } of files.calls) {
      expect(options).toMatchObject({ internalHosts, maxBytes: PRIORITY_FILE_MAX_BYTES });
      expect(options.etag ?? null).toBeNull();
      expect(options.lastModified ?? null).toBeNull();
    }
    expect(await kevIds()).toEqual([A, B]);
    expect(await epssIds()).toEqual([A, B, C]);
    const state = await readPriorityState(t.db);
    const at = now.toISOString();
    expect(state.kev).toEqual({
      source: 'official',
      dataDate: KEV_RELEASED,
      storedAt: at,
      refreshedAt: at,
      lastCheckAt: at,
      sizeBytes: kev.length,
      count: 2,
      digest: digestOf(kev),
      etag: '"kev-1"',
      lastModified: 'Thu, 30 Oct 2026 14:30:00 GMT',
      url: OFFICIAL_KEV_URL,
      lastError: null,
      staleNotifiedDigest: null,
    } satisfies PriorityDatasetState);
    expect(state.epss).toEqual({
      source: 'official',
      dataDate: new Date(EPSS_DATE).toISOString(),
      storedAt: at,
      refreshedAt: at,
      lastCheckAt: at,
      sizeBytes: epss.length,
      count: 3,
      digest: digestOf(epss),
      etag: null,
      lastModified: null,
      url: OFFICIAL_EPSS_URL,
      lastError: null,
      staleNotifiedDigest: null,
    } satisfies PriorityDatasetState);
  });

  it('sends the stored validators; a 304 moves the check times only', async () => {
    const files = fakeFiles({
      [OFFICIAL_KEV_URL]: file(kevFile([A, B]), '"kev-1"', 'Thu, 30 Oct 2026 14:30:00 GMT'),
      [OFFICIAL_EPSS_URL]: file(epssFile([A]), '"epss-1"'),
    });
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);
    const first = now.toISOString();
    await t.db.execute(sql`UPDATE vulnerability_kev SET listed_at = '2020-01-01T00:00:00Z'`);
    await updatePriorityState(t.db, 'kev', (s) => ({
      ...s,
      lastError: { code: 'UNREACHABLE', message: 'old' },
    }));

    now = new Date(now.getTime() + 3_600_000);
    files.answers[OFFICIAL_KEV_URL] = { kind: 'not_modified' };
    files.answers[OFFICIAL_EPSS_URL] = { kind: 'not_modified' };
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);

    expect(files.calls[2]?.options).toMatchObject({
      etag: '"kev-1"',
      lastModified: 'Thu, 30 Oct 2026 14:30:00 GMT',
    });
    expect(files.calls[3]?.options).toMatchObject({ etag: '"epss-1"' });
    const state = await readPriorityState(t.db);
    for (const s of [state.kev, state.epss]) {
      expect(s).toMatchObject({
        storedAt: first,
        refreshedAt: now.toISOString(),
        lastCheckAt: now.toISOString(),
        lastError: null,
      });
    }
    expect(state.kev.etag).toBe('"kev-1"');
    expect(await listedAt(A)).toMatch(/^2020-01-01/);
  });

  it('rewrites nothing when the same bytes come back without validators', async () => {
    const kev = kevFile([A, B]);
    const epss = epssFile([A, B]);
    const files = fakeFiles({ [OFFICIAL_KEV_URL]: file(kev), [OFFICIAL_EPSS_URL]: file(epss) });
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);
    const first = now.toISOString();
    await t.db.execute(sql`UPDATE vulnerability_kev SET listed_at = '2020-01-01T00:00:00Z'`);
    // Rows removed by hand come back only if the tables are written again.
    await t.db.execute(sql`DELETE FROM vulnerability_kev WHERE vulnerability_id = ${B}`);
    await t.db.execute(sql`DELETE FROM vulnerability_epss WHERE vulnerability_id = ${B}`);

    now = new Date(now.getTime() + 3_600_000);
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);

    expect(await kevIds()).toEqual([A]);
    expect(await epssIds()).toEqual([A]);
    expect(await listedAt(A)).toMatch(/^2020-01-01/);
    const state = await readPriorityState(t.db);
    for (const s of [state.kev, state.epss]) {
      expect(s).toMatchObject({
        storedAt: first,
        refreshedAt: now.toISOString(),
        lastCheckAt: now.toISOString(),
        lastError: null,
      });
    }
  });

  it("takes EPSS from the mirror's URL and KEV from the official one", async () => {
    const files = fakeFiles({
      [OFFICIAL_KEV_URL]: file(kevFile([A]), '"kev-1"'),
      [MIRROR_EPSS]: file(epssFile([A]), '"epss-1"'),
    });
    await checkPriorityDatasets(deps(files.fetch), mirror(MIRROR_EPSS));
    expect(files.calls.map((c) => c.url)).toEqual([OFFICIAL_KEV_URL, MIRROR_EPSS]);
    const state = await readPriorityState(t.db);
    expect(state.kev).toMatchObject({ source: 'official', url: OFFICIAL_KEV_URL });
    expect(state.epss).toMatchObject({ source: 'mirror', url: MIRROR_EPSS, etag: '"epss-1"' });

    // Another EPSS URL: the validators of the old one are not sent to it.
    files.answers[OTHER_EPSS] = file(epssFile([A, B]));
    await checkPriorityDatasets(deps(files.fetch), mirror(OTHER_EPSS));
    expect(files.calls.map((c) => c.url).slice(2)).toEqual([OFFICIAL_KEV_URL, OTHER_EPSS]);
    expect(files.calls[2]?.options.etag).toBe('"kev-1"');
    expect(files.calls[3]?.options.etag ?? null).toBeNull();
    expect(files.calls[3]?.options.lastModified ?? null).toBeNull();
    expect((await readPriorityState(t.db)).epss).toMatchObject({ url: OTHER_EPSS, etag: null });
    expect(await epssIds()).toEqual([A, B]);
  });

  it("keeps a dataset's rows when its file is invalid, and still updates the other", async () => {
    const files = fakeFiles({
      [OFFICIAL_KEV_URL]: file(kevFile([A, B]), '"kev-1"'),
      [OFFICIAL_EPSS_URL]: file(epssFile([A])),
    });
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);
    const before = (await readPriorityState(t.db)).kev;
    const trivyError = { code: 'UNREACHABLE', message: 'The registry did not answer' };
    await updateVulndbState(t.db, (s) => ({ ...s, lastError: trivyError }));

    now = new Date(now.getTime() + 3_600_000);
    files.answers[OFFICIAL_KEV_URL] = file(Buffer.from('not json'), '"kev-bad"');
    files.answers[OFFICIAL_EPSS_URL] = file(epssFile([A, B, C]));
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);

    expect(await kevIds()).toEqual([A, B]);
    expect(await epssIds()).toEqual([A, B, C]);
    const state = await readPriorityState(t.db);
    expect(state.kev).toEqual({
      ...before,
      lastCheckAt: now.toISOString(),
      lastError: { code: 'INVALID_DATA', message: expect.any(String) as string },
    });
    expect(state.epss).toMatchObject({ lastError: null, count: 3 });
    expect((await readVulndbState(t.db)).lastError).toEqual(trivyError);
  });

  it('writes a download problem as the lastError', async () => {
    const problem: OciProblem = { code: 'UNREACHABLE', message: 'No connection within 3 s' };
    const files = fakeFiles({ [OFFICIAL_KEV_URL]: problem, [OFFICIAL_EPSS_URL]: problem });
    await checkPriorityDatasets(deps(files.fetch), DEFAULT_VULNDB_SETTINGS);
    const state = await readPriorityState(t.db);
    for (const s of [state.kev, state.epss]) {
      expect(s).toMatchObject({
        lastError: problem,
        lastCheckAt: now.toISOString(),
        storedAt: null,
        refreshedAt: null,
      });
    }
  });

  it('turns a thrown error into UPDATE_FAILED, logs it, and still checks the other dataset', async () => {
    const warnings: { fields: unknown; message: unknown }[] = [];
    const files = fakeFiles({
      [OFFICIAL_KEV_URL]: () => Promise.reject(new TypeError(`boom ${OFFICIAL_KEV_URL}`)),
      [OFFICIAL_EPSS_URL]: file(epssFile([A])),
    });
    await checkPriorityDatasets(
      deps(files.fetch, {
        logger: {
          info: () => undefined,
          warn: (fields: unknown, message?: unknown) => void warnings.push({ fields, message }),
        },
      }),
      DEFAULT_VULNDB_SETTINGS,
    );
    const state = await readPriorityState(t.db);
    expect(state.kev).toMatchObject({ lastError: UPDATE_FAILED, lastCheckAt: now.toISOString() });
    expect(state.epss).toMatchObject({ lastError: null, count: 1 });
    expect(warnings).toEqual([
      {
        fields: { component: 'vulndb', dataset: 'kev', errorClass: 'TypeError' },
        message: 'priority data update failed',
      },
    ]);
  });

  it('still checks EPSS when the KEV error cannot be recorded', async () => {
    const warnings: { fields: unknown; message: unknown }[] = [];
    const files = fakeFiles({
      [OFFICIAL_KEV_URL]: { code: 'UNREACHABLE', message: 'No connection within 3 s' },
      [OFFICIAL_EPSS_URL]: file(epssFile([A])),
    });
    failOnce.kev = true;
    try {
      await checkPriorityDatasets(
        deps(files.fetch, {
          logger: {
            info: () => undefined,
            warn: (fields: unknown, message?: unknown) => void warnings.push({ fields, message }),
          },
        }),
        DEFAULT_VULNDB_SETTINGS,
      );
    } finally {
      failOnce.kev = false;
    }
    const state = await readPriorityState(t.db);
    expect(state.epss).toMatchObject({ lastError: null, count: 1 });
    expect(warnings).toEqual([
      {
        fields: { component: 'vulndb', dataset: 'kev', errorClass: 'Error' },
        message: 'priority data state not written',
      },
    ]);
  });

  it('logs no warning for a download that fails because the server stops', async () => {
    const warnings: unknown[] = [];
    const stop = new AbortController();
    const files = fakeFiles({
      [OFFICIAL_KEV_URL]: () => {
        stop.abort();
        return Promise.reject(new Error('aborted'));
      },
      [OFFICIAL_EPSS_URL]: file(epssFile([A])),
    });
    await checkPriorityDatasets(
      deps(files.fetch, {
        shutdown: stop.signal,
        logger: {
          info: () => undefined,
          warn: (_: unknown, message?: unknown) => void warnings.push(message),
        },
      }),
      DEFAULT_VULNDB_SETTINGS,
    );
    expect(warnings).toEqual([]);
    expect((await readPriorityState(t.db)).kev.lastError).toBeNull();
  });
});

describe('storePriorityFile', () => {
  const none = { etag: null, lastModified: null, url: null };

  it('keeps the table and the state on the same file when two stores run at once', async () => {
    const many = epssFile(Array.from({ length: 2_000 }, (_, i) => `CVE-2025-${10_000 + i}`));
    const few = epssFile([A, B, C]);
    for (let round = 0; round < 2; round++) {
      await t.db.execute(sql`DELETE FROM vulnerability_epss`);
      await t.db.delete(instanceSettings).where(eq(instanceSettings.key, PRIORITY_STATE_KEY));
      // A job's download and an upload, started together, in both orders. The first to write its
      // rows is held before its state for long enough that the other one could finish.
      const [first, second] = round === 0 ? [many, few] : [few, many];
      Object.assign(pause, { ms: 800, calls: 0 });
      try {
        await Promise.all([
          storePriorityFile(t.db, {
            dataset: 'epss',
            body: first,
            source: 'official',
            validators: none,
            now: now,
          }),
          storePriorityFile(t.db, {
            dataset: 'epss',
            body: second,
            source: 'upload',
            validators: none,
            now: now,
          }),
        ]);
      } finally {
        pause.ms = 0;
      }
      const state = (await readPriorityState(t.db)).epss;
      const { rows } = await t.db.execute<{ n: number; b: number }>(sql`
        SELECT count(*)::int AS n,
               count(*) FILTER (WHERE vulnerability_id = ${B})::int AS b
          FROM vulnerability_epss`);
      // B is only in the small file: the table holds the file the state names.
      const holdsFew = rows[0]?.b === 1;
      expect(state.digest, `round ${round}`).toBe(digestOf(holdsFew ? few : many));
      expect(state.count, `round ${round}`).toBe(rows[0]?.n);
      expect(state.count, `round ${round}`).toBe(holdsFew ? 3 : 2_000);
    }
  });

  it('stores an uploaded file without validators', async () => {
    const body = epssFile([A, B]);
    const got = await storePriorityFile(t.db, {
      dataset: 'epss',
      body: body,
      source: 'upload',
      validators: none,
      now: now,
    });
    const at = now.toISOString();
    expect(got).toEqual({
      source: 'upload',
      dataDate: new Date(EPSS_DATE).toISOString(),
      storedAt: at,
      refreshedAt: at,
      lastCheckAt: at,
      sizeBytes: body.length,
      count: 2,
      digest: digestOf(body),
      etag: null,
      lastModified: null,
      url: null,
      lastError: null,
      staleNotifiedDigest: null,
    } satisfies PriorityDatasetState);
    expect((await readPriorityState(t.db)).epss).toEqual(got);
  });

  it('answers a parse problem and writes no state', async () => {
    await storePriorityFile(t.db, {
      dataset: 'kev',
      body: kevFile([A]),
      source: 'official',
      validators: none,
      now: now,
    });
    const before = await readPriorityState(t.db);
    now = new Date(now.getTime() + 60_000);
    const got = await storePriorityFile(t.db, {
      dataset: 'kev',
      body: Buffer.from('{}'),
      source: 'upload',
      validators: none,
      now: now,
    });
    expect(got).toMatchObject({ problem: { code: 'INVALID_DATA' } });
    expect(await readPriorityState(t.db)).toEqual(before);
    expect(await kevIds()).toEqual([A]);
  });

  it('for the same bytes, writes the validators and the check times only', async () => {
    const body = kevFile([A]);
    await storePriorityFile(t.db, {
      dataset: 'kev',
      body: body,
      source: 'upload',
      validators: none,
      now: now,
    });
    await updatePriorityState(t.db, 'kev', (s) => ({
      ...s,
      lastError: { code: 'UNREACHABLE', message: 'old' },
      staleNotifiedDigest: digestOf(body),
    }));
    const before = (await readPriorityState(t.db)).kev;
    const later = new Date(now.getTime() + 60_000);
    const validators = { etag: '"kev-1"', lastModified: 'x', url: OFFICIAL_KEV_URL };
    const got = await storePriorityFile(t.db, {
      dataset: 'kev',
      body: body,
      source: 'official',
      validators: validators,
      now: later,
    });
    expect(got).toEqual({
      ...before,
      ...validators,
      source: 'official',
      refreshedAt: later.toISOString(),
      lastCheckAt: later.toISOString(),
      lastError: null,
    });
  });

  it('marks an official file uploaded again as uploaded', async () => {
    const body = kevFile([A]);
    await storePriorityFile(t.db, {
      dataset: 'kev',
      body: body,
      source: 'official',
      validators: none,
      now: now,
    });
    const before = (await readPriorityState(t.db)).kev;
    const later = new Date(now.getTime() + 60_000);
    const got = await storePriorityFile(t.db, {
      dataset: 'kev',
      body: body,
      source: 'upload',
      validators: none,
      now: later,
    });
    expect(got).toMatchObject({
      source: 'upload',
      storedAt: before.storedAt,
      count: before.count,
    });
  });

  it('clears the stale record when it stores a new file', async () => {
    await storePriorityFile(t.db, {
      dataset: 'kev',
      body: kevFile([A]),
      source: 'upload',
      validators: none,
      now: now,
    });
    await updatePriorityState(t.db, 'kev', (s) => ({ ...s, staleNotifiedDigest: s.digest }));
    const got = await storePriorityFile(t.db, {
      dataset: 'kev',
      body: kevFile([A, B]),
      source: 'upload',
      validators: none,
      now: now,
    });
    expect(got).toMatchObject({ staleNotifiedDigest: null, count: 2 });
  });

  describe('the vulnerability alert job', () => {
    const alertJobs = () =>
      t.db.select({ status: jobs.status }).from(jobs).where(eq(jobs.queue, ALERTS_QUEUE));
    const clearJobs = () => t.db.delete(jobs).where(eq(jobs.queue, ALERTS_QUEUE));

    beforeEach(clearJobs);

    it('is queued by a KEV file that adds an id, and by one that lists an id again', async () => {
      await storePriorityFile(t.db, {
        dataset: 'kev',
        body: kevFile([A]),
        source: 'upload',
        validators: none,
        now: now,
      });
      expect(await alertJobs()).toEqual([{ status: 'queued' }]);

      await clearJobs();
      await storePriorityFile(t.db, {
        dataset: 'kev',
        body: kevFile([A, B]),
        source: 'upload',
        validators: none,
        now: now,
      });
      expect(await alertJobs()).toEqual([{ status: 'queued' }]);

      await clearJobs();
      // B goes (delisted): nothing to send.
      await storePriorityFile(t.db, {
        dataset: 'kev',
        body: kevFile([A]),
        source: 'upload',
        validators: none,
        now: now,
      });
      expect(await alertJobs()).toEqual([]);
      // B comes back.
      await storePriorityFile(t.db, {
        dataset: 'kev',
        body: kevFile([A, B]),
        source: 'upload',
        validators: none,
        now: now,
      });
      expect(await alertJobs()).toEqual([{ status: 'queued' }]);
    });

    it('is not queued by a KEV file that changes no listing, nor by EPSS', async () => {
      await storePriorityFile(t.db, {
        dataset: 'kev',
        body: kevFile([A]),
        source: 'upload',
        validators: none,
        now: now,
      });
      await clearJobs();

      // The same bytes, then other bytes with the same ids.
      await storePriorityFile(t.db, {
        dataset: 'kev',
        body: kevFile([A]),
        source: 'upload',
        validators: none,
        now: now,
      });
      const later = '2026-10-31T14:22:10.123Z';
      await storePriorityFile(t.db, {
        dataset: 'kev',
        body: kevFile([A], later),
        source: 'upload',
        validators: none,
        now: now,
      });
      await storePriorityFile(t.db, {
        dataset: 'epss',
        body: epssFile([A, B]),
        source: 'upload',
        validators: none,
        now: now,
      });
      expect(await alertJobs()).toEqual([]);
    });
  });

  it('logs what it stored, with the entries it skipped', async () => {
    const infos: unknown[] = [];
    const body = Buffer.from(
      JSON.stringify({
        catalogVersion: '1',
        dateReleased: KEV_RELEASED,
        vulnerabilities: [
          { cveID: A, dateAdded: '2026-02-03' },
          { cveID: 'not-a-cve', dateAdded: '2026-02-03' },
        ],
      }),
    );
    const logger = { info: (fields: unknown) => void infos.push(fields) };
    await storePriorityFile(t.db, {
      dataset: 'kev',
      body: body,
      source: 'upload',
      validators: none,
      now: now,
      logger,
    });
    expect(infos).toEqual([
      { component: 'vulndb', dataset: 'kev', count: 1, sizeBytes: body.length, skipped: 1 },
    ]);
    infos.length = 0;
    const epss = epssFile([A]);
    await storePriorityFile(t.db, {
      dataset: 'epss',
      body: epss,
      source: 'upload',
      validators: none,
      now: now,
      logger,
    });
    expect(infos).toEqual([
      { component: 'vulndb', dataset: 'epss', count: 1, sizeBytes: epss.length },
    ]);
  });

  it('skips and counts an EPSS score below 1e-37, which real refuses, and stores the rest', async () => {
    const infos: unknown[] = [];
    const body = Buffer.from(
      `#score_date:${EPSS_DATE}\ncve,epss,percentile\n${A},0.5,0.5\n${B},1e-50,0.5\n`,
    );
    const logger = { info: (fields: unknown) => void infos.push(fields) };
    const got = await storePriorityFile(t.db, {
      dataset: 'epss',
      body: body,
      source: 'upload',
      validators: none,
      now: now,
      logger,
    });
    expect(got).toMatchObject({ count: 1, lastError: null });
    expect(infos).toEqual([
      { component: 'vulndb', dataset: 'epss', count: 1, sizeBytes: body.length, skipped: 1 },
    ]);
  });
});
