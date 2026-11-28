import { afterEach, describe, expect, it, vi } from 'vitest';
import { startFakeQualor, type FakeIssue } from '../../../test/fake-qualor';
import { useTestServers } from '../../../test/http';
import { ApiError, httpConnectedApi, type ProfileRow, type ServerIssue } from './api';
import { IssueCache, ProfileCache } from './caches';
import { BACKOFF_MS, MAX_CACHED_PATHS, MAX_PATHS_PER_CALL, SERVER_WAIT_MS } from './limits';
import type { ProfileView } from './profile';
import { TokenStore } from './tokens';

const BRANCH = '00000000-0000-7000-8000-000000000003';
const serve = useTestServers();

function issue(n: number, path: string): FakeIssue {
  return {
    id: `issue-${n}`,
    branchId: BRANCH,
    ruleKey: 'eslint:no-eval',
    engine: 'eslint',
    cwe: [95],
    severity: 'high',
    status: 'open',
    message: `finding ${n}`,
    path,
    startLine: 1,
    startColumn: 0,
    endLine: 1,
    endColumn: 4,
    fingerprint: `fp-${n}`,
    lineHash: `lh-${n}`,
    contextHash: `ch-${n}`,
  };
}

async function setup(issues: FakeIssue[]) {
  const fake = await startFakeQualor(serve, { issues });
  const tokens = new TokenStore();
  tokens.set({ serverUrl: fake.url, accessToken: fake.token, kind: 'pat' });
  const api = httpConnectedApi({
    serverUrl: fake.url,
    tokens,
    onExpired: () => undefined,
    tokenWaitMs: 500,
  });
  const onLoaded = vi.fn<() => void>();
  const onError = vi.fn<(err: unknown) => void>();
  const debug = vi.fn<(line: string) => void>();
  const cache = new IssueCache({
    load: (paths) => api.issues(BRANCH, paths),
    onLoaded,
    onError,
    now: () => Date.now(),
    debug,
  });
  const issueRequests = () => fake.requests.filter((r) => r.url.startsWith('/api/v0/issues'));
  return { fake, cache, onLoaded, onError, debug, issueRequests };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('IssueCache', () => {
  it('answers within the wait budget while the server is slow, then reports the load once', async () => {
    const { fake, cache, onLoaded, issueRequests } = await setup([issue(1, 'src/a.ts')]);
    fake.delay('issues', 2_000);
    const t0 = performance.now();
    const results = await Promise.all(
      Array.from({ length: 10 }, () => cache.get('src/a.ts', SERVER_WAIT_MS)),
    );
    expect(performance.now() - t0).toBeLessThan(SERVER_WAIT_MS + 200);
    expect(results.every((r) => r === undefined)).toBe(true);
    expect(issueRequests()).toHaveLength(1);
    await vi.waitFor(() => expect(onLoaded).toHaveBeenCalledTimes(1), { timeout: 4_000 });
    expect((await cache.get('src/a.ts', 0))?.map((i) => i.id)).toEqual(['issue-1']);
    cache.dispose();
  });

  it('does not report a load nobody stopped waiting for', async () => {
    const { cache, onLoaded } = await setup([issue(1, 'src/a.ts')]);
    expect(await cache.get('src/a.ts', 5_000)).toHaveLength(1);
    expect(onLoaded).not.toHaveBeenCalled();
    cache.dispose();
  });

  it('batches the paths of one tick into calls of at most 20', async () => {
    const paths = Array.from({ length: 45 }, (_, i) => `src/f${String(i).padStart(2, '0')}.ts`);
    const { cache, issueRequests } = await setup(paths.map((p, i) => issue(i, p)));
    const results = await Promise.all(paths.map((p) => cache.get(p, 5_000)));
    expect(results.every((r) => r?.length === 1)).toBe(true);
    const calls = issueRequests();
    expect(calls).toHaveLength(3);
    for (const c of calls) {
      expect(new URL(c.url, 'http://x').searchParams.getAll('path').length).toBeLessThanOrEqual(
        MAX_PATHS_PER_CALL,
      );
    }
    cache.dispose();
  });

  it('keeps the last good issues after a 5xx and does not ask again before the backoff ends', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const { fake, cache, debug, issueRequests } = await setup([
      issue(1, 'src/a.ts'),
      issue(2, 'src/b.ts'),
    ]);
    expect(await cache.get('src/a.ts', 5_000)).toHaveLength(1);
    expect(issueRequests()).toHaveLength(1);
    fake.fail('issues', 503, 'UNAVAILABLE');
    expect(await cache.get('src/b.ts', 5_000)).toBeUndefined();
    expect(issueRequests()).toHaveLength(2);
    expect(debug).toHaveBeenCalledTimes(1);
    expect(debug.mock.calls[0]?.[0]).toBe('GET /issues 503');
    // The old path is still served, and nothing goes out inside the backoff.
    expect(await cache.get('src/a.ts', 5_000)).toHaveLength(1);
    vi.setSystemTime(Date.now() + (BACKOFF_MS[0] ?? 0) - 1);
    expect(await cache.get('src/b.ts', 5_000)).toBeUndefined();
    expect(issueRequests()).toHaveLength(2);
    vi.setSystemTime(Date.now() + 1);
    expect(await cache.get('src/b.ts', 5_000)).toHaveLength(1);
    expect(issueRequests()).toHaveLength(3);
    cache.dispose();
  });

  it('says it failed from a failure until the next success (plan 0.18-4 Task 11, M4)', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const { fake, cache } = await setup([issue(1, 'src/a.ts'), issue(2, 'src/b.ts')]);
    await cache.get('src/a.ts', 5_000);
    expect(cache.failed()).toBe(false);
    fake.fail('issues', 503, 'UNAVAILABLE');
    await cache.get('src/b.ts', 5_000);
    expect(cache.failed()).toBe(true);
    vi.setSystemTime(Date.now() + (BACKOFF_MS[0] ?? 0));
    expect(await cache.get('src/b.ts', 5_000)).toHaveLength(1);
    expect(cache.failed()).toBe(false);
    cache.dispose();

    const profiles = new ProfileCache({
      profiles: [{ language: '*', profile: { id: 'any', unknownRules: 'activate' } }],
      rows: () => Promise.reject(unavailable()),
      onLoaded: vi.fn(),
      now: () => Date.now(),
    });
    expect(profiles.failed()).toBe(false);
    expect(await profiles.lookup(null, 1_000)).toBeNull();
    expect(profiles.failed()).toBe(true);
    profiles.dispose();
  });

  it('counts failures up the backoff ladder and resets it on success', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const { fake, cache, issueRequests } = await setup([issue(1, 'src/a.ts')]);
    fake.fail('issues', 503, 'UNAVAILABLE', { count: 2 });
    await cache.get('src/a.ts', 5_000);
    vi.setSystemTime(Date.now() + (BACKOFF_MS[0] ?? 0));
    await cache.get('src/a.ts', 5_000);
    expect(issueRequests()).toHaveLength(2);
    vi.setSystemTime(Date.now() + (BACKOFF_MS[1] ?? 0) - 1);
    await cache.get('src/a.ts', 5_000);
    expect(issueRequests()).toHaveLength(2);
    vi.setSystemTime(Date.now() + 1);
    expect(await cache.get('src/a.ts', 5_000)).toHaveLength(1);
    expect(issueRequests()).toHaveLength(3);
    cache.dispose();
  });

  it('reports a 404 to onError without retrying', async () => {
    const { fake, cache, onError, issueRequests } = await setup([issue(1, 'src/a.ts')]);
    fake.fail('issues', 404, 'NOT_FOUND', { count: 5 });
    expect(await cache.get('src/a.ts', 5_000)).toBeUndefined();
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0]?.[0]).toBeInstanceOf(ApiError);
    expect(await cache.get('src/a.ts', 5_000)).toBeUndefined();
    expect(await cache.get('src/b.ts', 5_000)).toBeUndefined();
    expect(issueRequests()).toHaveLength(1);
    expect(onError).toHaveBeenCalledTimes(1);
    cache.dispose();
  });

  it('treats TOO_MANY_PAGES like a 5xx', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const load = vi.fn<(paths: readonly string[]) => Promise<ServerIssue[]>>(() =>
      Promise.reject(new ApiError(0, 'TOO_MANY_PAGES', 'too many', null)),
    );
    const onError = vi.fn<(err: unknown) => void>();
    const cache = new IssueCache({ load, onLoaded: vi.fn(), onError, now: () => Date.now() });
    expect(await cache.get('a', 1_000)).toBeUndefined();
    expect(await cache.get('a', 1_000)).toBeUndefined();
    expect(load).toHaveBeenCalledTimes(1);
    expect(onError).not.toHaveBeenCalled();
    cache.dispose();
  });

  it('setStatus hides a transitioned issue at once', async () => {
    const { cache } = await setup([issue(1, 'src/a.ts')]);
    expect((await cache.get('src/a.ts', 5_000))?.[0]?.status).toBe('open');
    cache.setStatus('issue-1', 'false_positive');
    expect((await cache.get('src/a.ts', 0))?.[0]?.status).toBe('false_positive');
    cache.dispose();
  });

  it('keeps at most MAX_CACHED_PATHS paths, oldest first out', async () => {
    const load = vi.fn((paths: readonly string[]) =>
      Promise.resolve(paths.map((p) => ({ ...issue(0, p), id: p }) as ServerIssue)),
    );
    const cache = new IssueCache({ load, onLoaded: vi.fn(), onError: vi.fn() });
    const paths = Array.from({ length: MAX_CACHED_PATHS + 1 }, (_, i) => `p${i}`);
    for (let i = 0; i < paths.length; i += MAX_PATHS_PER_CALL) {
      await Promise.all(paths.slice(i, i + MAX_PATHS_PER_CALL).map((p) => cache.get(p, 1_000)));
    }
    expect(await cache.get(`p${MAX_CACHED_PATHS}`, 0)).toHaveLength(1);
    expect(await cache.get('p1', 0)).toHaveLength(1);
    // p0 went out first; asking for it again loads it again.
    const before = load.mock.calls.length;
    expect(await cache.get('p0', 1_000)).toHaveLength(1);
    expect(load.mock.calls.length).toBe(before + 1);
    cache.dispose();
  });

  it('leaves nothing pending after dispose and ignores a late answer', async () => {
    vi.useFakeTimers();
    let release: (v: ServerIssue[]) => void = () => undefined;
    const load = vi.fn(
      () =>
        new Promise<ServerIssue[]>((r) => {
          release = r;
        }),
    );
    const onLoaded = vi.fn();
    const cache = new IssueCache({ load, onLoaded, onError: vi.fn() });
    const waiting = cache.get('a', 60_000);
    await vi.advanceTimersByTimeAsync(0);
    expect(vi.getTimerCount()).toBe(1);
    cache.dispose();
    expect(vi.getTimerCount()).toBe(0);
    expect(await waiting).toBeUndefined();
    release([]);
    await vi.advanceTimersByTimeAsync(0);
    expect(onLoaded).not.toHaveBeenCalled();
    expect(await cache.get('a', 60_000)).toBeUndefined();
    expect(load).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('clears its wait timer once the load settles', async () => {
    vi.useFakeTimers();
    const load = vi.fn(() => Promise.resolve<ServerIssue[]>([]));
    const cache = new IssueCache({ load, onLoaded: vi.fn(), onError: vi.fn() });
    const p = cache.get('a', 60_000);
    await vi.advanceTimersByTimeAsync(0);
    expect(await p).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });
});

const flushTicks = async () => {
  for (let i = 0; i < 5; i += 1) await new Promise<void>((r) => setImmediate(r));
};
const unavailable = () => new ApiError(503, 'UNAVAILABLE', 'down', null);
const some = (path: string): ServerIssue => ({ ...issue(1, path), id: `id-${path}` });

describe('IssueCache concurrency and robustness', () => {
  it("shows the previous analysis' issues of a path until its own load lands (M-4)", async () => {
    const releases: (() => void)[] = [];
    const load = vi.fn(
      (paths: readonly string[]) =>
        new Promise<ServerIssue[]>((resolve) => {
          releases.push(() => {
            resolve(paths.map((p, n) => issue(10 + n, p)));
          });
        }),
    );
    const old = issue(1, 'src/a.ts');
    const cache = new IssueCache({
      load,
      onLoaded: vi.fn(),
      onError: vi.fn(),
      previous: new Map([['src/a.ts', [old]]]),
    });
    expect(await cache.get('src/a.ts', 10)).toEqual([old]);
    expect(await cache.get('src/b.ts', 10)).toBeUndefined();
    // A verdict given meanwhile applies to the issue shown.
    cache.setStatus(old.id, 'false_positive');
    expect((await cache.get('src/a.ts', 10))?.[0]?.status).toBe('false_positive');
    expect(cache.snapshot().get('src/a.ts')?.[0]?.status).toBe('false_positive');
    for (const r of releases) r();
    await vi.waitFor(async () => {
      expect((await cache.get('src/a.ts', 0))?.[0]?.id).toBe('issue-10');
    });
    expect([...cache.snapshot().keys()].sort()).toEqual(['src/a.ts', 'src/b.ts']);
    cache.dispose();
  });

  it('counts concurrent failures once, so the first backoff is BACKOFF_MS[0]', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const load = vi.fn<(paths: readonly string[]) => Promise<ServerIssue[]>>(() =>
      Promise.reject(unavailable()),
    );
    const cache = new IssueCache({
      load,
      onLoaded: vi.fn(),
      onError: vi.fn(),
      now: () => Date.now(),
    });
    const paths = Array.from({ length: 45 }, (_, i) => `f${i}`);
    await Promise.all(paths.map((p) => cache.get(p, 1_000)));
    expect(load).toHaveBeenCalledTimes(3);
    vi.setSystemTime(Date.now() + (BACKOFF_MS[0] ?? 0));
    await cache.get('f0', 1_000);
    expect(load).toHaveBeenCalledTimes(4);
    cache.dispose();
  });

  it('does not let a parallel success erase a failure', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const load = vi.fn((paths: readonly string[]) =>
      paths.includes('f0')
        ? Promise.reject<ServerIssue[]>(unavailable())
        : Promise.resolve(paths.map(some)),
    );
    const cache = new IssueCache({
      load,
      onLoaded: vi.fn(),
      onError: vi.fn(),
      now: () => Date.now(),
    });
    const paths = Array.from({ length: 25 }, (_, i) => `f${i}`);
    await Promise.all(paths.map((p) => cache.get(p, 1_000)));
    expect(load).toHaveBeenCalledTimes(2);
    expect(await cache.get('f0', 1_000)).toBeUndefined();
    expect(load).toHaveBeenCalledTimes(2);
    vi.setSystemTime(Date.now() + (BACKOFF_MS[0] ?? 0));
    await cache.get('f0', 1_000);
    expect(load).toHaveBeenCalledTimes(3);
    cache.dispose();
  });

  it('keeps a status set while the path was loading', async () => {
    let release: (v: ServerIssue[]) => void = () => undefined;
    const load = vi.fn(
      () =>
        new Promise<ServerIssue[]>((r) => {
          release = r;
        }),
    );
    const cache = new IssueCache({ load, onLoaded: vi.fn(), onError: vi.fn() });
    expect(await cache.get('a', 10)).toBeUndefined();
    cache.setStatus('id-a', 'false_positive');
    release([some('a')]);
    await flushTicks();
    expect((await cache.get('a', 0))?.[0]?.status).toBe('false_positive');
    cache.dispose();
  });

  it('survives a throwing onLoaded and onError', async () => {
    const debug = vi.fn<(line: string) => void>();
    let release: (v: ServerIssue[]) => void = () => undefined;
    let n = 0;
    const load = vi.fn(
      () =>
        new Promise<ServerIssue[]>((resolve, reject) => {
          n += 1;
          if (n === 1) release = resolve;
          else reject(new ApiError(404, 'NOT_FOUND', 'gone', null));
        }),
    );
    const cache = new IssueCache({
      load,
      onLoaded: () => {
        throw new Error('loaded boom');
      },
      onError: () => {
        throw new Error('error boom');
      },
      debug,
    });
    expect(await cache.get('a', 10)).toBeUndefined();
    release([some('a')]);
    await flushTicks();
    expect(await cache.get('a', 0)).toHaveLength(1);
    expect(await cache.get('b', 1_000)).toBeUndefined();
    await flushTicks();
    expect(debug).toHaveBeenCalledTimes(1);
    cache.dispose();
  });

  it('shares one call between enqueues from separate macrotasks', async () => {
    const load = vi.fn((paths: readonly string[]) => Promise.resolve(paths.map(some)));
    const cache = new IssueCache({ load, onLoaded: vi.fn(), onError: vi.fn() });
    const a = cache.get('a', 1_000);
    await new Promise<void>((r) => process.nextTick(r));
    const b = cache.get('b', 1_000);
    await Promise.all([a, b]);
    expect(load).toHaveBeenCalledTimes(1);
    expect(load.mock.calls[0]?.[0]).toEqual(['a', 'b']);
    cache.dispose();
  });

  it.each(['NOT_CONNECTED', 'NOT_SIGNED_IN'])('opens no backoff for %s', async (code) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    let n = 0;
    const debug = vi.fn();
    const load = vi.fn((paths: readonly string[]) => {
      n += 1;
      return n === 1
        ? Promise.reject<ServerIssue[]>(new ApiError(401, code, 'no token', null))
        : Promise.resolve(paths.map(some));
    });
    const cache = new IssueCache({
      load,
      onLoaded: vi.fn(),
      onError: vi.fn(),
      debug,
      now: () => Date.now(),
    });
    expect(await cache.get('a', 1_000)).toBeUndefined();
    expect(await cache.get('a', 1_000)).toHaveLength(1);
    expect(load).toHaveBeenCalledTimes(2);
    expect(debug).not.toHaveBeenCalled();
    cache.dispose();
  });
});

describe('ProfileCache', () => {
  const row = (ruleKey: string): ProfileRow => ({
    ruleKey,
    active: false,
    severityOverride: null,
    scope: 'all',
  });

  it('uses the views of the cache it replaces until its own profiles load, and hands them on (M-4)', async () => {
    const settle: (() => void)[] = [];
    const rows = vi.fn(
      (id: string) =>
        new Promise<ProfileRow[]>((resolve, reject) => {
          settle.push(() => {
            if (id === 'any') reject(unavailable());
            else resolve([row('new-ts')]);
          });
        }),
    );
    const before: ProfileView = { unknownRules: 'ignore', rows: new Map([['old', row('old')]]) };
    const beforeAll: ProfileView = { unknownRules: 'activate', rows: new Map() };
    const warn = vi.fn<(line: string) => void>();
    const cache = new ProfileCache({
      profiles: [
        { language: 'typescript', profile: { id: 'ts', unknownRules: 'ignore' } },
        { language: '*', profile: { id: 'any', unknownRules: 'activate' } },
      ],
      rows,
      onLoaded: vi.fn(),
      warn,
      previous: new Map([
        ['typescript', before],
        ['*', beforeAll],
      ]),
    });
    const first = await cache.lookup('typescript', 10);
    expect(first?.('typescript')).toBe(before);
    expect(first?.('*')).toBe(beforeAll);
    for (const s of settle) s();
    await vi.waitFor(async () => {
      expect((await cache.lookup('typescript', 0))?.('typescript')?.rows.has('new-ts')).toBe(true);
    });
    // "*" failed: the rows read before still filter, and the warning says so.
    expect((await cache.lookup('typescript', 0))?.('*')).toBe(beforeAll);
    expect(warn.mock.calls.map((c) => c[0])).toEqual([
      'GET /api/v0/quality-profiles/:id/rules failed (503): the * profile filters with the rows read before',
    ]);
    expect(cache.views().get('typescript')?.rows.has('new-ts')).toBe(true);
    expect(cache.views().get('*')).toBe(beforeAll);
    cache.dispose();
  });

  it('loads the file language profile and "*" once each and returns null while they are loading', async () => {
    const releases: (() => void)[] = [];
    const rows = vi.fn(
      (id: string) =>
        new Promise<ProfileRow[]>((resolve) => {
          releases.push(() => {
            resolve([row(`rule-of-${id}`)]);
          });
        }),
    );
    const onLoaded = vi.fn();
    const cache = new ProfileCache({
      profiles: [
        { language: 'typescript', profile: { id: 'ts', unknownRules: 'ignore' } },
        { language: '*', profile: { id: 'any', unknownRules: 'activate' } },
        { language: 'java', profile: { id: 'java', unknownRules: 'activate' } },
      ],
      rows,
      onLoaded,
    });
    expect(await cache.lookup('typescript', 20)).toBeNull();
    expect(await cache.lookup('typescript', 20)).toBeNull();
    expect(rows.mock.calls.map((c) => c[0]).sort()).toEqual(['any', 'ts']);
    for (const r of releases) r();
    await vi.waitFor(() => expect(onLoaded).toHaveBeenCalledTimes(1));
    const lookup = await cache.lookup('typescript', 0);
    expect(lookup?.('typescript')?.unknownRules).toBe('ignore');
    expect(lookup?.('typescript')?.rows.has('rule-of-ts')).toBe(true);
    expect(lookup?.('*')?.unknownRules).toBe('activate');
    expect(lookup?.('java')).toBeNull();
    expect(rows).toHaveBeenCalledTimes(2);
    cache.dispose();
  });

  it('does not re-ask a failing profile because "*" succeeded', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const rows = vi.fn((id: string) =>
      id === 'ts' ? Promise.reject<ProfileRow[]>(unavailable()) : Promise.resolve<ProfileRow[]>([]),
    );
    const cache = new ProfileCache({
      profiles: [
        { language: 'typescript', profile: { id: 'ts', unknownRules: 'ignore' } },
        { language: '*', profile: { id: 'any', unknownRules: 'activate' } },
      ],
      rows,
      onLoaded: vi.fn(),
      now: () => Date.now(),
    });
    expect((await cache.lookup('typescript', 1_000))?.('typescript')).toBeNull();
    expect((await cache.lookup('typescript', 1_000))?.('typescript')).toBeNull();
    expect(rows.mock.calls.filter((c) => c[0] === 'ts')).toHaveLength(1);
    cache.dispose();
  });

  it('keeps the filtering of each profile that loaded when another fails, and warns once per profile', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const failing = new Set(['any']);
    const rows = vi.fn((id: string) =>
      failing.has(id)
        ? Promise.reject<ProfileRow[]>(unavailable())
        : Promise.resolve<ProfileRow[]>([row(`rule-of-${id}`)]),
    );
    const warn = vi.fn<(line: string) => void>();
    const cache = new ProfileCache({
      profiles: [
        { language: 'typescript', profile: { id: 'ts', unknownRules: 'ignore' } },
        { language: '*', profile: { id: 'any', unknownRules: 'activate' } },
      ],
      rows,
      onLoaded: vi.fn(),
      now: () => Date.now(),
      warn,
    });
    // "*" cannot be read: the TypeScript profile still filters, "*" does not.
    const first = await cache.lookup('typescript', 1_000);
    expect(first?.('typescript')?.rows.has('rule-of-ts')).toBe(true);
    expect(first?.('*')).toBeNull();
    expect(cache.failed()).toBe(true);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]?.[0]).toBe(
      'GET /api/v0/quality-profiles/:id/rules failed (503): the * profile does not filter the local findings it governs',
    );
    vi.setSystemTime(Date.now() + (BACKOFF_MS[0] ?? 0));
    expect((await cache.lookup('typescript', 1_000))?.('typescript')?.rows.has('rule-of-ts')).toBe(
      true,
    );
    expect(rows.mock.calls.filter((c) => c[0] === 'any')).toHaveLength(2);
    expect(warn).toHaveBeenCalledTimes(1);
    // Once it loads, "*" filters too.
    failing.clear();
    vi.setSystemTime(Date.now() + (BACKOFF_MS[1] ?? 0));
    const later = await cache.lookup('typescript', 1_000);
    expect(later?.('*')?.rows.has('rule-of-any')).toBe(true);
    expect(cache.failed()).toBe(false);
    cache.dispose();
  });

  it("does not hold back another language's profile while one is in its backoff", async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const rows = vi.fn((id: string) =>
      id === 'py'
        ? Promise.reject<ProfileRow[]>(unavailable())
        : Promise.resolve<ProfileRow[]>([row(`rule-of-${id}`)]),
    );
    const cache = new ProfileCache({
      profiles: [
        { language: 'python', profile: { id: 'py', unknownRules: 'activate' } },
        { language: 'typescript', profile: { id: 'ts', unknownRules: 'ignore' } },
      ],
      rows,
      onLoaded: vi.fn(),
      now: () => Date.now(),
    });
    expect((await cache.lookup('python', 1_000))?.('python') ?? null).toBeNull();
    const ts = await cache.lookup('typescript', 1_000);
    expect(ts?.('typescript')?.rows.has('rule-of-ts')).toBe(true);
    expect(rows.mock.calls.map((c) => c[0])).toEqual(['py', 'ts']);
    cache.dispose();
  });

  it('reports a profile that landed late once the lookup is over, though another failed after it', async () => {
    const settle = new Map<string, () => void>();
    const rows = vi.fn(
      (id: string) =>
        new Promise<ProfileRow[]>((resolve, reject) => {
          settle.set(id, () => {
            if (id === 'any') reject(unavailable());
            else resolve([row('rule-of-ts')]);
          });
        }),
    );
    const onLoaded = vi.fn();
    const cache = new ProfileCache({
      profiles: [
        { language: 'typescript', profile: { id: 'ts', unknownRules: 'ignore' } },
        { language: '*', profile: { id: 'any', unknownRules: 'activate' } },
      ],
      rows,
      onLoaded,
    });
    expect(await cache.lookup('typescript', 20)).toBeNull();
    settle.get('ts')?.();
    await new Promise((resolve) => setImmediate(resolve));
    expect(onLoaded).not.toHaveBeenCalled();
    settle.get('any')?.();
    await vi.waitFor(() => expect(onLoaded).toHaveBeenCalledTimes(1));
    expect((await cache.lookup('typescript', 0))?.('typescript')?.rows.has('rule-of-ts')).toBe(
      true,
    );
    cache.dispose();
  });

  it('answers at once for a language without a profile', async () => {
    const rows = vi.fn(() => Promise.resolve<ProfileRow[]>([]));
    const cache = new ProfileCache({
      profiles: [{ language: '*', profile: { id: 'any', unknownRules: 'activate' } }],
      rows,
      onLoaded: vi.fn(),
    });
    const lookup = await cache.lookup('go', 1_000);
    expect(lookup?.('go')).toBeNull();
    expect(lookup?.('*')?.unknownRules).toBe('activate');
    cache.dispose();
  });

  it('does not ask again before the backoff ends after a failure', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const rows = vi.fn(() => Promise.reject(new ApiError(503, 'UNAVAILABLE', 'down', null)));
    const cache = new ProfileCache({
      profiles: [{ language: '*', profile: { id: 'any', unknownRules: 'activate' } }],
      rows,
      onLoaded: vi.fn(),
      now: () => Date.now(),
    });
    expect(await cache.lookup(null, 1_000)).toBeNull();
    expect(await cache.lookup(null, 1_000)).toBeNull();
    expect(rows).toHaveBeenCalledTimes(1);
    vi.setSystemTime(Date.now() + (BACKOFF_MS[0] ?? 0));
    expect(await cache.lookup(null, 1_000)).toBeNull();
    expect(rows).toHaveBeenCalledTimes(2);
    cache.dispose();
  });
});

describe('dispose aborts loads in flight (plan 0.18-4 Task 11)', () => {
  const never = <T>(seen: AbortSignal[], signal: AbortSignal): Promise<T> => {
    seen.push(signal);
    return new Promise<T>(() => undefined);
  };

  it('IssueCache', async () => {
    const seen: AbortSignal[] = [];
    const cache = new IssueCache({
      load: (_paths, signal) => never<ServerIssue[]>(seen, signal),
      onLoaded: vi.fn(),
      onError: vi.fn(),
    });
    expect(await cache.get('src/a.ts', 10)).toBeUndefined();
    expect(seen).toHaveLength(1);
    expect(seen[0]!.aborted).toBe(false);
    cache.dispose();
    expect(seen[0]!.aborted).toBe(true);
  });

  it('ProfileCache', async () => {
    const seen: AbortSignal[] = [];
    const cache = new ProfileCache({
      profiles: [{ language: '*', profile: { id: 'any', unknownRules: 'activate' } }],
      rows: (_id, _language, signal) => never<ProfileRow[]>(seen, signal),
      onLoaded: vi.fn(),
    });
    expect(await cache.lookup(null, 10)).toBeNull();
    expect(seen).toHaveLength(1);
    expect(seen[0]!.aborted).toBe(false);
    cache.dispose();
    expect(seen[0]!.aborted).toBe(true);
  });
});
