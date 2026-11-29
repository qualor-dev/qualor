import { describe, expect, it, vi } from 'vitest';
import { json, useTestServers } from '../../../test/http';
import { startFakeQualor, type FakeBranch, type FakeIssue } from '../../../test/fake-qualor';
import { MAX_ISSUE_PAGES } from './limits';
import { ApiError, httpConnectedApi, type ConnectedApi } from './api';
import { TokenStore } from './tokens';

// Assembled at run time, so the repository's own Gitleaks check finds no fake secret here.
const NEW = ['qlr_pat_', 'n'.repeat(32)].join('');
const PROJECT = '00000000-0000-7000-8000-000000000001';
const ORG = '00000000-0000-7000-8000-000000000002';
const BRANCH = '00000000-0000-7000-8000-000000000003';

const serve = useTestServers();

function issue(n: number, path: string, o: Partial<FakeIssue> = {}): FakeIssue {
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
    ...o,
  };
}

function branch(id: string, name: string, o: Partial<FakeBranch> = {}): FakeBranch {
  return {
    id,
    projectId: PROJECT,
    kind: 'branch',
    name,
    isMain: name === 'main',
    mrSourceBranch: null,
    lastAnalysisId: null,
    lastAnalyzedAt: null,
    lastScannerVersion: '0.18.6',
    ...o,
  };
}

async function setup(state: Parameters<typeof startFakeQualor>[1] = {}) {
  const fake = await startFakeQualor(serve, state);
  const tokens = new TokenStore();
  tokens.set({ serverUrl: fake.url, accessToken: fake.token, kind: 'pat' });
  const onExpired = vi.fn<(serverUrl: string, token: string) => void>();
  const api = httpConnectedApi({ serverUrl: fake.url, tokens, onExpired, tokenWaitMs: 500 });
  return { fake, tokens, onExpired, api };
}

const project = {
  id: PROJECT,
  key: 'demo',
  name: 'Demo',
  organizationId: ORG,
  mainBranchName: 'main',
  permissions: ['project.read'],
};

describe('httpConnectedApi', () => {
  it('sends the bearer only to its server and follows no redirect', async () => {
    const evil = await serve((_q, r) => json(r, 200, { version: '0.18.6' }));
    const { fake, api } = await setup();
    fake.state.redirect = { route: 'version', to: evil.url };
    await expect(api.version()).rejects.toMatchObject({ status: 302 });
    expect(evil.requests).toHaveLength(0);
  });

  it('reads the version and sends the bearer', async () => {
    const { fake, api } = await setup({ version: '0.18.1' });
    await expect(api.version()).resolves.toBe('0.18.1');
    expect(fake.requests[0]!.headers.authorization).toBe(`Bearer ${fake.token}`);
  });

  it('reads the issues of up to 20 paths in open, false_positive and wont_fix, following pages', async () => {
    const issues = [1, 2, 3, 4, 5].map((n) => issue(n, 'src/a.ts'));
    const { fake, api } = await setup({ issues, pageSize: 2 });
    expect(await api.issues(BRANCH, ['src/a.ts'])).toHaveLength(5);
    expect(fake.requests).toHaveLength(3);
    expect(fake.requests[0]!.url).toContain('status=open&status=false_positive&status=wont_fix');
    expect(fake.requests[0]!.url).toContain('path=src%2Fa.ts');
  });

  it('keeps the issues of every status asked for', async () => {
    const issues = [
      issue(1, 'src/a.ts'),
      issue(2, 'src/a.ts', { status: 'false_positive' }),
      issue(3, 'src/a.ts', { status: 'wont_fix' }),
    ];
    const { api } = await setup({ issues });
    expect((await api.issues(BRANCH, ['src/a.ts'])).map((i) => i.status)).toEqual([
      'open',
      'false_positive',
      'wont_fix',
    ]);
  });

  it('drops issues of other paths the prefix filter returns', async () => {
    const issues = [
      issue(1, 'src/a.ts'),
      issue(2, 'src/a.tsx'),
      issue(3, 'src/a.ts.bak'),
      issue(4, 'src/b.ts'),
    ];
    const { fake, api } = await setup({ issues });
    const got = await api.issues(BRANCH, ['src/a.ts', 'src/b.ts']);
    expect(got.map((i) => i.id)).toEqual(['issue-1', 'issue-4']);
    expect(fake.requests[0]!.url).toContain('path=src%2Fa.ts&path=src%2Fb.ts');
  });

  it('refuses more than 20 paths and sends nothing', async () => {
    const { fake, api } = await setup();
    const paths = Array.from({ length: 21 }, (_, n) => `src/f${n}.ts`);
    await expect(api.issues(BRANCH, paths)).rejects.toThrow();
    expect(fake.requests).toHaveLength(0);
  });

  it('reads an issue without hashes from a 0.16-0.17 server as null hashes and no CWE', async () => {
    const { api } = await setup({
      legacy: true,
      version: '0.17.3',
      issues: [issue(1, 'src/a.ts')],
      projects: [project],
      branches: [branch(BRANCH, 'main')],
    });
    const [got] = await api.issues(BRANCH, ['src/a.ts']);
    expect(got).toMatchObject({ fingerprint: null, lineHash: null, contextHash: null, cwe: [] });
    const [b] = await api.branches(PROJECT);
    expect(b!.lastScannerVersion).toBeNull();
  });

  it('reads the hashes, CWE and scanner version of a current server', async () => {
    const { api } = await setup({
      issues: [issue(1, 'src/a.ts')],
      branches: [branch(BRANCH, 'main')],
    });
    expect(await api.issues(BRANCH, ['src/a.ts'])).toMatchObject([
      { fingerprint: 'fp-1', lineHash: 'lh-1', contextHash: 'ch-1', cwe: [95], engine: 'eslint' },
    ]);
    expect((await api.branches(PROJECT))[0]!.lastScannerVersion).toBe('0.18.6');
  });

  it('maps the gate status of a branch, and null for one the server does not send', async () => {
    const { api } = await setup({
      branches: [branch(BRANCH, 'main', { gateStatus: 'failed' }), branch('other', 'feat')],
    });
    expect((await api.branches(PROJECT)).map((b) => b.gateStatus)).toEqual(['failed', null]);
  });

  describe('analysisGate', () => {
    const GATE = {
      status: 'failed',
      gate: { id: 'g1', name: 'Qualor way' },
      conditions: [
        { metric: 'new_coverage', operator: 'lt', threshold: 80, value: 61.5, status: 'failed' },
        { metric: 'new_issues', operator: 'gt', threshold: 0, value: null, status: 'no_value' },
      ],
      ignoredConditions: [],
      warnings: [],
    };

    it('returns the parsed gate result of an analysis', async () => {
      const { api } = await setup({ gateResults: { a1: GATE } });
      expect(await api.analysisGate('a1')).toEqual(GATE);
    });

    it('is null for a missing or a malformed gate result', async () => {
      const { api } = await setup({
        gateResults: {
          none: null,
          bad: { status: 'failed', conditions: 'x' },
          worse: { ...GATE, status: 'weird' },
        },
      });
      expect(await api.analysisGate('none')).toBeNull();
      expect(await api.analysisGate('bad')).toBeNull();
      expect(await api.analysisGate('worse')).toBeNull();
    });
  });

  describe('on 401', () => {
    it('reports the token expired once and retries once with the new token', async () => {
      const { fake, tokens, onExpired, api } = await setup();
      const old = fake.token;
      const p = api.version();
      fake.token = NEW;
      tokens.set({ serverUrl: fake.url, accessToken: NEW, kind: 'oauth' });
      await expect(p).resolves.toBe('0.18.6');
      expect(onExpired).toHaveBeenCalledTimes(1);
      expect(onExpired).toHaveBeenCalledWith(fake.url, old);
      expect(fake.requests).toHaveLength(2);
      expect(fake.requests.at(-1)!.headers.authorization).toBe(`Bearer ${NEW}`);
    });

    it('fails with 401 when the new token is refused too', async () => {
      const { fake, tokens, onExpired, api } = await setup();
      fake.token = NEW;
      const p = api.version();
      tokens.set({
        serverUrl: fake.url,
        accessToken: ['qlr_pat_', 'z'.repeat(32)].join(''),
        kind: 'pat',
      });
      await expect(p).rejects.toMatchObject({ status: 401, code: 'UNAUTHENTICATED' });
      expect(onExpired).toHaveBeenCalledTimes(1);
      expect(fake.requests).toHaveLength(2);
    });

    it('fails with 401 when no new token comes within the wait', async () => {
      const { fake, onExpired, api } = await setup();
      fake.token = NEW;
      await expect(api.version()).rejects.toMatchObject({ status: 401 });
      expect(onExpired).toHaveBeenCalledTimes(1);
      expect(fake.requests).toHaveLength(1);
    });

    it('sends nothing without a token', async () => {
      const { fake, tokens, onExpired, api } = await setup();
      tokens.set({ serverUrl: fake.url, accessToken: null, kind: 'pat' });
      await expect(api.version()).rejects.toMatchObject({ status: 401, code: 'NOT_SIGNED_IN' });
      expect(fake.requests).toHaveLength(0);
      expect(onExpired).not.toHaveBeenCalled();
    });
  });

  it('maps a problem to ApiError with status, code, cleaned title and detail, and Retry-After', async () => {
    const { fake, api } = await setup();
    fake.fail('transition', 429, 'RATE_LIMITED', {
      title: 'Too\u001b[31m many changes',
      detail: 'Slow\u200b down',
      headers: { 'retry-after': '7' },
    });
    const err = await api.transition('issue-1', 'wont_fix', 'x').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({
      status: 429,
      code: 'RATE_LIMITED',
      title: 'Too many changes',
      detail: 'Slow down',
      retryAfterMs: 7_000,
    });
  });

  it("reads the profile rows of one engine with the route's q, and keeps those a chain sets or whose scope changes the rule", async () => {
    const rows = [
      {
        ruleKey: 'qualor:a',
        active: true,
        severityOverride: null,
        scope: 'all',
        source: 'default',
      },
      {
        ruleKey: 'qualor:b',
        active: false,
        severityOverride: 'low',
        scope: 'all',
        source: 'profile',
      },
      {
        ruleKey: 'qualor:c',
        active: true,
        severityOverride: null,
        scope: 'main',
        source: 'inherited',
      },
      {
        ruleKey: 'eslint:x',
        active: false,
        severityOverride: null,
        scope: 'all',
        source: 'profile',
      },
      {
        ruleKey: 'qualor:d',
        active: true,
        severityOverride: null,
        scope: 'main',
        source: 'default',
      },
    ] as const;
    const { fake, api } = await setup({ profileRows: { p1: [...rows] }, pageSize: 3 });
    const got = await api.profileRows('p1', 'qualor:');
    expect(got.map((r) => r.ruleKey)).toEqual(['qualor:b', 'qualor:c', 'qualor:d']);
    expect(got[0]).toEqual({
      ruleKey: 'qualor:b',
      active: false,
      severityOverride: 'low',
      scope: 'all',
    });
    const query = (n: number) => new URL(fake.requests[n]!.url, 'http://x').searchParams;
    expect(query(0).get('scope')).toBe('default');
    expect(query(0).get('q')).toBe('qualor:');
    expect(query(1).get('q')).toBe('qualor:');
    expect(fake.requests).toHaveLength(2);
  });

  it('answers null for an unknown project key and an unknown rule', async () => {
    const { api } = await setup({ projects: [project] });
    await expect(api.projectByKey('nope')).resolves.toBeNull();
    await expect(api.rule('eslint:none', ORG)).resolves.toBeNull();
    await expect(api.projectByKey('demo')).resolves.toMatchObject({
      id: PROJECT,
      organizationId: ORG,
    });
  });

  it('reads a rule whose key has a colon', async () => {
    const { fake, api } = await setup({
      rules: {
        'eslint:no-eval': {
          key: 'eslint:no-eval',
          name: 'No eval',
          descriptionMd: null,
          helpUri: null,
        },
      },
    });
    await expect(api.rule('eslint:no-eval', ORG)).resolves.toMatchObject({ name: 'No eval' });
    expect(fake.requests[0]!.url).toContain(`organizationId=${ORG}`);
  });

  it('answers 404 for every project route when the project is not visible', async () => {
    const { api } = await setup({ projects: [project], visible: false });
    await expect(api.project(PROJECT)).rejects.toMatchObject({ status: 404 });
    await expect(api.branches(PROJECT)).rejects.toMatchObject({ status: 404 });
    await expect(api.issues(BRANCH, ['a'])).rejects.toMatchObject({ status: 404 });
  });

  it('finds branches by name, merge requests by their source branch', async () => {
    const { fake, api } = await setup({
      branches: [
        branch('b1', 'main'),
        branch('b2', 'feature'),
        branch('b3', 'mr-7', { kind: 'merge_request', mrSourceBranch: 'feature' }),
        branch('b4', 'other'),
      ],
    });
    expect((await api.branchesByName(PROJECT, 'feature')).map((b) => b.id)).toEqual(['b2', 'b3']);
    expect(fake.requests[0]!.url).toContain('name=feature');
    expect(await api.branches(PROJECT)).toHaveLength(4);
  });

  it('reads projects, by repository and the project profiles', async () => {
    const ref = { id: PROJECT, key: 'demo', name: 'Demo', organizationId: ORG };
    const { api } = await setup({
      projects: [project],
      repositories: { 'https://github.com/acme/demo': [ref] },
      projectProfiles: {
        [PROJECT]: [{ language: 'ts', profile: { id: 'p1', unknownRules: 'ignore' } }],
      },
      ai: { [ORG]: { enabled: true, explain: true, fix: true } },
    });
    expect(await api.projects(500)).toEqual([ref]);
    expect(await api.projectsByRepository('https://github.com/acme/demo')).toEqual([ref]);
    expect(await api.projectsByRepository('https://github.com/acme/none')).toEqual([]);
    expect(await api.project(PROJECT)).toEqual(project);
    expect(await api.projectProfiles(PROJECT)).toEqual([
      { language: 'ts', profile: { id: 'p1', unknownRules: 'ignore' } },
    ]);
    expect(await api.organizationAi(ORG)).toEqual({ enabled: true, explain: true, fix: true });
    expect(await api.organizationAi('other')).toEqual({
      enabled: false,
      explain: false,
      fix: false,
    });
  });

  it('marks an issue false positive through the transition route', async () => {
    const { fake, api } = await setup({ issues: [issue(1, 'src/a.ts')] });
    await api.transition('issue-1', 'false_positive', 'not reachable');
    expect(fake.state.issues[0]!.status).toBe('false_positive');
    const sent = fake.requests[0]!;
    expect(sent.method).toBe('POST');
    expect(JSON.parse(sent.body.toString('utf8'))).toEqual({
      to: 'false_positive',
      comment: 'not reachable',
    });
  });

  describe('AI explain', () => {
    it('starts a request with 202 and no Retry-After, then polls with Retry-After until it succeeds', async () => {
      const { fake, api } = await setup({ issues: [issue(1, 'src/a.ts')] });
      const started = await api.aiExplain('issue-1');
      expect(started.request.status).toBe('queued');
      expect(started.retryAfterMs).toBeNull();
      expect(JSON.parse(fake.requests[0]!.body.toString('utf8'))).toEqual({ refresh: false });
      const id = started.request.id;
      const first = await api.aiRequest(id);
      expect(first.request.status).toBe('queued');
      expect(first.retryAfterMs).toBe(2_000);
      expect((await api.aiRequest(id)).request.status).toBe('running');
      const done = await api.aiRequest(id);
      expect(done.retryAfterMs).toBeNull();
      expect(done.request).toMatchObject({
        status: 'succeeded',
        result: { kind: 'explain', summary: 'A summary', howToFix: 'A fix' },
      });
      // A succeeded one is answered from the cache with 200.
      expect((await api.aiExplain('issue-1')).request.status).toBe('succeeded');
    });
  });

  it('never puts the token in an error message', async () => {
    const { fake, tokens } = await setup();
    const dead = await serve((_q, r) => {
      r.end();
    });
    const url = dead.url;
    await new Promise<void>((resolve) => dead.server.close(() => resolve()));
    tokens.set({ serverUrl: url, accessToken: fake.token, kind: 'pat' });
    const api: ConnectedApi = httpConnectedApi({
      serverUrl: url,
      tokens,
      onExpired: () => undefined,
      timeoutMs: 1_000,
    });
    const err = (await api.version().catch((e: unknown) => e)) as Error;
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('UnreachableError');
    expect(err.message).not.toContain(fake.token);
    expect(String(err.stack)).not.toContain(fake.token);
  });

  describe('paged lists', () => {
    const lists: [string, (api: ConnectedApi) => Promise<unknown>][] = [
      ['issues', (api) => api.issues(BRANCH, ['src/a.ts'])],
      ['branches', (api) => api.branches(PROJECT)],
      ['branchesByName', (api) => api.branchesByName(PROJECT, 'x')],
      ['profileRows', (api) => api.profileRows('p1', 'qualor:')],
    ];
    async function endless(cursorAtPage: (n: number) => string | null) {
      let n = 0;
      const srv = await serve((_q, r) => {
        n += 1;
        json(r, 200, { items: [], nextCursor: cursorAtPage(n) });
      });
      const tokens = new TokenStore();
      const t = ['qlr_pat_', 'q'.repeat(32)].join('');
      tokens.set({ serverUrl: srv.url, accessToken: t, kind: 'pat' });
      const api = httpConnectedApi({ serverUrl: srv.url, tokens, onExpired: () => undefined });
      return { api, srv };
    }

    it.each(lists)('%s rejects when a cursor is left after the last page', async (_name, read) => {
      const { api, srv } = await endless((n) => String(n));
      const err = await read(api).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ApiError);
      expect(err).toMatchObject({
        status: 0,
        code: 'TOO_MANY_PAGES',
        title: 'The server returned more pages than the editor reads',
        detail: null,
        retryAfterMs: null,
      });
      expect(srv.requests).toHaveLength(MAX_ISSUE_PAGES);
    });

    it.each(lists)('%s resolves when the last allowed page has no cursor', async (_name, read) => {
      const { api, srv } = await endless((n) => (n < MAX_ISSUE_PAGES ? String(n) : null));
      await expect(read(api)).resolves.toEqual([]);
      expect(srv.requests).toHaveLength(MAX_ISSUE_PAGES);
    });
  });

  it('refuses a response larger than the limit without a token in the message', async () => {
    const big = await serve((_q, r) => {
      r.writeHead(200, { 'content-type': 'application/json' });
      r.end(JSON.stringify({ version: 'x'.repeat(9 * 1024 * 1024) }));
    });
    const tokens = new TokenStore();
    const t = ['qlr_pat_', 'q'.repeat(32)].join('');
    tokens.set({ serverUrl: big.url, accessToken: t, kind: 'pat' });
    const api = httpConnectedApi({ serverUrl: big.url, tokens, onExpired: () => undefined });
    const err = (await api.version().catch((e: unknown) => e)) as Error;
    expect(err.name).toBe('UnreachableError');
    expect(err.message).not.toContain(t);
  });

  it('keeps the server path prefix and answers an invalid body as INVALID_RESPONSE', async () => {
    const odd = await serve((_q, r) => json(r, 200, { nope: true }), { prefix: '/qualor' });
    const tokens = new TokenStore();
    const t = ['qlr_pat_', 'q'.repeat(32)].join('');
    tokens.set({ serverUrl: odd.url, accessToken: t, kind: 'pat' });
    const api = httpConnectedApi({ serverUrl: odd.url, tokens, onExpired: () => undefined });
    await expect(api.version()).rejects.toMatchObject({ code: 'INVALID_RESPONSE' });
    expect(odd.requests[0]!.url).toBe('/qualor/api/v0/system/version');
  });

  it('answers the delay and failure knobs of the fake', async () => {
    const { fake, api } = await setup();
    fake.delay('version', 30);
    fake.fail('version', 503, 'UNAVAILABLE', { count: 2 });
    await expect(api.version()).rejects.toMatchObject({ status: 503 });
    await expect(api.version()).rejects.toMatchObject({ status: 503 });
    await expect(api.version()).resolves.toBe('0.18.6');
  });
});

describe('signal (plan 0.18-4 Task 11)', () => {
  it('rejects a request in flight with an AbortError when its signal aborts', async () => {
    const { fake, api } = await setup();
    fake.delay('version', 3_000);
    const controller = new AbortController();
    const pending = api.version(controller.signal).catch((e: unknown) => e);
    await vi.waitFor(() => expect(fake.requests).toHaveLength(1));
    const started = Date.now();
    controller.abort();
    expect(await pending).toMatchObject({ name: 'AbortError' });
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it('ends the wait for a new token after a 401 at once, and sends no retry', async () => {
    const fake = await startFakeQualor(serve);
    const tokens = new TokenStore();
    tokens.set({ serverUrl: fake.url, accessToken: NEW, kind: 'pat' });
    const onExpired = vi.fn<(serverUrl: string, token: string) => void>();
    const api = httpConnectedApi({ serverUrl: fake.url, tokens, onExpired, tokenWaitMs: 60_000 });
    const controller = new AbortController();
    const pending = api.issues(BRANCH, ['src/a.ts'], controller.signal).catch((e: unknown) => e);
    await vi.waitFor(() => expect(onExpired).toHaveBeenCalledTimes(1));
    const started = Date.now();
    controller.abort();
    expect(await pending).toMatchObject({ name: 'AbortError' });
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(fake.requests).toHaveLength(1);
    tokens.dispose();
  });

  it('passes the signal of every method on', async () => {
    const { fake, api } = await setup();
    const controller = new AbortController();
    controller.abort();
    const s = controller.signal;
    const calls: Promise<unknown>[] = [
      api.version(s),
      api.projectByKey('k', s),
      api.projectsByRepository('https://h/a/b', s),
      api.project(PROJECT, s),
      api.projects(10, s),
      api.branchesByName(PROJECT, 'main', s),
      api.branches(PROJECT, s),
      api.projectProfiles(PROJECT, s),
      api.profileRows('p', 'qualor:', s),
      api.organizationAi(ORG, s),
      api.issues(BRANCH, ['src/a.ts'], s),
      api.rule('eslint:no-eval', ORG, s),
      api.transition('i', 'wont_fix', 'c', s),
      api.aiExplain('i', s),
      api.aiFix('i', s),
      api.aiRequest('r', s),
    ];
    for (const err of await Promise.all(calls.map((p) => p.catch((e: unknown) => e)))) {
      expect(err).toMatchObject({ name: 'AbortError' });
    }
    expect(fake.requests).toHaveLength(0);
  });

  it('counts the open issues of a branch by file and severity in one request', async () => {
    const issues = [
      issue(1, 'src/a.ts', { severity: 'low' }),
      issue(2, 'src/a.ts'),
      issue(3, 'src/b.ts'),
      issue(4, 'src/b.ts', { status: 'wont_fix' }),
    ];
    const { fake, api } = await setup({ issues });
    expect(await api.issueSummary(BRANCH, false)).toEqual({
      paths: [
        { key: 'src/a.ts', count: 2 },
        { key: 'src/b.ts', count: 1 },
      ],
      severities: [
        { key: 'low', count: 1 },
        { key: 'high', count: 2 },
      ],
    });
    expect(fake.requests).toHaveLength(1);
    const q = new URL(fake.requests[0]!.url, 'http://x').searchParams;
    expect(Object.fromEntries(q)).toEqual({
      branchId: BRANCH,
      status: 'open',
      limit: '1',
      facets: 'path,severity',
    });
  });

  it('counts the issues of new code only on request', async () => {
    const issues = [issue(1, 'a.ts', { inNewCode: true }), issue(2, 'b.ts')];
    const { fake, api } = await setup({ issues });
    expect((await api.issueSummary(BRANCH, true)).paths).toEqual([{ key: 'a.ts', count: 1 }]);
    expect(fake.requests[0]!.url).toContain('inNewCode=true');
    expect(await api.issuePage(BRANCH, { path: 'a.ts' }, true)).toMatchObject({
      issues: [{ id: 'issue-1' }],
    });
  });

  it('reads one page of a path or a severity, sorted by path, and says when it was cut', async () => {
    const issues = [3, 1, 2].map((n) =>
      issue(n, `src/${n}.ts`, { severity: n === 2 ? 'low' : 'high' }),
    );
    const { fake, api } = await setup({ issues, pageSize: 2 });
    const byPath = await api.issuePage(BRANCH, { path: 'src/' }, false);
    expect(byPath.issues.map((i) => i.path)).toEqual(['src/1.ts', 'src/2.ts']);
    expect(byPath.truncated).toBe(true);
    const bySeverity = await api.issuePage(BRANCH, { severity: 'low' }, false);
    expect(bySeverity).toMatchObject({ issues: [{ id: 'issue-2' }], truncated: false });
    expect(fake.requests).toHaveLength(2);
    const q = new URL(fake.requests[0]!.url, 'http://x').searchParams;
    expect(q.get('limit')).toBe('500');
    expect(q.get('sort')).toBe('path');
    expect(q.get('status')).toBe('open');
  });

  it('answers a server that refuses facets with its problem', async () => {
    const { api } = await setup({ legacy: true });
    await expect(api.issueSummary(BRANCH, false)).rejects.toMatchObject({ status: 422 });
  });
});
