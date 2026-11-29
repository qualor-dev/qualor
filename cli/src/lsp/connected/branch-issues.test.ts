import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { UnreachableError } from '../../server/http';
import { ApiError, type ConnectedApi, type ServerIssue } from './api';
import { branchIssues } from './branch-issues';
import type { BranchIssuesParams } from './protocol';

type Summary = Awaited<ReturnType<ConnectedApi['issueSummary']>>;
type Page = Awaited<ReturnType<ConnectedApi['issuePage']>>;

const ROOT = path.resolve('r');
const FOLDER = path.join(ROOT, 'app');

function issue(id: string, p: string, startLine: number | null = 1): ServerIssue {
  return {
    id,
    ruleKey: 'eslint:no-eval',
    engine: 'eslint',
    cwe: [],
    severity: 'high',
    status: 'open',
    message: 'm',
    path: p,
    startLine,
    startColumn: startLine === null ? null : 0,
    endLine: startLine,
    endColumn: startLine === null ? null : 4,
    fingerprint: null,
    lineHash: null,
    contextHash: null,
  };
}

function fakeApi(o: { summary?: Summary; page?: Page; fail?: unknown } = {}) {
  const issueSummary = vi.fn<ConnectedApi['issueSummary']>(() => {
    if (o.fail !== undefined) return Promise.reject(o.fail as Error);
    return Promise.resolve(o.summary ?? { paths: [], severities: [] });
  });
  const issuePage = vi.fn<ConnectedApi['issuePage']>(() => {
    if (o.fail !== undefined) return Promise.reject(o.fail as Error);
    return Promise.resolve(o.page ?? { issues: [], truncated: false });
  });
  return { api: { issueSummary, issuePage } as unknown as ConnectedApi, issueSummary, issuePage };
}

const ctx = (o: { exists?: (p: string) => boolean; root?: string; folderPath?: string } = {}) => ({
  branchId: 'b1',
  origin: 'https://q.test',
  folderPath: o.folderPath ?? ROOT,
  root: o.root ?? ROOT,
  signal: new AbortController().signal,
  exists: o.exists ?? (() => true),
});

const params = (o: Partial<BranchIssuesParams> = {}): BranchIssuesParams => ({
  folderUri: 'file:///r',
  groupBy: 'file',
  newCodeOnly: false,
  group: null,
  ...o,
});

describe('branchIssues groups', () => {
  it('file groups by count, then path', async () => {
    const { api } = fakeApi({
      summary: {
        paths: [
          { key: 'src/b.ts', count: 2 },
          { key: 'src/a.ts', count: 2 },
          { key: 'x.ts', count: 5 },
        ],
        severities: [
          { key: 'high', count: 4 },
          { key: 'low', count: 5 },
        ],
      },
    });
    expect(await branchIssues(api, params(), ctx())).toEqual({
      ok: true,
      kind: 'groups',
      branchId: 'b1',
      total: 9,
      groups: [
        { key: 'x.ts', count: 5 },
        { key: 'src/a.ts', count: 2 },
        { key: 'src/b.ts', count: 2 },
      ],
      rest: 0,
    });
  });

  it('groups with more than 100 files report the rest', async () => {
    const { api } = fakeApi({
      summary: {
        paths: [
          { key: 'a.ts', count: 400 },
          { key: 'b.ts', count: 300 },
        ],
        severities: [{ key: 'high', count: 1_000 }],
      },
    });
    expect(await branchIssues(api, params(), ctx())).toMatchObject({ total: 1_000, rest: 300 });
  });

  it('severity groups in severity order without empty ones', async () => {
    const { api } = fakeApi({
      summary: {
        paths: [],
        severities: [
          { key: 'info', count: 1 },
          { key: 'blocker', count: 2 },
          { key: 'high', count: 0 },
        ],
      },
    });
    expect(await branchIssues(api, params({ groupBy: 'severity' }), ctx())).toEqual({
      ok: true,
      kind: 'groups',
      branchId: 'b1',
      total: 3,
      groups: [
        { key: 'blocker', count: 2 },
        { key: 'info', count: 1 },
      ],
      rest: 0,
    });
  });

  it('newCodeOnly passes inNewCode', async () => {
    const { api, issueSummary, issuePage } = fakeApi();
    await branchIssues(api, params({ newCodeOnly: true }), ctx());
    expect(issueSummary).toHaveBeenCalledWith('b1', true, expect.anything());
    await branchIssues(api, params({ newCodeOnly: true, group: 'a.ts' }), ctx());
    expect(issuePage).toHaveBeenCalledWith('b1', { path: 'a.ts' }, true, expect.anything());
  });
});

describe('branchIssues of a group', () => {
  it('a file group keeps exact paths, sorted by line', async () => {
    const { api } = fakeApi({
      page: {
        issues: [
          issue('i1', 'src/a.ts', 9),
          issue('i2', 'src/a.ts', null),
          issue('i3', 'src/a.ts', 2),
          issue('i4', 'src/a.tsx', 1),
        ],
        truncated: false,
      },
    });
    const r = await branchIssues(api, params({ group: 'src/a.ts' }), ctx());
    expect(r).toMatchObject({ ok: true, kind: 'issues', branchId: 'b1', truncated: false });
    expect(r.ok && r.kind === 'issues' ? r.issues.map((i) => i.id) : []).toEqual([
      'i3',
      'i1',
      'i2',
    ]);
  });

  it('a severity group asks for the severity', async () => {
    const { api, issuePage } = fakeApi({
      page: { issues: [issue('i1', 'b.ts')], truncated: false },
    });
    const r = await branchIssues(api, params({ groupBy: 'severity', group: 'high' }), ctx());
    expect(issuePage).toHaveBeenCalledWith('b1', { severity: 'high' }, false, expect.anything());
    expect(r).toMatchObject({ ok: true, kind: 'issues' });
  });

  it('a group reads one page and says it was cut', async () => {
    const { api, issuePage } = fakeApi({
      page: { issues: [issue('i1', 'a.ts')], truncated: true },
    });
    expect(await branchIssues(api, params({ group: 'a.ts' }), ctx())).toMatchObject({
      truncated: true,
    });
    expect(issuePage).toHaveBeenCalledTimes(1);
  });

  it('a file group is not cut when files sharing its prefix filled the page', async () => {
    // The server lists by path: the rows of `a.ts` itself come before `a.ts.bak` and `a.tsx`.
    const cut = (last: string) =>
      fakeApi({ page: { issues: [issue('i1', 'a.ts'), issue('i2', last)], truncated: true } });
    const siblings = cut('a.tsx').api;
    expect(await branchIssues(siblings, params({ group: 'a.ts' }), ctx())).toMatchObject({
      truncated: false,
    });
    const own = cut('a.ts').api;
    expect(await branchIssues(own, params({ group: 'a.ts' }), ctx())).toMatchObject({
      truncated: true,
    });
    const severity = cut('a.tsx').api;
    expect(
      await branchIssues(severity, params({ groupBy: 'severity', group: 'high' }), ctx()),
    ).toMatchObject({ truncated: true });
  });

  it('uri is null outside the folder or for a missing file', async () => {
    const { api } = fakeApi({
      page: {
        issues: [issue('i1', 'app/x.ts'), issue('i2', 'lib/y.ts'), issue('i3', 'app/gone.ts')],
        truncated: false,
      },
    });
    const exists = (p: string) => !p.endsWith('gone.ts');
    const r = await branchIssues(
      api,
      params({ groupBy: 'severity', group: 'high' }),
      ctx({ folderPath: FOLDER, exists }),
    );
    const uris = r.ok && r.kind === 'issues' ? r.issues.map((i) => i.uri) : [];
    expect(uris).toEqual([pathToFileURL(path.join(ROOT, 'app/x.ts')).href, null, null]);
  });
});

describe('branchIssues failures', () => {
  it('an unreachable server', async () => {
    const { api } = fakeApi({ fail: new UnreachableError('x') });
    expect(await branchIssues(api, params(), ctx())).toEqual({
      ok: false,
      status: 0,
      code: 'UNREACHABLE',
      title: 'Cannot reach https://q.test',
    });
  });

  it.each([403, 422])("a %i problem gives the server's title", async (status) => {
    const { api } = fakeApi({ fail: new ApiError(status, 'PROBLEM', 'The title', null) });
    expect(await branchIssues(api, params({ group: 'a.ts' }), ctx())).toEqual({
      ok: false,
      status,
      code: 'PROBLEM',
      title: 'The title',
    });
  });

  it('an abort is rethrown', async () => {
    const abort = Object.assign(new Error('aborted'), { name: 'AbortError' });
    const { api } = fakeApi({ fail: abort });
    await expect(branchIssues(api, params(), ctx())).rejects.toBe(abort);
  });
});
