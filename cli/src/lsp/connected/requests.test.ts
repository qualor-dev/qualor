import { Lexer } from 'marked';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { json, useTestServers } from '../../../test/http';
import { startFakeQualor, type FakeIssue } from '../../../test/fake-qualor';
import { CliError, EXIT } from '../../errors';
import { UnreachableError } from '../../server/http';
import { httpConnectedApi, type ConnectedApi, type FixAnswer } from './api';
import { AI_DEADLINE_MS, AI_POLL_DEFAULT_MS, MAX_CACHED_PATHS } from './limits';
import {
  abortableSleep,
  aiAnswer,
  answerMarkdown,
  failure,
  InvalidParamsError,
  parseAiParams,
  parseBranchIssuesParams,
  parseRuleDescriptionParams,
  parseTransitionParams,
  RuleDescriptions,
  transition,
} from './requests';
import { TokenStore } from './tokens';

const serve = useTestServers();
const ORG = '00000000-0000-7000-8000-000000000002';
const BRANCH = '00000000-0000-7000-8000-000000000003';
const TRANSITION = {
  folderUri: 'file:///w',
  issueId: 'issue-1',
  status: 'false_positive',
} as const;

function issue(n: number): FakeIssue {
  return {
    id: `issue-${n}`,
    branchId: BRANCH,
    ruleKey: 'eslint:no-eval',
    engine: 'eslint',
    cwe: [95],
    severity: 'high',
    status: 'open',
    message: 'm',
    path: 'a.ts',
    startLine: 1,
    startColumn: 0,
    endLine: 1,
    endColumn: 4,
    fingerprint: null,
    lineHash: null,
    contextHash: null,
  };
}

async function setup(state: Parameters<typeof startFakeQualor>[1] = {}, signedIn = true) {
  const fake = await startFakeQualor(serve, { issues: [issue(1)], ...state });
  const tokens = new TokenStore();
  if (signedIn) tokens.set({ serverUrl: fake.url, accessToken: fake.token, kind: 'pat' });
  const api = httpConnectedApi({
    serverUrl: fake.url,
    tokens,
    onExpired: vi.fn(),
    tokenWaitMs: 50,
  });
  return { fake, tokens, api };
}

const explain = (
  api: ConnectedApi,
  issueId: string,
  signal: AbortSignal,
  o?: Parameters<typeof aiAnswer>[4],
) => aiAnswer(api, issueId, 'explain', signal, o);

const sleeper = () => {
  const waits: number[] = [];
  let clock = 0;
  return {
    waits,
    now: () => clock,
    sleep: (ms: number): Promise<void> => {
      waits.push(ms);
      clock += ms;
      return Promise.resolve();
    },
  };
};

afterEach(() => {
  vi.useRealTimers();
});

describe('RuleDescriptions', () => {
  const rule = {
    key: 'eslint:no-eval',
    name: 'No eval',
    descriptionMd: 'Avoid `eval`.\n\n<script>x()</script>',
    helpUri: 'https://eslint.org/docs/latest/rules/no-eval',
  };

  it('returns the rule name, its sanitised description and the help URI', async () => {
    const { api } = await setup({ rules: { 'eslint:no-eval': rule } });
    const r = await new RuleDescriptions().describe(api, ORG, 'eslint:no-eval');
    expect(r.title).toBe('No eval');
    expect(r.markdown).toContain('Avoid');
    expect(r.markdown).not.toContain('<script>');
    expect(r.helpUri).toBe('https://eslint.org/docs/latest/rules/no-eval');
  });

  it('falls back to the local help URI, then the qualor-rules page, on a 404 or without a connection', async () => {
    const { api } = await setup();
    const d = new RuleDescriptions();
    expect(await d.describe(api, ORG, 'eslint:eqeqeq')).toEqual({
      title: 'eslint:eqeqeq',
      markdown: null,
      helpUri: null,
    });
    d.noteHelpUri('eslint:eqeqeq', 'https://eslint.org/docs/latest/rules/eqeqeq');
    expect((await d.describe(null, null, 'eslint:eqeqeq')).helpUri).toBe(
      'https://eslint.org/docs/latest/rules/eqeqeq',
    );
    const q = await d.describe(null, null, 'qualor:js/sql-injection');
    expect(q.markdown).toBeNull();
    expect(q.helpUri).toMatch(/^https:\/\//);
  });

  it('answers only an http(s) help URI, from the server or a local finding (M-5)', async () => {
    const { api } = await setup({
      rules: {
        'eslint:bad': { ...rule, key: 'eslint:bad', helpUri: 'javascript:alert(1)' },
        'eslint:plain': { ...rule, key: 'eslint:plain', helpUri: 'http://docs.example.test/p' },
      },
    });
    const d = new RuleDescriptions();
    expect((await d.describe(api, ORG, 'eslint:bad')).helpUri).toBeNull();
    expect((await d.describe(api, ORG, 'eslint:plain')).helpUri).toBe('http://docs.example.test/p');
    // A local finding's link stands in for the refused one only when it is http(s) itself.
    d.noteHelpUri('eslint:bad', 'command:workbench.action.terminal.new');
    expect((await d.describe(api, ORG, 'eslint:bad')).helpUri).toBeNull();
    d.noteHelpUri('eslint:bad', 'https://eslint.org/docs/latest/rules/bad');
    expect((await d.describe(api, ORG, 'eslint:bad')).helpUri).toBe(
      'https://eslint.org/docs/latest/rules/bad',
    );
    d.noteHelpUri('eslint:gone', 'vscode://x');
    expect((await d.describe(null, null, 'eslint:gone')).helpUri).toBeNull();
  });

  it('caches a 404 and a server answer, but never a failure', async () => {
    const { fake, api } = await setup({ rules: { 'eslint:no-eval': rule } });
    const d = new RuleDescriptions();
    await d.describe(api, ORG, 'eslint:no-eval');
    await d.describe(api, ORG, 'eslint:no-eval');
    await d.describe(api, ORG, 'eslint:unknown');
    await d.describe(api, ORG, 'eslint:unknown');
    expect(fake.requests.filter((r) => r.url.includes('/rules/'))).toHaveLength(2);
    fake.fail('rule', 503, 'UNAVAILABLE');
    expect((await d.describe(api, ORG, 'eslint:other')).markdown).toBeNull();
    fake.state.rules['eslint:other'] = { ...rule, key: 'eslint:other', name: 'Other' };
    expect((await d.describe(api, ORG, 'eslint:other')).title).toBe('Other');
  });

  it('logs one debug line per failure state, never a token', async () => {
    const { fake, api } = await setup();
    const lines: string[] = [];
    const d = new RuleDescriptions((l) => lines.push(l));
    fake.fail('rule', 503, 'UNAVAILABLE', { count: 2 });
    await d.describe(api, ORG, 'a:1');
    await d.describe(api, ORG, 'a:2');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/GET .*rules.* 503/);
    expect(lines[0]).not.toContain(fake.token);
    fake.fail('rule', 500, 'BOOM');
    await d.describe(api, ORG, 'a:3');
    expect(lines).toHaveLength(2);
  });

  it('bounds the remembered help URIs and the cache', async () => {
    const { api } = await setup();
    const d = new RuleDescriptions();
    for (let i = 0; i < MAX_CACHED_PATHS + 5; i += 1) {
      d.noteHelpUri(`r:${i}`, `https://example.test/${i}`);
    }
    expect((await d.describe(null, null, 'r:0')).helpUri).toBeNull();
    expect((await d.describe(null, null, `r:${MAX_CACHED_PATHS + 4}`)).helpUri).toBe(
      `https://example.test/${MAX_CACHED_PATHS + 4}`,
    );
    for (let i = 0; i < MAX_CACHED_PATHS + 5; i += 1) await d.describe(api, ORG, `x:${i}`);
    expect(d.size()).toBeLessThanOrEqual(MAX_CACHED_PATHS);
  });
});

describe('transition', () => {
  it('marks an issue false positive with its comment', async () => {
    const { fake, api } = await setup();
    expect(await transition(api, { ...TRANSITION, comment: 'not a bug' }, fake.url)).toEqual({
      ok: true,
    });
    const sent = fake.requests.find((r) => r.url.includes('/transition'));
    expect(JSON.parse(sent?.body.toString('utf8') ?? '{}')).toEqual({
      to: 'false_positive',
      comment: 'not a bug',
    });
  });

  it.each([
    [403, 'INSUFFICIENT_SCOPE'],
    [409, 'INVALID_TRANSITION'],
    [422, 'COMMENT_REQUIRED'],
    [429, 'RATE_LIMITED'],
  ])('maps %i %s to ok false with the server title', async (status, code) => {
    const { fake, api } = await setup();
    fake.fail('transition', status, code);
    expect(await transition(api, { ...TRANSITION, comment: 'c' }, fake.url)).toEqual({
      ok: false,
      status,
      code,
      title: code,
    });
  });

  it('appends the cleaned detail', async () => {
    const { fake, api } = await setup();
    fake.fail('transition', 409, 'INVALID_TRANSITION', { detail: 'already closed' });
    expect(await transition(api, { ...TRANSITION, comment: 'c' }, fake.url)).toMatchObject({
      title: 'INVALID_TRANSITION: already closed',
    });
  });

  it('keeps a 404 for a project the caller lost', async () => {
    const { fake, api } = await setup();
    fake.state.visible = false;
    expect(await transition(api, { ...TRANSITION, comment: 'c' }, fake.url)).toMatchObject({
      ok: false,
      status: 404,
    });
  });
});

describe('failure', () => {
  const origin = 'https://q.test';

  it('maps a missing token to NOT_CONNECTED, not to a 401', async () => {
    const { fake, api } = await setup({}, false);
    expect(await transition(api, { ...TRANSITION, comment: 'c' }, fake.url)).toEqual({
      ok: false,
      status: 0,
      code: 'NOT_CONNECTED',
      title: 'Not connected to a Qualor server',
    });
  });

  it('maps an unreachable server', () => {
    expect(failure(new UnreachableError('cannot reach it'), origin)).toEqual({
      ok: false,
      status: 0,
      code: 'UNREACHABLE',
      title: 'Cannot reach https://q.test',
    });
  });

  it('maps an unreadable answer and any other error to a result, never a throw', async () => {
    const unreadable = {
      ok: false,
      status: 0,
      code: null,
      title: 'The server sent an answer the editor cannot read',
    };
    expect(failure(new RangeError('x'), origin)).toEqual(unreadable);
    expect(failure(new CliError(EXIT.SERVER, 'refused'), origin)).toEqual(unreadable);
    const srv = await serve((_req, res) => {
      json(res, 200, { nope: true });
    });
    const tokens = new TokenStore();
    tokens.set({
      serverUrl: srv.url,
      accessToken: ['qlr_pat_', 'a'.repeat(32)].join(''),
      kind: 'pat',
    });
    const api = httpConnectedApi({ serverUrl: srv.url, tokens, onExpired: vi.fn() });
    const r = await explain(api, 'issue-1', new AbortController().signal, { origin });
    expect(r).toEqual(unreadable);
  });
});

describe('explain', () => {
  const live = () => new AbortController().signal;
  const done = {
    id: 'c1',
    issueId: 'issue-1',
    status: 'succeeded',
    error: null,
    result: { kind: 'explain', summary: 'Sum', explanation: 'Why', howToFix: 'Do' },
  } as const;

  it('returns a cached explanation from a 200 at once', async () => {
    const { fake, api } = await setup();
    fake.state.aiRequests['c1'] = { ...done };
    const s = sleeper();
    expect(await explain(api, 'issue-1', live(), s)).toEqual({
      ok: true,
      markdown: '**Sum**\n\nWhy\n\n**How to fix**\n\nDo',
    });
    expect(s.waits).toEqual([]);
  });

  it('polls honouring Retry-After until it succeeds', async () => {
    const { fake, api } = await setup();
    const s = sleeper();
    const r = await explain(api, 'issue-1', live(), s);
    expect(r).toMatchObject({ ok: true });
    // The 202 sends no Retry-After; the fake's polls (queued, running) send 2 s, the last none.
    expect(s.waits).toEqual([AI_POLL_DEFAULT_MS, 2_000, 2_000]);
    expect(fake.requests.filter((q) => q.url.includes('/ai-requests/'))).toHaveLength(3);
  });

  it('waits what the poll says, clamped to 1 s .. 10 s, else the default', async () => {
    const { api } = await setup();
    const answers = [1_000, 5_000, 10_000, null];
    const stub: ConnectedApi = {
      ...api,
      aiExplain: () =>
        Promise.resolve({
          request: { id: 'r', status: 'queued', error: null, result: null },
          retryAfterMs: null,
        }),
      aiRequest: () => {
        const next = answers.shift();
        const succeeded = answers.length === 0;
        return Promise.resolve({
          request: {
            id: 'r',
            status: succeeded ? 'succeeded' : 'running',
            error: null,
            result: succeeded
              ? { kind: 'explain', summary: 's', explanation: 'e', howToFix: 'h' }
              : null,
          },
          retryAfterMs: next ?? null,
        });
      },
    };
    const s = sleeper();
    await explain(stub, 'issue-1', live(), s);
    expect(s.waits).toEqual([AI_POLL_DEFAULT_MS, 1_000, 5_000, 10_000]);
  });

  it.each([
    [
      ['0', '60'],
      [1_000, 10_000],
    ],
    [
      ['5', '3'],
      [5_000, 3_000],
    ],
  ])('waits what the poll header says, clamped (%j)', async (headers, expected) => {
    const { api } = await setup({ aiRetryAfter: headers });
    const s = sleeper();
    expect(await explain(api, 'issue-1', live(), s)).toMatchObject({ ok: true });
    // After the 202 (no header) the default; then each poll's clamped header.
    expect(s.waits).toEqual([AI_POLL_DEFAULT_MS, ...expected]);
  });

  it('keeps a summary with markup and newlines one strong token', () => {
    const md = answerMarkdown({
      id: 'r',
      status: 'succeeded',
      error: null,
      result: {
        kind: 'explain',
        summary: 'Use **bold** and _x_ `code` [l](http://x)\n\n# Head\n- item',
        explanation: 'Why',
        howToFix: 'Do',
      },
    });
    expect(md.ok).toBe(true);
    const tokens = Lexer.lex('markdown' in md ? md.markdown : '').filter((t) => t.type !== 'space');
    expect(tokens.map((t) => t.type)).toEqual(['paragraph', 'paragraph', 'paragraph', 'paragraph']);
    const first = tokens[0];
    const inline = first !== undefined && 'tokens' in first ? (first.tokens ?? []) : [];
    expect(inline.map((t) => t.type)).toEqual(['strong']);
    expect(inline[0]).toMatchObject({ type: 'strong' });
    const strong = inline[0] as { tokens: { type: string }[] };
    // The sanitiser keeps code spans and (checked) links; nothing structural can appear.
    const allowed = new Set(['text', 'escape', 'codespan', 'link']);
    expect(strong.tokens.every((t) => allowed.has(t.type))).toBe(true);
  });

  it('sanitises the answer', async () => {
    const { fake, api } = await setup();
    fake.state.aiRequests['c1'] = {
      ...done,
      result: { ...done.result, explanation: '<script>x()</script>ok' },
    };
    const r = await explain(api, 'issue-1', live(), sleeper());
    expect('markdown' in r && r.markdown).not.toContain('<script>');
  });

  it('gives up after 120 s with TIMEOUT', async () => {
    const { api } = await setup();
    let clock = 0;
    const r = await explain(api, 'issue-1', live(), {
      now: () => clock,
      sleep: () => {
        clock += AI_DEADLINE_MS;
        return Promise.resolve();
      },
    });
    expect(r).toEqual({
      ok: false,
      status: 0,
      code: 'TIMEOUT',
      title: 'The AI assistant did not answer within 120 s',
    });
  });

  it('stops polling when the request is cancelled', async () => {
    const { fake, api } = await setup();
    const ac = new AbortController();
    const run = explain(api, 'issue-1', ac.signal, {
      sleep: () => {
        ac.abort();
        return Promise.resolve();
      },
    });
    await expect(run).rejects.toMatchObject({ name: 'AbortError' });
    expect(fake.requests.filter((q) => q.url.includes('/ai-requests/'))).toHaveLength(0);
  });

  it('does not even post when already cancelled', async () => {
    const { fake, api } = await setup();
    const ac = new AbortController();
    ac.abort();
    await expect(explain(api, 'issue-1', ac.signal)).rejects.toMatchObject({
      name: 'AbortError',
    });
    expect(fake.requests).toHaveLength(0);
  });

  it('reports a failed AI request with its error code', async () => {
    const { api } = await setup();
    const failing: ConnectedApi = {
      ...api,
      aiExplain: () =>
        Promise.resolve({
          request: {
            id: 'f1',
            status: 'failed',
            error: { code: 'LLM_FAILED' },
            result: null,
          },
          retryAfterMs: null,
        }),
    };
    expect(await explain(failing, 'issue-1', live(), sleeper())).toEqual({
      ok: false,
      status: 200,
      code: 'LLM_FAILED',
      title: 'The AI assistant could not answer (LLM_FAILED)',
    });
  });

  it('is answered with the request already in flight for the issue', async () => {
    const { fake, api } = await setup();
    await api.aiExplain('issue-1');
    await api.aiExplain('issue-1');
    expect(Object.keys(fake.state.aiRequests)).toHaveLength(1);
  });

  it.each([
    [409, 'AI_DISABLED'],
    [409, 'AI_NOT_ELIGIBLE'],
    [429, 'AI_QUOTA_EXCEEDED'],
    [429, 'RATE_LIMITED'],
  ])('maps %i %s from the explain request', async (status, code) => {
    const { fake, api } = await setup();
    fake.fail('aiExplain', status, code);
    expect(await explain(api, 'issue-1', live(), sleeper())).toEqual({
      ok: false,
      status,
      code,
      title: code,
    });
  });

  it('maps a poll that answers 503 to a result', async () => {
    const { fake, api } = await setup();
    fake.fail('aiRequest', 503, 'UNAVAILABLE');
    expect(await explain(api, 'issue-1', live(), sleeper())).toMatchObject({
      ok: false,
      status: 503,
    });
  });
});

describe('aiAnswer for a fix', () => {
  const live = () => new AbortController().signal;
  const fixed: FixAnswer = {
    kind: 'fix',
    status: 'fixed',
    startLine: 3,
    endLine: 4,
    original: ['const a = eval(x);', 'use(a);'],
    replacement: ['const a = JSON.parse(x);', 'use(a);'],
    explanation: 'Parse the text instead of running it',
  };
  const unreadable = {
    ok: false,
    status: 0,
    code: null,
    title: 'The server sent an answer the editor cannot read',
  };
  const ask = async (result: unknown) => {
    const { fake, api } = await setup();
    fake.state.fixResult = result as never;
    return aiAnswer(api, 'issue-1', 'fix', live(), sleeper());
  };

  it('answers a fixed result', async () => {
    const { fake, api } = await setup({ fixResult: fixed });
    const s = sleeper();
    expect(await aiAnswer(api, 'issue-1', 'fix', live(), s)).toEqual({
      ok: true,
      explanation: 'Parse the text instead of running it',
      fix: {
        startLine: 3,
        endLine: 4,
        original: ['const a = eval(x);', 'use(a);'],
        replacement: ['const a = JSON.parse(x);', 'use(a);'],
      },
    });
    const post = fake.requests.find((q) => q.method === 'POST')!;
    expect(post.url).toBe('/api/v0/issues/issue-1/ai/fix');
    expect(JSON.parse(post.body.toString('utf8'))).toEqual({ refresh: false });
  });

  it('keeps an original line that ends with a lone \\r, as a snippet line split on \\r?\\n can', async () => {
    const r = await ask({ ...fixed, original: ['const a = eval(x);', 'use(a);\r'] });
    expect(r).toMatchObject({ ok: true, fix: { original: ['const a = eval(x);', 'use(a);\r'] } });
  });

  it('answers a not-applicable result with fix null', async () => {
    const r = await ask({ kind: 'fix', status: 'not_applicable', explanation: 'Needs a design' });
    expect(r).toEqual({ ok: true, explanation: 'Needs a design', fix: null });
  });

  it('keeps an explain and a fix of one issue apart', async () => {
    const { fake, api } = await setup({ fixResult: fixed });
    await explain(api, 'issue-1', live(), sleeper());
    expect(await aiAnswer(api, 'issue-1', 'fix', live(), sleeper())).toMatchObject({
      ok: true,
      fix: { startLine: 3 },
    });
    expect(Object.values(fake.state.aiRequests).map((r) => r.feature)).toEqual(['explain', 'fix']);
  });

  it.each([
    ['16 original lines', { ...fixed, startLine: 1, endLine: 16, original: Array(16).fill('a') }],
    ['31 replacement lines', { ...fixed, replacement: Array(31).fill('a') }],
    ['a 401-character line', { ...fixed, replacement: ['a'.repeat(401), 'b'] }],
    ['a 401-character original line', { ...fixed, original: ['a'.repeat(401), 'b'] }],
    ['a replacement line holding \\r', { ...fixed, replacement: ['const a = 1;\r', 'use(a);'] }],
    ['an original line holding \\n', { ...fixed, original: ['const a = eval(x);\nuse(a);', 'b'] }],
    ['an endLine that does not match the original', { ...fixed, endLine: 9 }],
    ['an endLine before the startLine', { ...fixed, startLine: 5, endLine: 4, original: [] }],
    ['a startLine of 0', { ...fixed, startLine: 0, endLine: 1 }],
    ['an explanation of 4 001 characters', { ...fixed, explanation: 'e'.repeat(4_001) }],
    ['an explain result', { kind: 'explain', summary: 's', explanation: 'e', howToFix: 'h' }],
  ])('refuses a fix answer with %s as unreadable', async (_name, result) => {
    expect(await ask(result)).toEqual(unreadable);
  });

  it('takes the bounds themselves: 15 original lines, 30 replacement lines, 400 characters', async () => {
    const r = await ask({
      ...fixed,
      startLine: 2,
      endLine: 16,
      original: Array(15).fill('o'.repeat(400)),
      replacement: Array(30).fill('r'),
      explanation: 'e'.repeat(4_000),
    });
    expect(r).toMatchObject({ ok: true, fix: { startLine: 2, endLine: 16 } });
  });

  it('refuses a fix result for an explain request as unreadable', async () => {
    const { fake, api } = await setup();
    fake.state.aiRequests['c1'] = {
      id: 'c1',
      issueId: 'issue-1',
      status: 'succeeded',
      error: null,
      result: fixed,
    };
    expect(await explain(api, 'issue-1', live(), sleeper())).toEqual(unreadable);
  });

  it.each([
    [409, 'AI_DISABLED'],
    [429, 'AI_QUOTA_EXCEEDED'],
  ])('maps %i %s from the fix request to the server title', async (status, code) => {
    const { fake, api } = await setup();
    fake.fail('aiFix', status, code);
    expect(await aiAnswer(api, 'issue-1', 'fix', live(), sleeper())).toEqual({
      ok: false,
      status,
      code,
      title: code,
    });
  });
});

describe('abortableSleep', () => {
  it('resolves after the wait and leaves no timer', async () => {
    vi.useFakeTimers();
    const p = abortableSleep(1_000, new AbortController().signal);
    await vi.advanceTimersByTimeAsync(1_000);
    await p;
    expect(vi.getTimerCount()).toBe(0);
  });

  it('rejects with an AbortError at once on abort and clears its timer', async () => {
    vi.useFakeTimers();
    const ac = new AbortController();
    const caught = abortableSleep(60_000, ac.signal).catch((e: unknown) => e);
    ac.abort();
    expect(await caught).toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('rejects at once for a signal that is already aborted', async () => {
    vi.useFakeTimers();
    const ac = new AbortController();
    ac.abort();
    await expect(abortableSleep(1_000, ac.signal)).rejects.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe('params', () => {
  const ISSUE_ID = '00000000-0000-7000-8000-0000000000a1';
  const VALID = { folderUri: 'file:///w', issueId: ISSUE_ID, status: 'wont_fix', comment: 'c' };
  const invalid = (fn: () => unknown): string => {
    try {
      fn();
    } catch (e) {
      expect(e).toBeInstanceOf(InvalidParamsError);
      return (e as InvalidParamsError).message;
    }
    throw new Error('did not throw');
  };

  it('accepts the shapes the extension sends, and extra keys of a newer one', () => {
    expect(parseRuleDescriptionParams({ folderUri: 'file:///w', ruleKey: 'a:b' })).toEqual({
      folderUri: 'file:///w',
      ruleKey: 'a:b',
    });
    expect(
      parseAiParams({ folderUri: 'f', issueId: ISSUE_ID, feature: 'explain', extra: 1 }),
    ).toEqual({ folderUri: 'f', issueId: ISSUE_ID, feature: 'explain' });
    expect(parseTransitionParams({ ...VALID, later: true })).toEqual(VALID);
    expect(parseTransitionParams({ ...VALID, comment: 'c'.repeat(2_000) }).comment).toHaveLength(
      2_000,
    );
    expect(
      parseRuleDescriptionParams({ folderUri: 'f', ruleKey: 'r'.repeat(553) }).ruleKey,
    ).toHaveLength(553);
  });

  it('parses a fix request and refuses an unknown feature', () => {
    const p = { folderUri: 'f', issueId: ISSUE_ID };
    expect(parseAiParams({ ...p, feature: 'fix' })).toEqual({ ...p, feature: 'fix' });
    invalid(() => parseAiParams({ ...p, feature: 'triage' }));
  });

  it('holds ids, comments and rule keys to the server routes: a uuid, at most 2 000 storable characters, 1 to 553', () => {
    const bad: Array<() => unknown> = [
      () => parseTransitionParams({ ...VALID, issueId: 'issue-1' }),
      () => parseTransitionParams({ ...VALID, comment: 'c'.repeat(2_001) }),
      () => parseTransitionParams({ ...VALID, comment: 'a\u0000b' }),
      () => parseTransitionParams({ ...VALID, comment: 'a\ud800b' }),
      () => parseTransitionParams({ ...VALID, status: 'resolved' }),
      () => parseAiParams({ folderUri: 'f', issueId: 'x', feature: 'explain' }),
      () => parseRuleDescriptionParams({ folderUri: 'f', ruleKey: '' }),
      () => parseRuleDescriptionParams({ folderUri: 'f', ruleKey: 'r'.repeat(554) }),
      () => parseRuleDescriptionParams({ folderUri: 'f', ruleKey: 'a\u0000b' }),
    ];
    const messages = bad.map((fn) => invalid(fn));
    expect(messages).toHaveLength(bad.length);
    for (const message of messages) expect(message).not.toBe('');
  });

  it('rejects bad params with a short message that echoes nothing', () => {
    const secret = ['qlr_pat_', 's'.repeat(32)].join('');
    const m1 = invalid(() => parseAiParams({ folderUri: 'f', issueId: secret, feature: 'fix' }));
    const m2 = invalid(() => parseRuleDescriptionParams(null));
    const m3 = invalid(() => parseTransitionParams({ ...VALID, status: secret }));
    for (const m of [m1, m2, m3]) {
      expect(m).not.toContain(secret);
      expect(m.length).toBeLessThan(80);
    }
  });

  it('parses the params of qualor/branchIssues', () => {
    const ok = { folderUri: 'f', groupBy: 'file', newCodeOnly: false, group: null } as const;
    expect(parseBranchIssuesParams({ ...ok, extra: 1 })).toEqual(ok);
    expect(parseBranchIssuesParams({ ...ok, group: 'g'.repeat(1_024) }).group).toHaveLength(1_024);
    expect(parseBranchIssuesParams({ ...ok, groupBy: 'severity', group: 'blocker' }).group).toBe(
      'blocker',
    );
    const bad = [
      { ...ok, groupBy: 'rule' },
      { ...ok, newCodeOnly: 'yes' },
      { ...ok, group: 'g'.repeat(1_025) },
      { ...ok, groupBy: 'severity', group: 'urgent' },
      { ...ok, group: undefined },
    ];
    for (const p of bad) expect(() => parseBranchIssuesParams(p)).toThrow(InvalidParamsError);
  });
});
