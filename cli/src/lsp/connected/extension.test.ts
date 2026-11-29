import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { contextHash, lineHash, splitSourceLines } from '@qualor/shared';
import {
  CancellationTokenSource,
  ErrorCodes,
  LSPErrorCodes,
  ResponseError,
} from 'vscode-languageserver';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  startFakeQualor,
  type FakeBranch,
  type FakeIssue,
  type FakeQualor,
  type FakeQualorState,
} from '../../../test/fake-qualor';
import { useTestServers } from '../../../test/http';
import { startInProcessLsp, type TestLsp } from '../../../test/lsp-client';
import { useTempDirs } from '../../../test/tmp';
import type { AnalyzeFileResult, analyzeFile } from '../analyze-file';
import type { QualorDiagnosticData } from '../diagnostics';
import type { LspHost } from '../host';
import { DEFAULT_SETTINGS } from '../settings';
import type { ProjectInfo } from './api';
import { connectedExtension, portOf } from './extension';
import type { GitProbe } from './git';
import { ConnectedMode } from './mode';
import type { QualorBinding, SelectProjectParams } from './protocol';

// Assembled at run time, so the repository's own Gitleaks check finds no fake secret here.
const TOKEN = ['qlr_pat_', 'a'.repeat(32)].join('');
const PROJECT = '00000000-0000-7000-8000-000000000001';
const OTHER = '00000000-0000-7000-8000-000000000011';
const ORG = '00000000-0000-7000-8000-000000000002';
const FEAT = '00000000-0000-7000-8000-000000000003';
const FEAT_OTHER = '00000000-0000-7000-8000-000000000013';
const ISSUE = '00000000-0000-7000-8000-0000000000a1';
const KEY = 'acme/x';
const REL = 'src/a.ts';
const SOURCE = ['const a = 1;', 'eval(x);', 'const b = 2;'].join('\n');
const LINES = splitSourceLines(SOURCE);
const REMOTE = 'https://git.example.com/acme/x.git';

const serve = useTestServers();
const tmp = useTempDirs();

const projectOf = (id: string, key: string): ProjectInfo => ({
  id,
  key,
  name: `Name ${key}`,
  organizationId: ORG,
  mainBranchName: 'main',
  permissions: ['ai.use'],
});

const branchOf = (id: string, projectId: string): FakeBranch => ({
  id,
  projectId,
  kind: 'branch',
  name: 'feat',
  isMain: false,
  mrSourceBranch: null,
  lastAnalysisId: 'analysis-1',
  lastAnalyzedAt: '2026-11-20T10:00:00.000Z',
  lastScannerVersion: '0.18.6',
});

const serverIssue = (): FakeIssue => ({
  id: ISSUE,
  branchId: FEAT,
  ruleKey: 'eslint:no-eval',
  engine: 'eslint',
  cwe: [95],
  severity: 'high',
  status: 'open',
  message: 'eval is evil',
  path: REL,
  startLine: 2,
  startColumn: 1,
  endLine: 2,
  endColumn: 8,
  fingerprint: 'fp-1',
  lineHash: lineHash(LINES, 2, 2),
  contextHash: contextHash(LINES, 2, 2),
});

async function startServer(state: Partial<FakeQualorState> = {}): Promise<FakeQualor> {
  const fake = await startFakeQualor(serve, {
    projects: [projectOf(PROJECT, KEY)],
    branches: [branchOf(FEAT, PROJECT)],
    issues: [serverIssue()],
    ai: { [ORG]: { enabled: true, explain: true } },
    ...state,
  });
  fake.token = TOKEN;
  return fake;
}

const stubGit = (remote: string | null = null): GitProbe => ({
  branch: () => Promise.resolve('feat'),
  remote: () => Promise.resolve(remote),
});

/** What analyzeFile answers: in scope, nothing found; every call counted. */
function countingAnalyze() {
  const state = { calls: 0 };
  const analyze: typeof analyzeFile = () => {
    state.calls += 1;
    const result: AnalyzeFileResult = {
      inScope: true,
      file: { language: 'typescript', kind: 'main' },
      findings: [],
      skipped: [],
      timingsMs: {},
      warnings: [],
    };
    return Promise.resolve(result);
  };
  return { state, analyze };
}

let repo: string;
let REPO_URI: string;
let A_TS: string;
let lsp: TestLsp | null = null;
const counting = countingAnalyze();

beforeEach(() => {
  repo = tmp('qualor-ext-');
  mkdirSync(path.join(repo, 'src'));
  writeFileSync(path.join(repo, REL), SOURCE);
  REPO_URI = pathToFileURL(repo).href;
  A_TS = pathToFileURL(path.join(repo, REL)).href;
  counting.state.calls = 0;
});

afterEach(async () => {
  const l = lsp;
  lsp = null;
  if (l !== null) await l.shutdownAndExit();
  vi.restoreAllMocks();
});

async function start(fake: FakeQualor, o: { git?: GitProbe; projectKey?: string | null } = {}) {
  const l = await startInProcessLsp({
    flags: { enginesDir: null, rulesDir: null },
    deps: {
      extension: connectedExtension({
        git: o.git ?? stubGit(),
        ownVersion: '0.18.6',
        tokenWaitMs: 200,
        serverWaitMs: 2_000,
      }),
      analyze: counting.analyze,
    },
  });
  lsp = l;
  await l.initialize({
    folders: [REPO_URI],
    settings: {
      serverUrl: fake.url,
      ...(o.projectKey !== null && { projectKey: o.projectKey ?? KEY }),
    },
  });
  return l;
}

/**
 * Bindings until `done` holds (F7: the first one a client sees can race the settings pull and the
 * token), within the client's default 10 s. None of them was `local`: the folder has a server URL.
 */
async function bindingUntil(
  l: TestLsp,
  done: (b: QualorBinding) => boolean,
): Promise<QualorBinding> {
  const seen: QualorBinding[] = [];
  for (;;) {
    const b = (await l.nextNotification('qualor/binding')) as QualorBinding;
    seen.push(b);
    if (done(b)) {
      expect(seen.filter((x) => x.state === 'local')).toEqual([]);
      return b;
    }
  }
}

describe('connectedExtension over LSP', () => {
  it('shows a server issue with its id after setToken, offers triage, and hides it after a false positive', async () => {
    const fake = await startServer();
    const l = await start(fake);
    l.onRequest('qualor/selectProject', () => {
      throw new Error('selectProject was not expected');
    });
    await l.notify('qualor/setToken', { serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    expect(await bindingUntil(l, (b) => b.state === 'connected')).toMatchObject({
      state: 'connected',
      branch: { source: 'branch' },
    });
    await l.open(A_TS, 'typescript', SOURCE);
    const [d] = await l.pullUntil(A_TS, (ds) => ds.length > 0);
    expect(d!.data).toMatchObject({ origin: 'server', issueId: ISSUE });
    expect((await l.codeActions(A_TS, [d!])).map((a) => a.command?.command)).toEqual(
      expect.arrayContaining(['qualor.showRule', 'qualor.markFalsePositive', 'qualor.markWontFix']),
    );
    const analysed = counting.state.calls;
    expect(analysed).toBeGreaterThan(0);
    expect(
      await l.request('qualor/transition', {
        folderUri: REPO_URI,
        issueId: ISSUE,
        status: 'false_positive',
        comment: 'test data',
      }),
    ).toEqual({ ok: true });
    expect(await l.pullUntil(A_TS, (ds) => ds.length === 0)).toEqual([]);
    expect(l.serverRequests.map((r) => r.method)).not.toContain('qualor/selectProject');
    // Only the server's data changed: the document is not analysed again.
    expect(counting.state.calls).toBe(analysed);
  });

  it('asks qualor/selectProject when the remote matches two projects, and binds the answer', async () => {
    const fake = await startServer({
      projects: [projectOf(PROJECT, KEY), projectOf(OTHER, 'acme/y')],
      branches: [branchOf(FEAT, PROJECT), branchOf(FEAT_OTHER, OTHER)],
      repositories: {
        [REMOTE]: [
          { id: PROJECT, key: KEY, name: 'Name acme/x', organizationId: ORG },
          { id: OTHER, key: 'acme/y', name: 'Name acme/y', organizationId: ORG },
        ],
      },
    });
    const l = await start(fake, { git: stubGit(REMOTE), projectKey: null });
    const asked: SelectProjectParams[] = [];
    l.onRequest('qualor/selectProject', (p) => {
      asked.push(p as SelectProjectParams);
      return { projectId: (p as SelectProjectParams).candidates[1]!.id };
    });
    await l.notify('qualor/setToken', { serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    const b = await bindingUntil(l, (x) => x.state === 'connected');
    expect(b.project).toMatchObject({ id: OTHER, key: 'acme/y' });
    expect(asked).toHaveLength(1);
    expect(asked[0]!.candidates.map((c) => c.id)).toEqual([PROJECT, OTHER]);
  });

  it('answers qualor/ai for a fix and offers the fix action where the organisation has it on', async () => {
    const fake = await startServer({
      ai: { [ORG]: { enabled: true, explain: true, fix: true } },
      aiRequests: {
        'fix-1': {
          id: 'fix-1',
          issueId: ISSUE,
          feature: 'fix',
          status: 'succeeded',
          error: null,
          result: {
            kind: 'fix',
            status: 'fixed',
            startLine: 2,
            endLine: 2,
            original: ['eval(x);'],
            replacement: ['run(x);'],
            explanation: 'Do not eval',
          },
        },
      },
    });
    const l = await start(fake);
    await l.notify('qualor/setToken', { serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    await bindingUntil(l, (b) => b.state === 'connected' && b.aiAvailable);
    expect(
      await l.request('qualor/ai', { folderUri: REPO_URI, issueId: ISSUE, feature: 'fix' }),
    ).toEqual({
      ok: true,
      explanation: 'Do not eval',
      fix: { startLine: 2, endLine: 2, original: ['eval(x);'], replacement: ['run(x);'] },
    });
    await l.open(A_TS, 'typescript', SOURCE);
    const [d] = await l.pullUntil(A_TS, (ds) => ds.length > 0);
    const fix = (await l.codeActions(A_TS, [d!])).find(
      (a) => a.command?.command === 'qualor.suggestFix',
    );
    expect(fix?.command?.arguments).toEqual([d!.data, { uri: A_TS, line: d!.range.start.line }]);
    lsp = null;
    expect(await l.shutdownAndExit()).toBe(0);
  });

  it('cancels qualor/ai with $/cancelRequest', async () => {
    const fake = await startServer({ aiRetryAfter: ['10'] });
    const l = await start(fake);
    await l.notify('qualor/setToken', { serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    await bindingUntil(l, (b) => b.state === 'connected' && b.aiAvailable);
    const polls = () => fake.requests.filter((r) => r.url.startsWith('/api/v0/ai-requests/'));
    const source = new CancellationTokenSource();
    const pending = l.request(
      'qualor/ai',
      { folderUri: REPO_URI, issueId: ISSUE, feature: 'explain' },
      source.token,
    );
    // The first poll found the request waiting; the next one is 10 s away.
    await vi.waitFor(() => expect(polls()).toHaveLength(1), { timeout: 8_000 });
    source.cancel();
    await expect(pending).rejects.toMatchObject({ code: LSPErrorCodes.RequestCancelled });
    const after = polls().length;
    lsp = null;
    expect(await l.shutdownAndExit()).toBe(0);
    expect(polls()).toHaveLength(after);
  });

  it('answers InvalidParams to a transition with a malformed issue id', async () => {
    const fake = await startServer();
    const l = await start(fake);
    await expect(
      l.request('qualor/transition', {
        folderUri: REPO_URI,
        issueId: 'x',
        status: 'false_positive',
        comment: 'c',
      }),
    ).rejects.toMatchObject({ code: ErrorCodes.InvalidParams });
  });

  it('answers a transition for a folder without a token as a failure result, not an error', async () => {
    const fake = await startServer();
    const l = await start(fake);
    expect(
      await l.request('qualor/transition', {
        folderUri: REPO_URI,
        issueId: ISSUE,
        status: 'wont_fix',
        comment: 'c',
      }),
    ).toMatchObject({ ok: false });
  });
});

/** A host whose connection records what the extension registers and sends. */
function stubHost(repoRoot: string) {
  const requests = new Map<string, (p: unknown, t: unknown) => unknown>();
  const sent: Array<{ method: string; params: unknown; token: unknown }> = [];
  const warnings: string[] = [];
  const keys = new Set<string>();
  const folder = {
    uri: pathToFileURL(repoRoot).href,
    path: repoRoot,
    root: repoRoot,
    settings: DEFAULT_SETTINGS,
    settingsReady: true,
    config: { kind: 'ok', config: {}, configPath: null },
  };
  const connection = {
    onNotification: vi.fn(),
    onRequest: vi.fn((method: string, h: (p: unknown, t: unknown) => unknown) => {
      requests.set(method, h);
    }),
    sendNotification: vi.fn(),
    sendRequest: vi.fn((method: string, params: unknown, token: unknown) => {
      sent.push({ method, params, token });
      return new Promise(() => undefined);
    }),
  };
  const host = {
    connection,
    log: {
      error: vi.fn(),
      warn: vi.fn(),
      info: vi.fn(),
      debug: vi.fn(),
      addPinnedSecrets: vi.fn(),
      once: (key: string, _level: string, message: string) => {
        if (!keys.has(key)) warnings.push(message);
        keys.add(key);
      },
    },
    client: null,
    folders: () => [],
    documents: () => [],
    refreshDiagnostics: vi.fn(),
  } as unknown as LspHost;
  return { host, requests, sent, warnings, folder };
}

describe('connectedExtension without a client', () => {
  const data: QualorDiagnosticData = {
    ruleKey: 'eslint:no-eval',
    engine: 'eslint',
    origin: 'server',
    folderUri: 'file:///x',
  };

  function inputFor(h: ReturnType<typeof stubHost>) {
    const document = { uri: 'file:///x/src/a.ts', version: 1, folder: h.folder, relPath: REL };
    return { folder: h.folder, document, text: SOURCE, local: null } as never;
  }

  it('closes the client pick when the bind that asked it is aborted', () => {
    const { host, sent } = stubHost(repo);
    const abort = new AbortController();
    void portOf(host).selectProject({ folderUri: REPO_URI, candidates: [] }, abort.signal);
    const token = sent[0]!.token as { isCancellationRequested: boolean };
    expect(sent[0]!.method).toBe('qualor/selectProject');
    expect(token.isCancellationRequested).toBe(false);
    abort.abort();
    expect(token.isCancellationRequested).toBe(true);
  });

  it('turns an abort into RequestCancelled, and any other failure into the local findings, logged once without a token', async () => {
    const h = stubHost(repo);
    const ext = connectedExtension({ git: stubGit() });
    ext.attach(h.host);
    const spy = vi.spyOn(ConnectedMode.prototype, 'diagnostics');
    const aborted = new Error('the request was aborted');
    aborted.name = 'AbortError';
    spy.mockRejectedValueOnce(aborted);
    const { token } = new CancellationTokenSource();
    await expect(ext.diagnostics(inputFor(h), token)).rejects.toMatchObject({
      code: LSPErrorCodes.RequestCancelled,
    });
    spy.mockRejectedValue(new Error(`boom ${TOKEN}`));
    await expect(ext.diagnostics(inputFor(h), token)).resolves.toEqual([]);
    await expect(ext.diagnostics(inputFor(h), token)).resolves.toEqual([]);
    expect(h.warnings).toHaveLength(1);
    expect(h.warnings.join('')).not.toContain(TOKEN);
    expect(h.warnings[0]).toContain(REL);
    await ext.dispose();
  });

  it('answers no code actions when the mode throws', async () => {
    const h = stubHost(repo);
    const ext = connectedExtension({ git: stubGit() });
    ext.attach(h.host);
    vi.spyOn(ConnectedMode.prototype, 'codeActions').mockImplementation(() => {
      throw new Error('boom');
    });
    expect(ext.codeActions(data, { uri: 'file:///repo/a.ts', line: 0 })).toEqual([]);
    await ext.dispose();
  });

  it('answers malformed params of a request handler as InvalidParams', async () => {
    const h = stubHost(repo);
    const ext = connectedExtension({ git: stubGit() });
    ext.attach(h.host);
    const { token } = new CancellationTokenSource();
    const ruleDescription = h.requests.get('qualor/ruleDescription')!;
    const failure = await Promise.resolve(ruleDescription({ folderUri: 1 }, token)).catch(
      (e: unknown) => e,
    );
    expect(failure).toBeInstanceOf(ResponseError);
    expect(failure).toMatchObject({ code: ErrorCodes.InvalidParams });
    await ext.dispose();
  });
});
