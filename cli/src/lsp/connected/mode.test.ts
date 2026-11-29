import { mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type net from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  contextHash,
  lineHash,
  parseConfig,
  splitSourceLines,
  type ReportFinding,
} from '@qualor/shared';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  startFakeQualor,
  type FakeBranch,
  type FakeIssue,
  type FakeQualor,
  type FakeQualorState,
} from '../../../test/fake-qualor';
import { useTestServers } from '../../../test/http';
import { useTempDirs } from '../../../test/tmp';
import { analyzeFile, type AnalyzeFileResult, type LocalFinding } from '../analyze-file';
import { localDiagnostics, type QualorDiagnosticData } from '../diagnostics';
import type { LspFolder, OpenDocument } from '../folders';
import type { DiagnosticsInput } from '../host';
import { DEFAULT_SETTINGS, type QualorSettings } from '../settings';
import type { ProjectInfo, ProjectRef } from './api';
import type { GitProbe } from './git';
import { BACKOFF_MS, BRANCH_CHECK_MS, PROFILE_MAX_AGE_MS } from './limits';
import {
  ConnectedMode,
  InvalidParamsError,
  type ConnectedOptions,
  type ConnectedPort,
} from './mode';
import type {
  QualorBinding,
  SelectProjectParams,
  SelectProjectResult,
  SetTokenParams,
} from './protocol';

// Assembled at run time, so the repository's own Gitleaks check finds no fake secret here.
const TOKEN = ['qlr_pat_', 't'.repeat(32)].join('');
const NEW = ['qlr_pat_', 'n'.repeat(32)].join('');
const PROJECT = '00000000-0000-7000-8000-000000000001';
const ORG = '00000000-0000-7000-8000-000000000002';
const FEAT = '00000000-0000-7000-8000-000000000003';
const MAIN = '00000000-0000-7000-8000-000000000004';
const OTHER = '00000000-0000-7000-8000-000000000011';
const ISSUE = '00000000-0000-7000-8000-0000000000a1';
const KEY = 'acme/x';
const REL = 'src/a.ts';
const AT = { uri: 'file:///w/src/a.ts', line: 0 };
const TEXT = ['const a = 1;', 'eval(x);', 'const b = 2;'].join('\n');
const LINES = splitSourceLines(TEXT);
const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
const ANALYSED_AT = '2026-11-20T10:00:00.000Z';

const serve = useTestServers();
const tmp = useTempDirs();

const PROJECT_X: ProjectInfo = {
  id: PROJECT,
  key: KEY,
  name: 'Acme X',
  organizationId: ORG,
  mainBranchName: 'main',
  permissions: ['ai.use'],
};
const PROJECT_Y: ProjectInfo = { ...PROJECT_X, id: OTHER, key: 'acme/y', name: 'Acme Y' };
const refOf = (p: ProjectInfo): ProjectRef => ({
  id: p.id,
  key: p.key,
  name: p.name,
  organizationId: p.organizationId,
});

function branch(id: string, name: string, o: Partial<FakeBranch> = {}): FakeBranch {
  return {
    id,
    projectId: PROJECT,
    kind: 'branch',
    name,
    isMain: name === 'main',
    mrSourceBranch: null,
    lastAnalysisId: `analysis-${name}`,
    lastAnalyzedAt: ANALYSED_AT,
    lastScannerVersion: '0.18.6',
    ...o,
  };
}

/** A server-only issue on line 2 of TEXT, from an engine the editor does not run. */
function serverIssue(o: Partial<FakeIssue> = {}): FakeIssue {
  return {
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
    ...o,
  };
}

async function startServer(state: Partial<FakeQualorState> = {}): Promise<FakeQualor> {
  const fake = await startFakeQualor(serve, {
    projects: [structuredClone(PROJECT_X)],
    branches: [branch(FEAT, 'feat'), branch(MAIN, 'main')],
    issues: [serverIssue()],
    ai: { [ORG]: { enabled: true, explain: true } },
    ...state,
  });
  fake.token = TOKEN;
  return fake;
}

interface Sent {
  method: string;
  params: unknown;
}

/** The port records everything; its log does not mask, so a token in it would show. */
function fakePort() {
  const notifications: Sent[] = [];
  const messages: Array<{ type: number; text: string }> = [];
  const lines: string[] = [];
  const secrets: string[] = [];
  const selects: SelectProjectParams[] = [];
  let refreshes = 0;
  let answer: (p: SelectProjectParams) => Promise<SelectProjectResult> = () =>
    Promise.resolve({ projectId: null });
  const line = (level: string) => (m: string) => {
    lines.push(`${level} ${m}`);
  };
  const port: ConnectedPort = {
    notify(method, params) {
      notifications.push({ method, params: structuredClone(params) });
    },
    selectProject(p) {
      selects.push(structuredClone(p));
      return answer(p);
    },
    showMessage(type, text) {
      messages.push({ type, text });
    },
    refreshDiagnostics() {
      refreshes += 1;
    },
    log: {
      error: line('error'),
      warn: line('warn'),
      info: line('info'),
      debug: line('debug'),
      addPinnedSecrets(texts) {
        secrets.push(...texts);
      },
    },
  };
  const bindings = (uri: string) =>
    notifications
      .filter((n) => n.method === 'qualor/binding')
      .map((n) => n.params as QualorBinding)
      .filter((b) => b.folderUri === uri);
  return {
    port,
    notifications,
    messages,
    secrets,
    selects,
    refreshes: () => refreshes,
    answer(fn: (p: SelectProjectParams) => Promise<SelectProjectResult>) {
      answer = fn;
    },
    bindings,
    lastBinding: (uri: string) => bindings(uri).at(-1),
    expired: () =>
      notifications.filter((n) => n.method === 'qualor/tokenExpired').map((n) => n.params),
    logText: () => lines.join('\n'),
  };
}

function stubGit(o: { branch?: string | null; remote?: string | null } = {}) {
  const state = { branch: o.branch === undefined ? 'feat' : o.branch, remote: o.remote ?? null };
  return {
    state,
    branch: vi.fn<GitProbe['branch']>(() => Promise.resolve(state.branch)),
    remote: vi.fn<GitProbe['remote']>(() => Promise.resolve(state.remote)),
  };
}

let root: string;
let FOLDER: string;

beforeEach(() => {
  root = tmp('qualor-connected-');
  mkdirSync(path.join(root, 'src'));
  writeFileSync(path.join(root, REL), TEXT);
  FOLDER = pathToFileURL(root).href;
});

type FolderOptions = Partial<QualorSettings> & {
  /** qualor.yml's project.key; null for none. */
  key?: string | null;
  settingsReady?: boolean;
  root?: string;
};

/** An LspFolder as plan 3 holds it, its settings applied (F13). */
function folder(o: FolderOptions = {}): LspFolder {
  const { key = KEY, settingsReady = true, root: at = root, ...settings } = o;
  return {
    uri: pathToFileURL(at).href,
    path: at,
    root: at,
    settings: { ...DEFAULT_SETTINGS, ...settings },
    settingsReady,
    config: {
      kind: 'ok',
      config: parseConfig({ version: 1, ...(key !== null && { project: { key } }) }),
      configPath: null,
    },
  };
}

function input(f: LspFolder, local: AnalyzeFileResult | null, relPath = REL): DiagnosticsInput {
  const document: OpenDocument = {
    uri: pathToFileURL(path.join(f.root, relPath)).href,
    version: 1,
    folder: f,
    relPath,
  };
  return { folder: f, document, text: TEXT, local };
}

const quiet = () => new AbortController().signal;

/** A local finding of the qualor engine on `line` of TEXT. */
function localFinding(line: number): LocalFinding {
  return {
    finding: {
      engineId: 'qualor',
      ruleId: 'r1',
      message: 'local msg',
      location: { path: REL, startLine: line, startColumn: 1, endLine: line, endColumn: 5 },
      lineHash: lineHash(LINES, line, line),
      contextHash: contextHash(LINES, line, line),
    } as ReportFinding,
    ruleKey: 'qualor:r1',
    quality: 'security',
    kind: 'issue',
    helpUri: 'https://rules.example.com/r1',
    fingerprint: `fp-local-${line}`,
    severity: 'medium',
    cwe: [],
  } as LocalFinding;
}

const localResult = (findings: LocalFinding[]): AnalyzeFileResult => ({
  inScope: true,
  file: { language: 'typescript', kind: 'main' },
  findings,
  skipped: [],
  timingsMs: { qualor: 1 },
  warnings: [],
});

/** What analyzeFile answers without engines (the universal VSIX, §C5): every engine skipped. */
function noEngineResult(): Promise<AnalyzeFileResult> {
  return analyzeFile({
    root,
    relPath: REL,
    text: TEXT,
    config: parseConfig({ version: 1 }),
    engines: { enginesDir: '', rulesDir: '', enabled: new Set(['qualor', 'gitleaks', 'ruff']) },
    workDir: tmp('qualor-connected-work-'),
    signal: quiet(),
  });
}

const modes: ConnectedMode[] = [];

afterEach(async () => {
  await Promise.all(modes.splice(0).map((m) => m.dispose()));
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function setup(o: { state?: Partial<FakeQualorState>; options?: ConnectedOptions } = {}) {
  const fake = await startServer(o.state);
  const port = fakePort();
  const git = stubGit();
  const mode = new ConnectedMode(port.port, {
    git,
    ownVersion: '0.18.6',
    tokenWaitMs: 200,
    serverWaitMs: 2_000,
    ...o.options,
  });
  modes.push(mode);
  const origin = new URL(fake.url).origin;
  const versions = (f: FakeQualor = fake) =>
    f.requests.filter((r) => r.url === '/api/v0/system/version').length;
  const issueReads = () => fake.requests.filter((r) => r.url.startsWith('/api/v0/issues?'));
  return { fake, port, git, mode, origin, versions, issueReads };
}

/** setup, a token for the fake, and the folder bound to it. */
async function bound(o: Parameters<typeof setup>[0] = {}) {
  const s = await setup(o);
  s.mode.setToken({ serverUrl: s.fake.url, accessToken: TOKEN, kind: 'pat' });
  const f = folder({ serverUrl: s.fake.url });
  s.mode.foldersChanged([f]);
  await s.mode.idle();
  return {
    ...s,
    f,
    pull: (local: AnalyzeFileResult | null = null, relPath = REL) =>
      s.mode.diagnostics(input(f, local, relPath), quiet()),
  };
}

describe('ConnectedMode', () => {
  it('never sends a token to a server other than the one it was set for', async () => {
    const { fake, port, mode, origin } = await setup();
    const evil = await startServer();
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    mode.foldersChanged([folder({ serverUrl: evil.url })]);
    await mode.idle();
    expect(evil.requests).toHaveLength(0);
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'signedOut',
      serverUrl: evil.url,
      message: `Not signed in to ${new URL(evil.url).origin}`,
    });

    // The names of the review focus: a token for good.test is never used for evil.test.
    mode.setToken({ serverUrl: 'https://good.test', accessToken: NEW, kind: 'pat' });
    mode.foldersChanged([folder({ serverUrl: 'https://evil.test' })]);
    await mode.idle();
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'signedOut',
      serverUrl: 'https://evil.test',
      message: 'Not signed in to https://evil.test',
    });

    // A 302 from the server the token was set for, to the other one, is not followed.
    fake.state.redirect = { route: 'version', to: `${evil.url}/api/v0/system/version` };
    mode.foldersChanged([folder({ serverUrl: fake.url })]);
    await mode.idle();
    expect(fake.requests).toHaveLength(1);
    expect(port.lastBinding(FOLDER)).toMatchObject({ state: 'error', serverUrl: fake.url });
    expect(port.lastBinding(FOLDER)?.message).toMatch(
      new RegExp(`^Cannot reach ${origin} \\(.*302.*\\); local analysis still runs$`),
    );
    expect(evil.requests).toHaveLength(0);
  });

  it('binds a folder: connected, project, branch and AI, in one binding notification', async () => {
    const { fake, port, mode } = await bound();
    expect(port.bindings(FOLDER)).toEqual([
      {
        folderUri: FOLDER,
        state: 'connected',
        serverUrl: fake.url,
        serverVersion: '0.18.6',
        project: { id: PROJECT, key: KEY, name: 'Acme X' },
        branch: { id: FEAT, name: 'feat', source: 'branch' },
        lastAnalysisAt: ANALYSED_AT,
        aiAvailable: true,
        gate: null,
        message: null,
      },
    ]);
    expect(mode.binding(FOLDER)).toEqual(port.bindings(FOLDER)[0]);
    expect(port.refreshes()).toBe(1);
  });

  it('sends a first binding to every ready folder, local included, and none before its settings are ready', async () => {
    const { fake, port, mode } = await setup();
    const waiting = folder({ serverUrl: fake.url, settingsReady: false });
    mode.foldersChanged([waiting]);
    await mode.idle();
    expect(port.bindings(FOLDER)).toEqual([]);
    expect(fake.requests).toHaveLength(0);

    // Plan 3 applies the settings to the same object in place (F3).
    waiting.settings = { ...waiting.settings, serverUrl: null };
    waiting.settingsReady = true;
    mode.foldersChanged([waiting]);
    await mode.idle();
    const local: QualorBinding = {
      folderUri: FOLDER,
      state: 'local',
      serverUrl: null,
      serverVersion: null,
      project: null,
      branch: null,
      lastAnalysisAt: null,
      aiAvailable: false,
      gate: null,
      message: null,
    };
    expect(port.bindings(FOLDER)).toEqual([local]);
    mode.foldersChanged([waiting]);
    mode.refresh();
    await mode.idle();
    expect(port.bindings(FOLDER)).toEqual([local]);
    expect(mode.binding('file:///nowhere')).toEqual({ ...local, folderUri: 'file:///nowhere' });
  });

  it('is limited on a 0.17 server and still merges the server issues', async () => {
    const { port, origin, f, pull } = await bound({ state: { version: '0.17.3', legacy: true } });
    expect(port.lastBinding(f.uri)).toMatchObject({
      state: 'limited',
      serverVersion: '0.17.3',
      branch: { id: FEAT, source: 'branch' },
      message: `Qualor 0.17.3 on ${origin}: connected mode is limited until the server is upgraded to 0.18`,
    });
    const [d, ...rest] = await pull();
    expect(rest).toEqual([]);
    // No hashes on a limited server: shown at its line, marked stale.
    expect(d).toMatchObject({ data: { origin: 'server', issueId: ISSUE, stale: true } });
    expect(d?.message).toBe(
      'eval is evil (from the analysis of 2026-11-20; the line may have changed)',
    );
  });

  it.each([
    ['a 0.15 server', (f: FakeQualor) => void (f.state.version = '0.15.2'), '0.15.2'],
    [
      'a server without /system/version',
      (f: FakeQualor) => f.fail('version', 404, 'NOT_FOUND', { count: 100 }),
      'before 0.16',
    ],
  ])(
    'is error with the copy on %s, and its diagnostics equal localDiagnostics(input)',
    async (_name, arrange, version) => {
      const { fake, port, mode, origin, issueReads } = await setup();
      arrange(fake);
      mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
      const f = folder({ serverUrl: fake.url });
      mode.foldersChanged([f]);
      await mode.idle();
      expect(port.lastBinding(FOLDER)).toMatchObject({
        state: 'error',
        serverVersion: version,
        project: null,
        message: `Qualor ${version} on ${origin} is too old for the editor (0.16 or later is needed); local analysis still runs`,
      });
      const local = localResult([localFinding(1)]);
      expect(await mode.diagnostics(input(f, local), quiet())).toEqual(
        localDiagnostics(input(f, local)),
      );
      expect(issueReads()).toHaveLength(0);
    },
  );

  it('shows server issues with local null and with the no-engine result (§C5, F8)', async () => {
    const { f, pull } = await bound();
    const none = await noEngineResult();
    expect(none).toMatchObject({ inScope: true, findings: [], timingsMs: {} });
    expect(none.skipped.length).toBeGreaterThan(0);
    for (const local of [null, none]) {
      expect(localDiagnostics(input(f, local))).toEqual([]);
      const [d, ...rest] = await pull(local);
      expect(rest).toEqual([]);
      expect(d).toMatchObject({
        source: 'Qualor',
        code: 'eslint:no-eval',
        message: 'eval is evil',
        range: { start: { line: 1, character: 0 } },
        data: { origin: 'server', issueId: ISSUE, folderUri: FOLDER },
      });
      expect(d?.data).not.toHaveProperty('stale');
    }
  });

  it('asks for a new token on 401, retries once, and is signedOut when none comes', async () => {
    const { fake, port, mode, origin } = await setup();
    fake.token = NEW;
    // The extension's own spelling of the URL: qualor/tokenExpired echoes it exactly (F20).
    const asSent = `${fake.url}/`;
    mode.setToken({ serverUrl: asSent, accessToken: TOKEN, kind: 'oauth' });
    mode.foldersChanged([folder({ serverUrl: fake.url })]);
    await vi.waitFor(() => expect(port.expired()).toEqual([{ serverUrl: asSent }]));
    mode.setToken({ serverUrl: asSent, accessToken: NEW, kind: 'oauth' });
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
    const auth = fake.requests
      .filter((r) => r.url === '/api/v0/system/version')
      .map((r) => r.headers.authorization);
    expect(auth.slice(0, 2)).toEqual([`Bearer ${TOKEN}`, `Bearer ${NEW}`]);

    // The server refuses the new token too, and no other comes within the wait.
    fake.token = ['qlr_pat_', 'z'.repeat(32)].join('');
    mode.refresh();
    await mode.idle();
    expect(port.expired()).toEqual([{ serverUrl: asSent }, { serverUrl: asSent }]);
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'signedOut',
      serverUrl: fake.url,
      project: null,
      message: `${origin} refused the token; servers before 0.18 accept only a personal access token`,
    });
    // A refused token is not sent again.
    const sent = fake.requests.length;
    mode.refresh();
    await mode.idle();
    expect(fake.requests).toHaveLength(sent);
  });

  it('drops server data when the project becomes invisible, and makes no request with the old branch', async () => {
    const { fake, port, mode, origin, f, pull, issueReads } = await bound();
    expect(await pull()).toHaveLength(1);
    const refreshes = port.refreshes();
    fake.state.visible = false;
    // The rebind that follows the 404 is slow: the data must be gone before it ends.
    fake.delay('version', 300);
    // A file the cache does not hold yet, so GET /issues answers the 404.
    expect(await pull(null, 'src/b.ts')).toEqual([]);
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'error',
      project: null,
      branch: null,
      message: `Project ${KEY} is not visible to you on ${origin}`,
    });
    expect(port.refreshes()).toBeGreaterThan(refreshes);
    const local = localResult([localFinding(1)]);
    // src/a.ts was read before the 404: its server issue goes too.
    expect(await mode.diagnostics(input(f, local), quiet())).toEqual(
      localDiagnostics(input(f, local)),
    );
    await mode.idle();
    expect(await mode.diagnostics(input(f, local), quiet())).toEqual(
      localDiagnostics(input(f, local)),
    );
    const at404 = fake.requests.indexOf(issueReads().at(-1)!);
    await pull(null, 'src/b.ts');
    await pull(null, 'src/c.ts');
    mode.refresh();
    await mode.idle();
    expect(issueReads()).toHaveLength(2);
    expect(fake.requests.slice(at404 + 1).filter((r) => r.url.includes(FEAT))).toEqual([]);
  });

  it('rebinds at once after a first 404 of GET /issues, and only after the backoff while the same analysis answers 404 (M-2)', async () => {
    let clock = 1_000_000;
    const { fake, port, mode, origin, pull, versions, issueReads } = await bound({
      options: { now: () => clock },
    });
    // A proxy that does not route /issues: the project, its key and its branches still answer.
    fake.fail('issues', 404, 'NOT_FOUND', { count: 3 });
    expect(await pull()).toEqual([]);
    await mode.idle();
    // Once at once: a branch id may have gone stale between the lookup and the read.
    expect(versions()).toBe(2);
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
    for (let n = 0; n < 5; n++) {
      await pull();
      await mode.idle();
    }
    expect(versions()).toBe(2);
    expect(issueReads()).toHaveLength(2);
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'error',
      message: `Project ${KEY} is not visible to you on ${origin}`,
    });

    clock += BACKOFF_MS[0]! - 1;
    await pull();
    await mode.idle();
    expect(versions()).toBe(2);
    clock += 1;
    await pull();
    await mode.idle();
    expect(versions()).toBe(3);
    // Still 404: the next wait is longer.
    await pull();
    await mode.idle();
    expect(issueReads()).toHaveLength(3);
    clock += BACKOFF_MS[0]!;
    await pull();
    await mode.idle();
    expect(versions()).toBe(3);
    clock += BACKOFF_MS[1]! - BACKOFF_MS[0]!;
    await pull();
    await mode.idle();
    expect(versions()).toBe(4);

    // The reads answer again: the issues show, and a refresh is no longer held back.
    expect((await pull()).map((d) => d.code)).toEqual(['eslint:no-eval']);
    mode.refresh();
    await mode.idle();
    expect(versions()).toBe(5);
  });

  it('rebinds a folder when foldersChanged brings a new serverUrl, projectKey, caFile or qualor.yml key, and not for a localAnalysis switch', async () => {
    const { fake, port, mode, versions } = await setup({
      state: { projects: [PROJECT_X, PROJECT_Y] },
    });
    const second = await startServer();
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    mode.setToken({ serverUrl: second.url, accessToken: TOKEN, kind: 'pat' });
    const f = folder({ serverUrl: fake.url });
    const change = async (next: () => void) => {
      next();
      mode.foldersChanged([f]);
      await mode.idle();
    };
    await change(() => undefined);
    expect(versions()).toBe(1);

    // Plan 3 replaces the settings object of the same LspFolder (F3).
    await change(() => {
      f.settings = {
        ...f.settings,
        localAnalysis: {
          qualor: false,
          quality: false,
          sonarjs: false,
          gitleaks: true,
          ruff: true,
          pmd: false,
          staticcheck: false,
          govet: false,
        },
      };
    });
    expect(versions()).toBe(1);
    await change(() => {
      f.settings = { ...f.settings, projectKey: 'acme/y' };
    });
    expect(versions()).toBe(2);
    expect(port.lastBinding(FOLDER)?.project?.key).toBe('acme/y');
    await change(() => {
      f.settings = { ...f.settings, projectKey: null };
    });
    expect(versions()).toBe(3);
    expect(port.lastBinding(FOLDER)?.project?.key).toBe(KEY);
    await change(() => {
      f.config = {
        kind: 'ok',
        config: parseConfig({ version: 1, project: { key: 'acme/y' } }),
        configPath: null,
      };
    });
    expect(versions()).toBe(4);
    expect(port.lastBinding(FOLDER)?.project?.key).toBe('acme/y');
    const ca = path.join(tmp('qualor-ca-'), 'ca.pem');
    writeFileSync(ca, PEM);
    await change(() => {
      f.settings = { ...f.settings, caFile: ca };
    });
    expect(versions()).toBe(5);
    await change(() => {
      f.settings = { ...f.settings, serverUrl: second.url };
    });
    expect([versions(), versions(second)]).toEqual([5, 1]);
    // The same server spelled another way is the same server.
    await change(() => {
      f.settings = { ...f.settings, serverUrl: `${second.url}/` };
    });
    expect([versions(), versions(second)]).toEqual([5, 1]);
  });

  it('binds again when the user signs in once more with the token the server refused (M3)', async () => {
    const { fake, port, mode, origin } = await setup();
    fake.token = NEW;
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    mode.foldersChanged([folder({ serverUrl: fake.url })]);
    await mode.idle();
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'signedOut',
      message: `${origin} refused the token; servers before 0.18 accept only a personal access token`,
    });
    // An administrator enables the token again; the user signs out and in with the same one.
    fake.token = TOKEN;
    mode.setToken({ serverUrl: fake.url, accessToken: null, kind: 'pat' });
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
  });

  it('keeps the cached issues across a token rotation, and renews a cache that failed (M4)', async () => {
    const { fake, mode, pull, issueReads } = await bound();
    expect(await pull()).toHaveLength(1);
    // The hourly OAuth rotation: the server takes only the new token from now on.
    fake.token = NEW;
    mode.setToken({ serverUrl: fake.url, accessToken: NEW, kind: 'oauth' });
    await mode.idle();
    expect(await pull()).toHaveLength(1);
    expect(issueReads()).toHaveLength(1);
    // A failed load puts the cache in its backoff ...
    fake.fail('issues', 503, 'UNAVAILABLE');
    expect(await pull(null, 'src/b.ts')).toHaveLength(0);
    expect(await pull(null, 'src/b.ts')).toHaveLength(0);
    expect(issueReads()).toHaveLength(2);
    // ... and a new token brings a new cache, so the first pull after it asks at once.
    const newer = ['qlr_pat_', 'w'.repeat(32)].join('');
    fake.token = newer;
    mode.setToken({ serverUrl: fake.url, accessToken: newer, kind: 'oauth' });
    await mode.idle();
    await pull(null, 'src/b.ts');
    expect(issueReads()).toHaveLength(3);
  });

  it('a null token sets the folder signedOut, drops its server data and refreshes at once, even while a bind runs (M5)', async () => {
    const { fake, port, mode, origin, f, pull, versions } = await bound();
    expect(await pull()).toHaveLength(1);
    fake.delay('version', 300);
    mode.refresh();
    await vi.waitFor(() => expect(versions()).toBe(2));
    const refreshes = port.refreshes();
    mode.setToken({ serverUrl: fake.url, accessToken: null, kind: 'pat' });
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'signedOut',
      serverUrl: fake.url,
      project: null,
      message: `Not signed in to ${origin}`,
    });
    expect(port.refreshes()).toBe(refreshes + 1);
    const local = localResult([localFinding(1)]);
    expect(await mode.diagnostics(input(f, local), quiet())).toEqual(
      localDiagnostics(input(f, local)),
    );
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.state).toBe('signedOut');
    expect(versions()).toBe(2);
  });

  it('registers every access token with log.addPinnedSecrets before its first request', async () => {
    const { fake, port, mode } = await setup();
    const unpinned: string[] = [];
    const original = http.request.bind(http);
    vi.spyOn(http, 'request').mockImplementation(((...args: Parameters<typeof http.request>) => {
      const options = args[1] as { headers?: Record<string, unknown> };
      const auth = options.headers?.['authorization'];
      const token = typeof auth === 'string' ? auth.replace(/^Bearer /, '') : '';
      if (!port.secrets.includes(token)) unpinned.push(token);
      return original(...args);
    }) as typeof http.request);
    mode.foldersChanged([folder({ serverUrl: fake.url })]);
    await mode.idle();
    expect(fake.requests).toHaveLength(0);
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    expect(port.secrets).toEqual([TOKEN]);
    await mode.idle();
    // A refreshed token after a 401 too.
    fake.token = NEW;
    mode.refresh();
    await vi.waitFor(() => expect(port.expired()).toHaveLength(1));
    mode.setToken({ serverUrl: fake.url, accessToken: NEW, kind: 'pat' });
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
    expect(fake.requests.length).toBeGreaterThan(2);
    expect(unpinned).toEqual([]);
    expect(port.secrets).toEqual([TOKEN, NEW]);
  });

  it('ignores an invalid qualor/setToken and logs it without the token', async () => {
    const { fake, port, mode } = await setup();
    mode.foldersChanged([folder({ serverUrl: fake.url })]);
    const invalid: unknown[] = [
      { serverUrl: fake.url, accessToken: TOKEN, kind: 'bearer' },
      { serverUrl: 1, accessToken: TOKEN, kind: 'pat' },
      { serverUrl: 'ftp://q.example.com', accessToken: TOKEN, kind: 'pat' },
      null,
    ];
    for (const p of invalid) mode.setToken(p as SetTokenParams);
    await mode.idle();
    expect(fake.requests).toHaveLength(0);
    expect(port.lastBinding(FOLDER)?.state).toBe('signedOut');
    expect(port.logText()).toContain('qualor/setToken');
    expect(port.logText()).not.toContain(TOKEN);
    // Even refused params never leave the token unmasked.
    expect(port.secrets).toContain(TOKEN);
  });

  it('refetches issues on qualor/refresh only when the last analysis changed', async () => {
    const { fake, port, mode, pull, issueReads } = await bound();
    expect(await pull()).toHaveLength(1);
    expect(issueReads()).toHaveLength(1);
    mode.refresh();
    await mode.idle();
    expect(await pull()).toHaveLength(1);
    expect(issueReads()).toHaveLength(1);
    const refreshes = port.refreshes();
    const feat = fake.state.branches.find((b) => b.id === FEAT)!;
    feat.lastAnalysisId = 'analysis-feat-2';
    feat.lastAnalyzedAt = '2026-11-21T10:00:00.000Z';
    mode.refresh();
    await mode.idle();
    expect(port.refreshes()).toBe(refreshes + 1);
    expect(port.lastBinding(FOLDER)?.lastAnalysisAt).toBe('2026-11-21T10:00:00.000Z');
    expect(await pull()).toHaveLength(1);
    expect(issueReads()).toHaveLength(2);
  });

  it("applies the project's profile to local findings, and reads it again past PROFILE_MAX_AGE_MS", async () => {
    let clock = 1_000_000;
    const { fake, mode, pull } = await bound({
      options: { now: () => clock },
      state: {
        projectProfiles: {
          [PROJECT]: [
            { language: 'typescript', profile: { id: 'prof-ts', unknownRules: 'activate' } },
          ],
        },
        profileRows: {
          'prof-ts': [
            {
              ruleKey: 'qualor:r1',
              active: false,
              severityOverride: null,
              scope: 'all',
              source: 'profile',
            },
          ],
        },
      },
    });
    const reads = (part: string) => fake.requests.filter((r) => r.url.includes(part)).length;
    // The TypeScript profile (Qualor's rules follow the file's language) switches qualor:r1 off.
    const shown = await pull(localResult([localFinding(1)]));
    expect(shown.map((d) => d.code)).toEqual(['eslint:no-eval']);
    expect(reads(`/projects/${PROJECT}/quality-profiles`)).toBe(1);
    // One request per engine the profile governs: qualor: and sonarjs:.
    expect(reads('/quality-profiles/prof-ts/rules')).toBe(2);
    mode.refresh();
    await mode.idle();
    await pull(localResult([localFinding(1)]));
    expect(reads(`/projects/${PROJECT}/quality-profiles`)).toBe(1);
    expect(reads('/quality-profiles/prof-ts/rules')).toBe(2);
    clock += PROFILE_MAX_AGE_MS;
    mode.refresh();
    await mode.idle();
    expect((await pull(localResult([localFinding(1)]))).map((d) => d.code)).toEqual([
      'eslint:no-eval',
    ]);
    expect(reads(`/projects/${PROJECT}/quality-profiles`)).toBe(2);
    expect(reads('/quality-profiles/prof-ts/rules')).toBe(4);
  });

  /** A Gitleaks finding on line 3 of TEXT (governed by the `*` profile). */
  const secretFinding = (): LocalFinding => {
    const f = localFinding(3);
    return {
      ...f,
      ruleKey: 'gitleaks:generic-api-key',
      finding: { ...f.finding, engineId: 'gitleaks', ruleId: 'generic-api-key' },
    };
  };
  const off = (ruleKey: string) =>
    ({ ruleKey, active: false, severityOverride: null, scope: 'all', source: 'profile' }) as const;
  const PROFILES = {
    [PROJECT]: [
      { language: '*', profile: { id: 'prof-all', unknownRules: 'activate' as const } },
      { language: 'typescript', profile: { id: 'prof-ts', unknownRules: 'activate' as const } },
    ],
  };

  it('reads only the rows of the engines the editor runs, so a * profile with 20 000 Trivy rows costs one request', async () => {
    const trivy = Array.from({ length: 20_000 }, (_v, n) => ({
      ...off(`trivy:CVE-2026-${n}`),
      source: 'default' as const,
    }));
    const { fake, pull } = await bound({
      state: {
        projectProfiles: PROFILES,
        profileRows: {
          'prof-all': [...trivy, off('gitleaks:generic-api-key')],
          'prof-ts': [off('qualor:r1'), off('eslint:no-eval')],
        },
      },
    });
    const shown = await pull(localResult([localFinding(1), secretFinding()]));
    // Both local rules are off: the TypeScript profile's and the * profile's.
    expect(shown.map((d) => d.code)).toEqual(['eslint:no-eval']);
    const filters = (profile: string) =>
      fake.requests
        .filter((r) => r.url.includes(`/quality-profiles/${profile}/rules`))
        .map((r) => new URL(r.url, 'http://x').searchParams.get('q'));
    expect(filters('prof-all')).toEqual(['gitleaks:']);
    expect(filters('prof-ts')).toEqual(['qualor:', 'sonarjs:']);
  });

  it("keeps the TypeScript profile's filtering when the * profile cannot be read, and warns once", async () => {
    let clock = 1_000_000;
    const { fake, port, pull } = await bound({
      options: { now: () => clock },
      state: {
        // One row per page: 21 Gitleaks rows are more pages than the editor reads.
        pageSize: 1,
        projectProfiles: PROFILES,
        profileRows: {
          'prof-all': Array.from({ length: 21 }, (_v, n) => off(`gitleaks:rule-${n}`)),
          'prof-ts': [off('qualor:r1')],
        },
      },
    });
    const local = () => localResult([localFinding(1), secretFinding()]);
    expect((await pull(local())).map((d) => d.code)).toEqual([
      'eslint:no-eval',
      'gitleaks:generic-api-key',
    ]);
    const warnings = () =>
      port
        .logText()
        .split('\n')
        .filter((l) => l.startsWith('warn '));
    expect(warnings()).toEqual([
      'warn GET /api/v0/quality-profiles/:id/rules failed (too many pages): the * profile does not filter the local findings it governs',
    ]);
    const reads = () => fake.requests.filter((r) => r.url.includes('/prof-all/rules')).length;
    const asked = reads();
    await pull(local());
    expect(reads()).toBe(asked);
    clock += BACKOFF_MS[0]!;
    expect((await pull(local())).map((d) => d.code)).toEqual([
      'eslint:no-eval',
      'gitleaks:generic-api-key',
    ]);
    expect(reads()).toBe(2 * asked);
    expect(warnings()).toHaveLength(1);
    expect(port.logText()).not.toContain(TOKEN);
  });

  it('shows the verdicts and the profile of the data it replaces until the new loads land (M-4)', async () => {
    let clock = 1_000_000;
    const FP = '00000000-0000-7000-8000-0000000000a2';
    const { fake, port, mode, pull } = await bound({
      options: { now: () => clock, serverWaitMs: 100 },
      state: {
        issues: [
          serverIssue(),
          serverIssue({
            id: FP,
            ruleKey: 'qualor:r2',
            engine: 'qualor',
            status: 'false_positive',
            startLine: 3,
            endLine: 3,
            fingerprint: 'fp-3',
            lineHash: lineHash(LINES, 3, 3),
            contextHash: contextHash(LINES, 3, 3),
          }),
        ],
        projectProfiles: {
          [PROJECT]: [
            { language: 'typescript', profile: { id: 'prof-ts', unknownRules: 'activate' } },
          ],
        },
        profileRows: { 'prof-ts': [off('qualor:r1')] },
      },
    });
    // qualor:r1 is off in the profile; qualor:r2 is a false positive on the server.
    const marked = localFinding(3);
    const local = () =>
      localResult([
        localFinding(1),
        { ...marked, ruleKey: 'qualor:r2', finding: { ...marked.finding, ruleId: 'r2' } },
      ]);
    const codes = async () => (await pull(local())).map((d) => d.code);
    expect(await codes()).toEqual(['eslint:no-eval']);

    // A new analysis brings new caches, whose loads now take longer than the pull waits.
    fake.state.branches.find((b) => b.id === FEAT)!.lastAnalysisId = 'analysis-feat-2';
    fake.delay('issues', 400);
    fake.delay('profileRows', 400);
    mode.refresh();
    await mode.idle();
    let refreshes = port.refreshes();
    expect(await codes()).toEqual(['eslint:no-eval']);
    await vi.waitFor(() => expect(port.refreshes()).toBeGreaterThan(refreshes));
    expect(await codes()).toEqual(['eslint:no-eval']);

    // A profile renewal alone, past PROFILE_MAX_AGE_MS, keeps the rows it replaces too.
    clock += PROFILE_MAX_AGE_MS;
    mode.refresh();
    await mode.idle();
    refreshes = port.refreshes();
    expect(await codes()).toEqual(['eslint:no-eval']);
    await vi.waitFor(() => expect(port.refreshes()).toBeGreaterThan(refreshes));
  });

  describe('a branch switch does not carry the previous branch issues (M-4)', () => {
    const MAIN_ISSUE = '00000000-0000-7000-8000-0000000000b1';
    const mainIssue = () =>
      serverIssue({
        id: MAIN_ISSUE,
        branchId: MAIN,
        ruleKey: 'eslint:no-alert',
        fingerprint: 'fp-m',
      });
    const profiled = () => ({
      issues: [serverIssue(), mainIssue()],
      projectProfiles: {
        [PROJECT]: [
          { language: 'typescript', profile: { id: 'prof-ts', unknownRules: 'activate' as const } },
        ],
      },
      profileRows: { 'prof-ts': [off('qualor:r1')] },
    });
    const ids = (ds: { data?: unknown }[]) =>
      ds.map((d) => (d.data as { issueId?: string } | undefined)?.issueId);

    it('shows no issue of branch A for branch B while the read of B fails, and offers no action on it', async () => {
      let clock = 1_000_000;
      const { fake, port, git, mode, pull } = await bound({
        options: { now: () => clock },
        state: profiled(),
      });
      expect(ids(await pull(localResult([localFinding(1)])))).toEqual([ISSUE]);
      fake.fail('issues', 503, 'UNAVAILABLE');
      git.state.branch = 'main';
      clock += BRANCH_CHECK_MS;
      await pull();
      await mode.idle();
      expect(port.lastBinding(FOLDER)?.branch).toEqual({
        id: MAIN,
        name: 'main',
        source: 'branch',
      });
      const shown = await pull(localResult([localFinding(1)]));
      // No server issue of A: no diagnostic carries its id, so no code action can mark it.
      expect(JSON.stringify(shown)).not.toContain(ISSUE);
      expect(fake.requests.filter((r) => r.method === 'POST')).toEqual([]);
    });

    it('refuses a triage of the issue of branch A under the binding of branch B', async () => {
      let clock = 1_000_000;
      const { fake, git, mode, pull, f } = await bound({
        options: { now: () => clock },
        state: profiled(),
      });
      const [stale] = await pull(localResult([localFinding(1)]));
      const data = stale!.data as QualorDiagnosticData;
      expect(data.issueId).toBe(ISSUE);
      const marks = () =>
        mode
          .codeActions(data, AT)
          .map((a) => a.command?.command)
          .filter((c) => c !== 'qualor.explain');
      expect(marks()).toEqual(['qualor.markFalsePositive', 'qualor.markWontFix']);
      fake.fail('issues', 503, 'UNAVAILABLE');
      git.state.branch = 'main';
      clock += BRANCH_CHECK_MS;
      await pull();
      await mode.idle();
      // The client still holds the diagnostic of A (or an open quick-fix menu).
      expect(marks()).toEqual([]);
      expect(
        await mode.transition({
          folderUri: f.uri,
          issueId: ISSUE,
          status: 'false_positive',
          comment: 'stale',
        }),
      ).toEqual({
        ok: false,
        status: 0,
        code: 'NOT_ON_BRANCH',
        title: 'This issue is not on the branch this folder is bound to',
      });
      expect(fake.requests.filter((r) => r.method === 'POST')).toEqual([]);
    });

    it('does the same for a switch between the own analysis of a branch and mainFallback', async () => {
      let clock = 1_000_000;
      const { fake, port, git, mode, pull } = await bound({
        options: { now: () => clock },
        state: { issues: [mainIssue()] },
      });
      git.state.branch = 'main';
      clock += BRANCH_CHECK_MS;
      await pull();
      await mode.idle();
      expect(port.lastBinding(FOLDER)?.branch).toEqual({
        id: MAIN,
        name: 'main',
        source: 'branch',
      });
      expect(JSON.stringify(await pull())).toContain(MAIN_ISSUE);
      // feature-x has no analysis: main is shown as a fallback, which is not main's own analysis.
      fake.fail('issues', 503, 'UNAVAILABLE');
      git.state.branch = 'feature-x';
      clock += BRANCH_CHECK_MS;
      await pull();
      await mode.idle();
      expect(port.lastBinding(FOLDER)?.branch).toMatchObject({ id: MAIN, source: 'mainFallback' });
      expect(JSON.stringify(await pull())).not.toContain(MAIN_ISSUE);
    });

    it('keeps the profile views across a branch switch within the project', async () => {
      let clock = 1_000_000;
      const { fake, git, mode, pull } = await bound({
        options: { now: () => clock, serverWaitMs: 100 },
        state: profiled(),
      });
      const codes = async () => (await pull(localResult([localFinding(1)]))).map((d) => d.code);
      expect(await codes()).toEqual(['eslint:no-eval']);
      fake.delay('profileRows', 400);
      fake.fail('issues', 503, 'UNAVAILABLE');
      git.state.branch = 'main';
      clock += BRANCH_CHECK_MS;
      await pull();
      await mode.idle();
      // qualor:r1 is off in the profile of the project, on either branch.
      expect(await codes()).toEqual([]);
    });
  });

  it('starts no timer: nothing is requested while the client sends nothing', async () => {
    vi.useFakeTimers({
      toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'],
    });
    const { fake, mode, pull } = await bound();
    expect(await pull()).toHaveLength(1);
    await mode.idle();
    expect(vi.getTimerCount()).toBe(0);
    const sent = fake.requests.length;
    await vi.advanceTimersByTimeAsync(30 * 60_000);
    expect(fake.requests).toHaveLength(sent);
  });

  it('rebinds on qualor/refresh and when the local branch changed', async () => {
    let clock = 1_000_000;
    const { fake, port, git, mode, pull } = await bound({ options: { now: () => clock } });
    fake.state.projects[0]!.name = 'Acme X, renamed';
    mode.refresh();
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.project?.name).toBe('Acme X, renamed');
    expect(git.branch).toHaveBeenCalledTimes(2);

    git.state.branch = 'main';
    await pull();
    await mode.idle();
    // Checked at most every BRANCH_CHECK_MS.
    expect(git.branch).toHaveBeenCalledTimes(2);
    expect(port.lastBinding(FOLDER)?.branch?.name).toBe('feat');
    clock += BRANCH_CHECK_MS;
    await pull();
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.branch).toEqual({ id: MAIN, name: 'main', source: 'branch' });
  });

  it('keeps the previous data after a 5xx, shows the unreachable copy, and asks again only after the backoff, on the next trigger', async () => {
    let clock = 1_000_000;
    const { fake, port, mode, origin, f, pull, versions } = await bound({
      options: { now: () => clock },
    });
    expect(await pull()).toHaveLength(1);
    fake.fail('version', 503, 'UNAVAILABLE', { count: 2 });
    mode.refresh();
    await mode.idle();
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'error',
      project: { id: PROJECT },
      message: `Cannot reach ${origin} (HTTP 503); local analysis still runs`,
    });
    expect(await pull()).toHaveLength(1);
    const asked = versions();
    mode.refresh();
    mode.foldersChanged([f]);
    await pull();
    await mode.idle();
    expect(versions()).toBe(asked);

    clock += BACKOFF_MS[0]!;
    await pull();
    await mode.idle();
    expect(versions()).toBe(asked + 1);
    expect(port.lastBinding(FOLDER)?.state).toBe('error');
    clock += BACKOFF_MS[0]!;
    mode.refresh();
    await mode.idle();
    expect(versions()).toBe(asked + 1);
    clock += BACKOFF_MS[1]! - BACKOFF_MS[0]!;
    mode.refresh();
    await mode.idle();
    expect(versions()).toBe(asked + 2);
    expect(port.lastBinding(FOLDER)).toMatchObject({ state: 'connected', message: null });
  });

  it('holds the triggers that arrive during a slow failing bind for the backoff: one request per window, each failure counted once', async () => {
    let clock = 1_000_000;
    const { fake, port, mode, f, pull, versions } = await bound({
      options: { now: () => clock },
    });
    fake.fail('version', 503, 'UNAVAILABLE', { count: 2 });
    fake.delay('version', 200);
    const asked = versions();
    // While the failing bind waits for its answer, the user types and the window gets focus.
    mode.refresh();
    await vi.waitFor(() => expect(versions()).toBe(asked + 1));
    await pull();
    mode.refresh();
    mode.foldersChanged([f]);
    await pull();
    await mode.idle();
    expect(versions()).toBe(asked + 1);
    expect(port.lastBinding(FOLDER)?.state).toBe('error');

    clock += BACKOFF_MS[0]! - 1;
    mode.refresh();
    await pull();
    await mode.idle();
    expect(versions()).toBe(asked + 1);
    clock += 1;
    // The retry fails slowly too; the triggers during it wait again.
    await pull();
    await vi.waitFor(() => expect(versions()).toBe(asked + 2));
    await pull();
    mode.refresh();
    await mode.idle();
    expect(versions()).toBe(asked + 2);

    // Counted once, the second failure waits BACKOFF_MS[1], not BACKOFF_MS[2].
    clock += BACKOFF_MS[1]! - 1;
    mode.refresh();
    await mode.idle();
    expect(versions()).toBe(asked + 2);
    clock += 1;
    mode.refresh();
    await mode.idle();
    expect(versions()).toBe(asked + 3);
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
  });

  it('does not ask qualor/selectProject again at once for a refresh that came while the picker was open', async () => {
    const REMOTE = 'https://git.example.com/acme/x.git';
    const { fake, port, git, mode, origin } = await setup({
      state: {
        projects: [PROJECT_X, PROJECT_Y],
        repositories: { [REMOTE]: [refOf(PROJECT_X), refOf(PROJECT_Y)] },
      },
    });
    git.state.remote = REMOTE;
    let answer: (r: SelectProjectResult) => void = () => undefined;
    // The first picker stays open until the test answers; any later one is dismissed at once.
    port.answer(() =>
      port.selects.length > 1
        ? Promise.resolve({ projectId: null })
        : new Promise<SelectProjectResult>((resolve) => {
            answer = resolve;
          }),
    );
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    mode.foldersChanged([folder({ serverUrl: fake.url, key: null })]);
    await vi.waitFor(() => expect(port.selects).toHaveLength(1));
    mode.refresh();
    mode.refresh();
    answer({ projectId: null });
    await mode.idle();
    expect(port.selects).toHaveLength(1);
    expect(port.lastBinding(FOLDER)?.message).toBe(
      `No project on ${origin} is bound to this folder`,
    );
    // The next trigger asks again (§C8, F10).
    port.answer(() => Promise.resolve({ projectId: PROJECT }));
    mode.refresh();
    await mode.idle();
    expect(port.selects).toHaveLength(2);
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
  });

  it('retries a first bind that could not reach the server on a pull after the backoff', async () => {
    let clock = 1_000_000;
    const { fake, port, mode, origin, versions } = await setup({ options: { now: () => clock } });
    fake.fail('version', 503, 'UNAVAILABLE');
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    const f = folder({ serverUrl: fake.url });
    mode.foldersChanged([f]);
    await mode.idle();
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'error',
      project: null,
      message: `Cannot reach ${origin} (HTTP 503); local analysis still runs`,
    });
    expect(await mode.diagnostics(input(f, null), quiet())).toEqual([]);
    await mode.idle();
    expect(versions()).toBe(1);
    clock += BACKOFF_MS[0]!;
    expect(await mode.diagnostics(input(f, null), quiet())).toEqual([]);
    await mode.idle();
    expect(versions()).toBe(2);
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
  });

  it('shows the scanner notice once per folder and release line', async () => {
    const { fake, port, mode } = await bound({
      state: { branches: [branch(FEAT, 'feat', { lastScannerVersion: '0.17.2' })] },
    });
    const notice = (line: string) => ({
      type: 3,
      text: `Your CI analysed this branch with Qualor ${line}; the editor runs 0.18's rules`,
    });
    expect(port.messages).toEqual([notice('0.17')]);
    mode.refresh();
    await mode.idle();
    expect(port.messages).toEqual([notice('0.17')]);
    const second = folder({ serverUrl: fake.url, root: tmp('qualor-connected-') });
    mode.foldersChanged([folder({ serverUrl: fake.url }), second]);
    await mode.idle();
    expect(port.messages).toEqual([notice('0.17'), notice('0.17')]);
    fake.state.branches[0]!.lastScannerVersion = '0.16.4';
    mode.refresh();
    await mode.idle();
    expect(port.messages).toEqual([notice('0.17'), notice('0.17'), notice('0.16'), notice('0.16')]);
    fake.state.branches[0]!.lastScannerVersion = '0.18.2';
    mode.refresh();
    await mode.idle();
    expect(port.messages).toHaveLength(4);
  });

  describe('the gate in the binding', () => {
    const COVERAGE = {
      metric: 'new_coverage',
      operator: 'lt',
      threshold: 80,
      value: 61.5,
      status: 'failed',
    };
    const failedGate = {
      status: 'failed',
      gate: { id: 'g1', name: 'Qualor way' },
      conditions: [
        COVERAGE,
        {
          ...COVERAGE,
          metric: 'new_issues',
          operator: 'gt',
          threshold: 0,
          value: 0,
          status: 'passed',
        },
        { ...COVERAGE, metric: 'new_duplicated_lines_density', value: null, status: 'no_value' },
      ],
      ignoredConditions: [],
      warnings: [],
    };
    const analysisReads = (fake: FakeQualor) =>
      fake.requests.filter((r) => r.url.startsWith('/api/v0/analyses/'));

    it('the binding carries the gate', async () => {
      const { fake, port } = await bound({
        state: { branches: [branch(FEAT, 'feat', { gateStatus: 'passed' })] },
      });
      expect(port.lastBinding(FOLDER)?.gate).toEqual({ status: 'passed', failed: [] });
      expect(analysisReads(fake)).toHaveLength(0);
    });

    it("failed conditions in the email's wording", async () => {
      const { fake, port, mode } = await bound({
        state: {
          branches: [branch(FEAT, 'feat', { gateStatus: 'failed' })],
          gateResults: { 'analysis-feat': failedGate },
        },
      });
      expect(port.lastBinding(FOLDER)?.gate).toEqual({
        status: 'failed',
        failed: ['Coverage on new code: 61.5% (fails when less than 80%)'],
      });
      expect(analysisReads(fake)).toHaveLength(1);
      mode.refresh();
      await mode.idle();
      expect(analysisReads(fake)).toHaveLength(1);
    });

    it('an unreadable analysis keeps the status', async () => {
      const { port } = await bound({
        state: { branches: [branch(FEAT, 'feat', { gateStatus: 'failed' })] },
      });
      const last = port.lastBinding(FOLDER);
      expect(last?.state).toBe('connected');
      expect(last?.gate).toEqual({ status: 'failed', failed: [] });
    });

    it('a branch without a gate status, and local and signedOut bindings, have none', async () => {
      const { fake, port, mode } = await setup();
      mode.foldersChanged([folder({ serverUrl: fake.url })]);
      await mode.idle();
      expect(port.lastBinding(FOLDER)?.state).toBe('signedOut');
      expect(port.lastBinding(FOLDER)?.gate).toBeNull();
      mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
      await mode.idle();
      expect(port.lastBinding(FOLDER)?.state).toBe('connected');
      expect(port.lastBinding(FOLDER)?.gate).toBeNull();
      expect(mode.binding(FOLDER)).toMatchObject({ gate: null });
      expect(mode.binding('file:///elsewhere')).toMatchObject({ state: 'local', gate: null });
    });
  });

  it('words a 403 by tier: the personal-token copy on a limited server, else "not visible" or the project-list line (M1)', async () => {
    const REMOTE = 'https://git.example.com/acme/x.git';
    const forbidden = async (
      state: Partial<FakeQualorState>,
      route: 'projectByKey' | 'projectsByRepository',
      key: string | null,
    ) => {
      const { fake, port, git, mode, origin } = await setup({ state });
      git.state.remote = REMOTE;
      fake.fail(route, 403, 'INSUFFICIENT_SCOPE');
      mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'oauth' });
      mode.foldersChanged([folder({ serverUrl: fake.url, key })]);
      await mode.idle();
      return { binding: port.lastBinding(FOLDER), origin };
    };
    const full = await forbidden({}, 'projectByKey', KEY);
    expect(full.binding).toMatchObject({
      state: 'error',
      message: `Project ${KEY} is not visible to you on ${full.origin}`,
    });
    const list = await forbidden({}, 'projectsByRepository', null);
    expect(list.binding).toMatchObject({
      state: 'error',
      message: `${list.origin} does not allow this token to read its projects`,
    });
    const old = await forbidden({ version: '0.17.3', legacy: true }, 'projectByKey', KEY);
    expect(old.binding).toMatchObject({
      state: 'error',
      message: `${old.origin} refused the token; servers before 0.18 accept only a personal access token`,
    });
  });

  it('joins the limited copy and the main-branch fallback on a limited server (M8)', async () => {
    const { fake, port, git, mode, origin } = await setup({
      state: { version: '0.17.3', legacy: true },
    });
    git.state.branch = 'feature-x';
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    mode.foldersChanged([folder({ serverUrl: fake.url })]);
    await mode.idle();
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'limited',
      branch: { id: MAIN, source: 'mainFallback' },
      message: `Qualor 0.17.3 on ${origin}: connected mode is limited until the server is upgraded to 0.18. No analysis of feature-x yet: showing main`,
    });
  });

  it('refuses a server URL that is not http(s), or holds user info, without showing it (M2)', async () => {
    const { fake, port, mode } = await setup();
    for (const serverUrl of ['https://user:secret@q.example.com', 'ftp://q.example.com']) {
      mode.foldersChanged([folder({ serverUrl })]);
      await mode.idle();
      expect(port.lastBinding(FOLDER)).toMatchObject({
        state: 'error',
        serverUrl: null,
        message: 'qualor.serverUrl must be an http(s) URL without user info, query or fragment',
      });
    }
    expect(JSON.stringify(port.notifications)).not.toContain('secret');
    expect(port.logText()).not.toContain('secret');
    expect(fake.requests).toHaveLength(0);
  });

  it('refuses a CA file inside the workspace folder', async () => {
    const { fake, port, mode } = await setup();
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    const inside = path.join(root, 'ca.pem');
    writeFileSync(inside, PEM);
    for (const caFile of [inside, 'ca.pem']) {
      mode.foldersChanged([folder({ serverUrl: fake.url, caFile })]);
      await mode.idle();
      expect(port.lastBinding(FOLDER)).toMatchObject({
        state: 'error',
        serverUrl: fake.url,
        message: 'qualor.caFile must be an absolute path outside the workspace folder',
      });
    }
    const missing = path.join(tmp('qualor-ca-'), 'missing.pem');
    mode.foldersChanged([folder({ serverUrl: fake.url, caFile: missing })]);
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.message).toBe(
      `qualor.caFile ${missing} cannot be used (ENOENT)`,
    );
    expect(fake.requests).toHaveLength(0);
  });

  it('hides a transitioned issue at once and refreshes', async () => {
    const { fake, port, mode, pull } = await bound();
    expect(await pull()).toHaveLength(1);
    const refreshes = port.refreshes();
    expect(
      await mode.transition({
        folderUri: FOLDER,
        issueId: ISSUE,
        status: 'false_positive',
        comment: 'test data',
      }),
    ).toEqual({ ok: true });
    expect(port.refreshes()).toBe(refreshes + 1);
    expect(await pull()).toEqual([]);
    const post = fake.requests.find((r) => r.method === 'POST');
    expect(JSON.parse(post!.body.toString('utf8'))).toEqual({
      to: 'false_positive',
      comment: 'test data',
    });
    // A folder that is not connected answers NOT_CONNECTED.
    expect(
      await mode.transition({
        folderUri: 'file:///elsewhere',
        issueId: ISSUE,
        status: 'wont_fix',
        comment: '',
      }),
    ).toMatchObject({ ok: false, status: 0, code: 'NOT_CONNECTED' });
  });

  describe('branchIssues', () => {
    const OTHER = '00000000-0000-7000-8000-0000000000a9';
    const file = (rel: string) => {
      mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      writeFileSync(path.join(root, rel), 'x');
    };

    it('answers NOT_CONNECTED for a folder without server data', async () => {
      const { mode } = await setup();
      expect(
        await mode.branchIssues(
          { folderUri: 'file:///elsewhere', groupBy: 'file', newCodeOnly: false, group: null },
          new AbortController().signal,
        ),
      ).toMatchObject({ ok: false, status: 0, code: 'NOT_CONNECTED' });
    });

    it('lists the issues of the bound branch, and their ids join the published set', async () => {
      const { fake, mode, f } = await bound({
        state: { issues: [serverIssue(), serverIssue({ id: OTHER, path: 'src/never-opened.ts' })] },
      });
      file('src/never-opened.ts');
      const signal = new AbortController().signal;
      const groups = await mode.branchIssues(
        { folderUri: f.uri, groupBy: 'file', newCodeOnly: false, group: null },
        signal,
      );
      expect(groups).toMatchObject({ ok: true, kind: 'groups', branchId: FEAT, total: 2, rest: 0 });
      const r = await mode.branchIssues(
        { folderUri: f.uri, groupBy: 'file', newCodeOnly: false, group: 'src/never-opened.ts' },
        signal,
      );
      expect(r).toMatchObject({ ok: true, kind: 'issues', truncated: false });
      expect(r.ok && r.kind === 'issues' ? r.issues[0]!.uri : null).toBe(
        pathToFileURL(path.join(root, 'src/never-opened.ts')).href,
      );
      // No diagnostic of that file was ever pulled: only the listing published the id.
      expect(
        await mode.transition({
          folderUri: f.uri,
          issueId: OTHER,
          status: 'false_positive',
          comment: 'c',
        }),
      ).toEqual({ ok: true });
      expect(fake.requests.some((q) => q.method === 'POST')).toBe(true);
    });

    it('keeps the ids of a listing that a rebind of the same branch overtook', async () => {
      const { fake, mode, f } = await bound({
        state: { issues: [serverIssue(), serverIssue({ id: OTHER, path: 'src/never-opened.ts' })] },
      });
      file('src/never-opened.ts');
      fake.delay('issues', 300);
      const listing = mode.branchIssues(
        { folderUri: f.uri, groupBy: 'file', newCodeOnly: false, group: 'src/never-opened.ts' },
        new AbortController().signal,
      );
      // The window got focus while the page was on its way: the folder binds again.
      mode.refresh();
      await mode.idle();
      expect(await listing).toMatchObject({ ok: true, kind: 'issues' });
      expect(
        await mode.transition({
          folderUri: f.uri,
          issueId: OTHER,
          status: 'false_positive',
          comment: 'c',
        }),
      ).toEqual({ ok: true });
    });
  });

  it('answers InvalidParamsError to malformed params, before any request', async () => {
    const { fake, mode, pull } = await bound();
    await pull();
    const sent = fake.requests.length;
    const valid = { folderUri: FOLDER, issueId: ISSUE, status: 'wont_fix', comment: 'c' };
    const transitions: unknown[] = [
      { ...valid, issueId: 'x' },
      { ...valid, status: 'resolved' },
      { ...valid, comment: 'c'.repeat(2_001) },
      { ...valid, comment: 1 },
      null,
    ];
    for (const p of transitions) {
      await expect(mode.transition(p as never)).rejects.toBeInstanceOf(InvalidParamsError);
    }
    await expect(
      mode.ai({ folderUri: FOLDER, issueId: 'x', feature: 'explain' }, quiet()),
    ).rejects.toBeInstanceOf(InvalidParamsError);
    await expect(
      mode.ai({ folderUri: FOLDER, issueId: ISSUE, feature: 'triage' } as never, quiet()),
    ).rejects.toBeInstanceOf(InvalidParamsError);
    await expect(
      mode.ruleDescription({ folderUri: FOLDER, ruleKey: 1 } as never),
    ).rejects.toBeInstanceOf(InvalidParamsError);
    expect(fake.requests).toHaveLength(sent);
    await expect(
      mode.transition({ ...valid, comment: 'c'.repeat(2_000) } as never),
    ).resolves.toEqual({ ok: true });
  });

  it('asks qualor/selectProject on every rebind that finds several projects or none, and binds the answer', async () => {
    const REMOTE = 'https://git.example.com/acme/x.git';
    const { fake, port, git, mode, origin } = await setup({
      state: {
        projects: [PROJECT_X, PROJECT_Y],
        repositories: { [REMOTE]: [refOf(PROJECT_X), refOf(PROJECT_Y)] },
      },
    });
    git.state.remote = REMOTE;
    port.answer((p) => Promise.resolve({ projectId: p.candidates[1]!.id }));
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
    mode.foldersChanged([folder({ serverUrl: fake.url, key: null })]);
    await mode.idle();
    const candidates = [
      { id: PROJECT, key: KEY, name: 'Acme X' },
      { id: OTHER, key: 'acme/y', name: 'Acme Y' },
    ];
    expect(port.selects).toEqual([{ folderUri: FOLDER, candidates }]);
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'connected',
      project: { id: OTHER, key: 'acme/y' },
    });
    mode.refresh();
    await mode.idle();
    expect(port.selects).toHaveLength(2);

    // The remote matches no project: the candidates are the projects the user sees.
    git.state.remote = 'https://git.example.com/acme/other.git';
    port.answer(() => Promise.resolve({ projectId: PROJECT }));
    mode.refresh();
    await mode.idle();
    expect(port.selects[2]).toEqual({ folderUri: FOLDER, candidates });
    expect(port.lastBinding(FOLDER)?.project?.id).toBe(PROJECT);

    // A dismissed picker (or an answer the LSP cannot read) binds no project.
    port.answer(() => Promise.resolve({ projectId: null }));
    mode.refresh();
    await mode.idle();
    expect(port.lastBinding(FOLDER)).toMatchObject({
      state: 'error',
      project: null,
      message: `No project on ${origin} is bound to this folder`,
    });
    port.answer(() => Promise.resolve({ nope: true } as never));
    mode.refresh();
    await mode.idle();
    expect(port.selects).toHaveLength(5);
    expect(port.lastBinding(FOLDER)?.project).toBeNull();
  });

  it.each([
    ['fix is on', { enabled: true, explain: true, fix: true }, true],
    ['fix is off', { enabled: true, explain: true, fix: false }, false],
    ['an older server sends no fix field', { enabled: true, explain: true }, false],
    ['the organisation switched AI off', { enabled: false, explain: true, fix: true }, false],
  ])('offers the fix action only when fix is on (%s)', async (_name, ai, fix) => {
    const { mode, pull } = await bound({ state: { ai: { [ORG]: ai } } });
    const [d] = await pull();
    const data = d!.data as QualorDiagnosticData;
    const actions = mode.codeActions(data, { uri: 'file:///w/src/a.ts', line: 7 });
    expect(actions.map((a) => a.command?.command)).toEqual(
      fix
        ? ['qualor.markFalsePositive', 'qualor.markWontFix', 'qualor.explain', 'qualor.suggestFix']
        : [
            'qualor.markFalsePositive',
            'qualor.markWontFix',
            ...(ai.enabled ? ['qualor.explain'] : []),
          ],
    );
    if (fix) {
      expect(actions[3]).toMatchObject({
        title: 'Qualor: Suggest a fix with AI',
        kind: 'quickfix',
        command: {
          command: 'qualor.suggestFix',
          arguments: [data, { uri: 'file:///w/src/a.ts', line: 7 }],
        },
      });
    }
  });

  it('offers the server actions on a server issue and describes its rule', async () => {
    const { mode, f, pull } = await bound({
      state: {
        rules: {
          'eslint:no-eval': {
            key: 'eslint:no-eval',
            name: 'No eval',
            descriptionMd: 'Never call eval.',
            helpUri: null,
          },
        },
      },
    });
    const [d] = await pull();
    expect(
      mode.codeActions(d!.data as QualorDiagnosticData, AT).map((a) => a.command?.command),
    ).toEqual(['qualor.markFalsePositive', 'qualor.markWontFix', 'qualor.explain']);
    expect(
      mode.codeActions(
        { ...(d!.data as QualorDiagnosticData), folderUri: 'file:///elsewhere' },
        AT,
      ),
    ).toEqual([]);
    const described = await mode.ruleDescription({ folderUri: FOLDER, ruleKey: 'eslint:no-eval' });
    expect(described).toMatchObject({ title: 'No eval' });
    expect(described.markdown).toContain('Never call eval');
    // The help URI of a local finding stands in where the server knows no rule.
    await mode.diagnostics(input(f, localResult([localFinding(1)])), quiet());
    expect(await mode.ruleDescription({ folderUri: FOLDER, ruleKey: 'qualor:r1' })).toEqual({
      title: 'qualor:r1',
      markdown: null,
      helpUri: 'https://rules.example.com/r1',
    });
  });

  it('never logs or notifies the token', async () => {
    const { fake, port, mode } = await setup({
      state: {
        aiRequests: {
          'ai-1': {
            id: 'ai-1',
            issueId: ISSUE,
            status: 'succeeded',
            error: null,
            result: { kind: 'explain', summary: 'S', explanation: 'E', howToFix: 'F' },
          },
        },
      },
    });
    // The first token is refused: qualor/tokenExpired, then the new one.
    fake.token = NEW;
    mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'oauth' });
    const f = folder({ serverUrl: fake.url });
    const pull = (relPath = REL) => mode.diagnostics(input(f, null, relPath), quiet());
    mode.foldersChanged([f]);
    await vi.waitFor(() => expect(port.expired()).toHaveLength(1));
    mode.setToken({ serverUrl: fake.url, accessToken: NEW, kind: 'oauth' });
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.state).toBe('connected');
    expect(await pull()).toHaveLength(1);
    expect(
      await mode.transition({
        folderUri: FOLDER,
        issueId: ISSUE,
        status: 'wont_fix',
        comment: 'x',
      }),
    ).toEqual({ ok: true });
    expect(
      await mode.ai({ folderUri: FOLDER, issueId: ISSUE, feature: 'explain' }, quiet()),
    ).toMatchObject({ ok: true });
    await mode.ruleDescription({ folderUri: FOLDER, ruleKey: 'eslint:no-eval' });
    // Failures that log: a 5xx whose problem echoes the token, an invalid setToken, a lost project.
    fake.fail('issues', 503, 'UNAVAILABLE', { detail: `echo ${NEW}` });
    await pull('src/b.ts');
    mode.setToken({ serverUrl: fake.url, accessToken: NEW, kind: 'bearer' } as never);
    fake.state.visible = false;
    mode.refresh();
    await mode.idle();
    expect(port.lastBinding(FOLDER)?.state).toBe('error');
    expect(port.logText()).toContain('debug GET /issues 503');
    for (const secret of [TOKEN, NEW]) {
      expect(port.logText()).not.toContain(secret);
      expect(JSON.stringify(port.notifications)).not.toContain(secret);
      expect(JSON.stringify(port.messages)).not.toContain(secret);
    }
  });

  it('ends a removed folder: its bind in flight is aborted and it sends nothing more (M10)', async () => {
    const { fake, port, mode, f: kept } = await bound();
    const goneRoot = tmp('qualor-connected-');
    const gone = folder({ serverUrl: fake.url, root: goneRoot });
    mode.foldersChanged([kept, gone]);
    await mode.idle();
    expect(port.lastBinding(gone.uri)?.state).toBe('connected');
    const sent = port.bindings(gone.uri).length;
    // Both folders rebind slowly; the second one is removed meanwhile.
    fake.delay('version', 300);
    fake.state.projects[0]!.name = 'Acme X, renamed';
    mode.refresh();
    await vi.waitFor(() =>
      expect(fake.requests.filter((r) => r.url === '/api/v0/system/version')).toHaveLength(4),
    );
    const started = performance.now();
    mode.foldersChanged([kept]);
    await mode.idle();
    expect(port.bindings(gone.uri)).toHaveLength(sent);
    expect(port.lastBinding(kept.uri)?.project?.name).toBe('Acme X, renamed');
    expect(mode.binding(gone.uri)).toMatchObject({ state: 'local', project: null });
    const local = localResult([localFinding(1)]);
    expect(await mode.diagnostics(input(gone, local), quiet())).toEqual(
      localDiagnostics(input(gone, local)),
    );
    expect(performance.now() - started).toBeLessThan(2_000);
    // Added again, it is a new folder: it binds and sends its first binding again.
    fake.delay('version', 0);
    mode.foldersChanged([kept, gone]);
    await mode.idle();
    expect(port.bindings(gone.uri)).toHaveLength(sent + 1);
  });

  it.each([
    ['project', 'project'],
    ['the branch lookup', 'branchesByName'],
  ] as const)(
    'drops the data and says "not visible" when %s answers 404 at a rebind (M10)',
    async (_name, route) => {
      const { fake, port, mode, origin, pull } = await bound();
      expect(await pull()).toHaveLength(1);
      fake.fail(route, 404, 'NOT_FOUND');
      mode.refresh();
      await mode.idle();
      expect(port.lastBinding(FOLDER)).toMatchObject({
        state: 'error',
        project: null,
        message: `Project ${KEY} is not visible to you on ${origin}`,
      });
      expect(await pull()).toEqual([]);
    },
  );

  describe('dispose (F4, F12)', () => {
    it('aborts a request in flight to a slow server and leaves no timer or socket behind', async () => {
      const sockets: net.Socket[] = [];
      const slow = await serve(() => {
        // never answers
      });
      slow.server.on('connection', (socket: net.Socket) => sockets.push(socket));
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
      const port = fakePort();
      const mode = new ConnectedMode(port.port, { git: stubGit(), ownVersion: '0.18.6' });
      mode.setToken({ serverUrl: slow.url, accessToken: TOKEN, kind: 'pat' });
      mode.foldersChanged([folder({ serverUrl: slow.url })]);
      await vi.waitFor(() => expect(slow.requests).toHaveLength(1));
      expect(vi.getTimerCount()).toBeGreaterThan(0);
      const started = performance.now();
      await mode.dispose();
      expect(performance.now() - started).toBeLessThan(1_000);
      expect(vi.getTimerCount()).toBe(0);
      vi.useRealTimers();
      expect(sockets).toHaveLength(1);
      await Promise.all(
        sockets.map((s) =>
          s.destroyed ? undefined : new Promise<void>((resolve) => s.once('close', resolve)),
        ),
      );
      expect(port.bindings(FOLDER)).toEqual([]);
    });

    it('ends a wait for a new token, a pending project picker and an AI poll at once, and ignores a late answer', async () => {
      const refusing = await startServer();
      refusing.token = NEW;
      const fake = await startServer({ projects: [PROJECT_X, PROJECT_Y] });
      const port = fakePort();
      let answer: (r: SelectProjectResult) => void = () => undefined;
      port.answer(
        () =>
          new Promise<SelectProjectResult>((resolve) => {
            answer = resolve;
          }),
      );
      const mode = new ConnectedMode(port.port, {
        git: stubGit(),
        ownVersion: '0.18.6',
        tokenWaitMs: 60_000,
      });
      mode.setToken({ serverUrl: refusing.url, accessToken: TOKEN, kind: 'pat' });
      mode.setToken({ serverUrl: fake.url, accessToken: TOKEN, kind: 'pat' });
      const waiting = folder({ serverUrl: refusing.url, root: tmp('qualor-connected-') });
      const picking = folder({ serverUrl: fake.url, key: null, root: tmp('qualor-connected-') });
      const explaining = folder({ serverUrl: fake.url });
      mode.foldersChanged([waiting, picking, explaining]);
      await vi.waitFor(() => {
        expect(port.expired()).toHaveLength(1);
        expect(port.selects).toHaveLength(1);
        expect(port.lastBinding(FOLDER)?.state).toBe('connected');
      });
      const ai = mode
        .ai({ folderUri: FOLDER, issueId: ISSUE, feature: 'explain' }, quiet())
        .catch((e: unknown) => e);
      await vi.waitFor(() =>
        expect(fake.requests.some((r) => r.url.endsWith('/ai/explain'))).toBe(true),
      );
      const started = performance.now();
      await mode.dispose();
      expect(performance.now() - started).toBeLessThan(1_000);
      expect(await ai).toMatchObject({ name: 'AbortError' });
      const sent = [refusing.requests.length, fake.requests.length];
      const notified = port.notifications.length;
      answer({ projectId: PROJECT });
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect([refusing.requests.length, fake.requests.length]).toEqual(sent);
      expect(port.notifications).toHaveLength(notified);
    });
  });
});
