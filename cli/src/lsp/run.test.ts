import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { pathToFileURL } from 'node:url';
import { contextHash, lineHash, splitSourceLines, type ReportFinding } from '@qualor/shared';
import {
  CodeActionKind,
  LSPErrorCodes,
  MessageType,
  TextDocumentSyncKind,
  type CodeAction,
  type ConfigurationParams,
  type Diagnostic,
  type LogMessageParams,
} from 'vscode-languageserver';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Analyzer } from '../analyzers/types';
import { parseCommandLine, type LspFlags } from '../args';
import { VERSION } from '../index';
import { createLogger } from '../log';
import { captureIO } from '../../test/io';
import { startInProcessLsp, type TestLsp } from '../../test/lsp-client';
import { blockedReason } from '../analyzers/process';
import { fakeEngines } from '../../test/lsp-parity';
import { useTempDirs, writeTree } from '../../test/tmp';
import {
  analyzeFile,
  GO_UNSAVED,
  toLocalFindings,
  untrusted,
  type AnalyzeFileDeps,
  type AnalyzeFileInput,
  type AnalyzeFileResult,
  type LocalEngine,
} from './analyze-file';
import { SHOW_RULE_COMMAND } from './code-actions';
import { SonarjsWorker } from './sonarjs-worker';
import type { QualorDiagnosticData } from './diagnostics';
import { LOCAL_ONLY, type DiagnosticsInput, type LspExtension, type LspHost } from './host';
import { runLsp, serverCapabilities, type LspDeps } from './run';
import { LSP_DEBOUNCE_MS } from './scheduler';

/**
 * Counts killActiveProcesses calls (it still kills): only an exit without shutdown makes one.
 * `fail` makes the next call throw once.
 */
const kills = vi.hoisted(() => ({ count: 0, fail: false }));
vi.mock('../analyzers/process', async (importOriginal) => {
  const actual = await importOriginal<{ killActiveProcesses(): void }>();
  return {
    ...actual,
    killActiveProcesses: () => {
      kills.count++;
      actual.killActiveProcesses();
      if (kills.fail) {
        kills.fail = false;
        throw new Error('killing the engines failed');
      }
    },
  };
});

const tmp = useTempDirs();
// Built at run time so the repository's own Gitleaks check does not flag the source.
const SECRET = `qk7-${'abcdefgh1234'}`;
const NOT_GIVEN = 'qualor lsp was started without --engines-dir';
const WORK_PREFIX = 'qualor-lsp-';

const delay = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** Every LSP a test started, ended after it; and the tmpRoot each got, checked for work directories. */
const started: TestLsp[] = [];
const tmpRoots: string[] = [];

/** Timers alive in this process: a test's LSP must leave none of its own behind. */
const timers = (): number => process.getActiveResourcesInfo().filter((r) => r === 'Timeout').length;
let timersBefore = 0;

beforeEach(() => {
  timersBefore = timers();
});

afterEach(async () => {
  for (const lsp of started.splice(0)) await lsp.endInput();
  for (const root of tmpRoots.splice(0)) {
    expect(readdirSync(root).filter((n) => n.startsWith(WORK_PREFIX))).toEqual([]);
  }
  expect(timers()).toBeLessThanOrEqual(timersBefore);
  vi.restoreAllMocks();
});

interface StartOptions {
  flags?: Partial<LspFlags>;
  deps?: LspDeps;
  env?: Record<string, string>;
}

/** An in-process LSP with its own tmpRoot and a 50 ms debounce unless `deps` says otherwise. */
async function start(o: StartOptions = {}): Promise<TestLsp> {
  const tmpRoot = tmp('qualor-lsp-tmproot-');
  tmpRoots.push(tmpRoot);
  const lsp = await startInProcessLsp({
    flags: { enginesDir: null, rulesDir: null, ...o.flags },
    deps: { debounceMs: 50, tmpRoot, ...o.deps },
    ...(o.env !== undefined && { env: o.env }),
  });
  started.push(lsp);
  return lsp;
}

const workDirsIn = (root: string): string[] =>
  readdirSync(root).filter((n) => n.startsWith(WORK_PREFIX));

interface Folder {
  dir: string;
  uri: string;
  file(rel: string): string;
}

/** A workspace folder holding qualor.yml (so it is its own root) and `files`. */
function folderWith(files: Record<string, string> = {}): Folder {
  const dir = tmp('qualor-lsp-folder-');
  writeTree(dir, { 'qualor.yml': 'version: 1\n', ...files });
  return {
    dir,
    uri: pathToFileURL(dir).href,
    file: (rel) => pathToFileURL(path.join(dir, ...rel.split('/'))).href,
  };
}

/** An engines or rules directory outside every folder, holding one file so it is not "empty". */
function filledDir(): string {
  const dir = tmp('qualor-lsp-dir-');
  writeFileSync(path.join(dir, 'README.txt'), 'placeholder\n');
  return dir;
}

/** A finding of `engineId` on `line` of `text`, hashed as the normaliser hashes it. */
function located(
  text: string,
  relPath: string,
  engineId: string,
  ruleId: string,
  line: number,
): ReportFinding {
  const lines = splitSourceLines(text);
  return {
    engineId,
    ruleId,
    message: `${ruleId} on line ${line}`,
    location: { path: relPath, startLine: line, startColumn: 1, endLine: line, endColumn: 4 },
    lineHash: lineHash(lines, line, line),
    contextHash: contextHash(lines, line, line),
  };
}

/** What the fake engines find: `eval(` for qualor and `print(` for ruff, each when enabled. */
function fakeResult(input: AnalyzeFileInput): AnalyzeFileResult {
  const findings: ReportFinding[] = [];
  splitSourceLines(input.text).forEach((line, i) => {
    const at = (engine: LocalEngine, rule: string) =>
      findings.push(located(input.text, input.relPath, engine, rule, i + 1));
    if (input.engines.enabled.has('qualor') && line.includes('eval(')) at('qualor', 'fake/eval');
    if (input.engines.enabled.has('ruff') && line.includes('print(')) at('ruff', 'T201');
  });
  return {
    inScope: true,
    file: { language: 'python', kind: 'main' },
    findings: toLocalFindings([], findings),
    skipped: [],
    timingsMs: {},
    warnings: [],
  };
}

interface AnalyzeCall {
  input: AnalyzeFileInput;
  deps: AnalyzeFileDeps | undefined;
  enabled: LocalEngine[];
  at: number;
}

/** A fake analyzeFile recording its calls; `respond` decides each result (fakeResult by default). */
function fakeAnalyze(
  respond: (input: AnalyzeFileInput, deps?: AnalyzeFileDeps) => Promise<AnalyzeFileResult> = (i) =>
    Promise.resolve(fakeResult(i)),
) {
  const calls: AnalyzeCall[] = [];
  const analyze: typeof analyzeFile = (input, deps) => {
    calls.push({ input, deps, enabled: [...input.engines.enabled].sort(), at: performance.now() });
    return respond(input, deps);
  };
  return { analyze, calls };
}

/** A run that waits until its signal aborts, then rejects with the reason. */
function untilAborted(input: AnalyzeFileInput): Promise<AnalyzeFileResult> {
  return new Promise((_resolve, reject) => {
    input.signal.addEventListener('abort', () => reject(input.signal.reason as Error), {
      once: true,
    });
  });
}

/** The real analyzeFile with the fake engines in place of the adapters. */
function withFakeEngines(analyzers = fakeEngines()): typeof analyzeFile {
  return (input, deps) => analyzeFile(input, { ...deps, analyzers });
}

/** An extension that serves the local diagnostics, as LOCAL_ONLY, and records what it sees. */
function recording(codeActions: LspExtension['codeActions'] = () => []) {
  const hosts: LspHost[] = [];
  const inputs: DiagnosticsInput[] = [];
  const foldersChanged: string[][] = [];
  const extension: LspExtension = {
    attach: (host) => {
      hosts.push(host);
    },
    diagnostics: (input, token) => {
      inputs.push(input);
      return LOCAL_ONLY.diagnostics(input, token);
    },
    codeActions,
    foldersChanged: (folders) => {
      foldersChanged.push(folders.map((f) => f.uri));
    },
    dispose: () => Promise.resolve(),
  };
  return { extension, hosts, inputs, foldersChanged };
}

const warnings = (messages: readonly LogMessageParams[]) =>
  messages.filter((m) => m.type === MessageType.Warning || m.type === MessageType.Error);

const configurationPulls = (lsp: TestLsp) =>
  lsp.serverRequests.filter((r) => r.method === 'workspace/configuration');

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** A gate a test opens: `wait` resolves once `open` was called. */
function gate(): { wait: Promise<void>; open(): void } {
  let open: () => void = () => undefined;
  const wait = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { wait, open: () => open() };
}

describe('serverCapabilities', () => {
  it('offers pull diagnostics, quick fixes, incremental sync and folder changes (contracts §C5)', () => {
    expect(serverCapabilities()).toEqual({
      textDocumentSync: {
        openClose: true,
        change: TextDocumentSyncKind.Incremental,
        save: { includeText: false },
      },
      diagnosticProvider: {
        identifier: 'qualor',
        interFileDependencies: false,
        workspaceDiagnostics: false,
      },
      codeActionProvider: { codeActionKinds: [CodeActionKind.QuickFix], resolveProvider: false },
      workspace: { workspaceFolders: { supported: true, changeNotifications: true } },
    });
  });
});

describe('qualor lsp', () => {
  it("answers initialize with the capabilities of serverCapabilities, serverInfo { name: 'qualor', version: VERSION } and no executeCommandProvider", async () => {
    const folder = folderWith();
    const rec = recording();
    const lsp = await start({ deps: { extension: rec.extension } });
    const options = { clientName: 'qualor-vscode', clientVersion: '1.2.3', uriScheme: 'vscode' };
    const result = await lsp.initialize({ folders: [folder.uri], initializationOptions: options });
    expect(result.capabilities).toEqual(serverCapabilities());
    expect(result.capabilities.executeCommandProvider).toBeUndefined();
    expect(result.serverInfo).toEqual({ name: 'qualor', version: VERSION });
    await vi.waitFor(() => expect(rec.hosts).toHaveLength(1));
    expect(rec.hosts[0]?.client).toEqual(options);
    expect(rec.hosts[0]?.folders().map((f) => [f.uri, f.root])).toEqual([[folder.uri, folder.dir]]);
    expect(warnings(lsp.logMessages)).toEqual([]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('takes no client from initializationOptions that are not three strings of at most 200 characters, and warns once', async () => {
    for (const initializationOptions of [
      { clientName: 'x'.repeat(201), clientVersion: '1.2.3', uriScheme: 'vscode' },
      { clientName: 'qualor-vscode', clientVersion: 18, uriScheme: 'vscode' },
      undefined,
    ]) {
      const rec = recording();
      const lsp = await start({ deps: { extension: rec.extension } });
      await lsp.initialize({ folders: [folderWith().uri], initializationOptions });
      await vi.waitFor(() => expect(rec.hosts).toHaveLength(1));
      expect(rec.hosts[0]?.client).toBeNull();
      expect(warnings(lsp.logMessages)).toHaveLength(1);
      expect(warnings(lsp.logMessages)[0]?.message).toContain('initializationOptions');
      expect(await lsp.shutdownAndExit()).toBe(0);
    }
  });

  it('pulls the qualor section per folder and runs only the engines a folder enables', async () => {
    const a = folderWith();
    const b = folderWith();
    const { analyze, calls } = fakeAnalyze();
    const lsp = await start({ deps: { analyze } });
    await lsp.initialize({
      folders: [a.uri, b.uri],
      settings: (uri: string) => (uri === b.uri ? { localAnalysis: { gitleaks: false } } : {}),
    });
    await lsp.open(a.file('src/a.py'), 'python', 'eval(x)\n');
    await lsp.open(b.file('src/b.py'), 'python', 'eval(x)\n');
    expect(await lsp.pullUntil(a.file('src/a.py'), (d) => d.length === 1)).toHaveLength(1);
    expect(await lsp.pullUntil(b.file('src/b.py'), (d) => d.length === 1)).toHaveLength(1);
    const enabledIn = (root: string) =>
      new Set(calls.filter((c) => c.input.root === root).map((c) => c.enabled.join(',')));
    expect(enabledIn(a.dir)).toEqual(new Set(['gitleaks,quality,qualor,ruff']));
    expect(enabledIn(b.dir)).toEqual(new Set(['quality,qualor,ruff']));
    expect(calls.map((c) => c.input.relPath).sort()).toEqual(['src/a.py', 'src/b.py']);
    expect(configurationPulls(lsp).map((r) => r.params)).toEqual([
      {
        items: [
          { scopeUri: a.uri, section: 'qualor' },
          { scopeUri: b.uri, section: 'qualor' },
        ],
      },
    ]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('pulls the configuration again on workspace/didChangeConfiguration with settings null, and applies it', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const rec = recording();
    const lsp = await start({ deps: { analyze, extension: rec.extension } });
    await lsp.initialize({ folders: [folder.uri], settings: {} });
    await lsp.open(uri, 'python', 'print(x)\n');
    expect(await lsp.pullUntil(uri, (d) => d.length === 1)).toHaveLength(1);
    expect(calls.at(-1)?.enabled).toContain('ruff');
    expect(
      lsp.serverRequests
        .filter((r) => r.method === 'client/registerCapability')
        .map((r) => (r.params as { registrations: { method: string }[] }).registrations[0]?.method),
    ).toEqual(['workspace/didChangeConfiguration']);
    await delay(150);
    const refreshes = lsp.refreshes;
    const changes = rec.foldersChanged.length;
    lsp.setSettings({ localAnalysis: { ruff: false } });
    await lsp.notify('workspace/didChangeConfiguration', { settings: null });
    await vi.waitFor(() => expect(lsp.refreshes).toBeGreaterThan(refreshes));
    expect(configurationPulls(lsp)).toHaveLength(2);
    expect(rec.foldersChanged.length).toBeGreaterThan(changes);
    expect(await lsp.pullUntil(uri, (d) => d.length === 0)).toEqual([]);
    expect(calls.at(-1)?.enabled).toEqual(['gitleaks', 'quality', 'qualor']);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('without --engines-dir and --rules-dir, still answers every request, with each engine skipped for that reason', async () => {
    const folder = folderWith({ 'app/a.py': 'import os\nprint(1)\n' });
    const uri = folder.file('app/a.py');
    const rec = recording();
    const lsp = await start({ deps: { extension: rec.extension } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'import os\nprint(1)\n');
    expect(await lsp.pull(uri)).toMatchObject({ kind: 'full', items: [] });
    expect(rec.inputs.at(-1)?.local?.skipped).toEqual([
      { engine: 'qualor', reason: NOT_GIVEN },
      { engine: 'quality', reason: NOT_GIVEN },
      { engine: 'gitleaks', reason: NOT_GIVEN },
      { engine: 'ruff', reason: NOT_GIVEN },
    ]);
    expect(await lsp.codeActions(uri, [])).toEqual([]);
    const info = lsp.logMessages.filter((m) => m.type === MessageType.Info);
    expect(info.filter((m) => m.message.includes('--engines-dir'))).toHaveLength(1);
    expect(info.find((m) => m.message.includes('--engines-dir'))?.message).toContain('--rules-dir');
    // The one info line says it; no warning per folder and engine.
    expect(warnings(lsp.logMessages)).toEqual([]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('takes an empty --engines-dir and --rules-dir from the command line as not given', async () => {
    const enginesDir = tmp('qualor-lsp-empty-engines-');
    const rulesDir = tmp('qualor-lsp-empty-rules-');
    const command = parseCommandLine([
      'lsp',
      '--stdio',
      '--engines-dir',
      enginesDir,
      '--rules-dir',
      rulesDir,
    ]);
    if (command.name !== 'lsp') throw new Error(`parsed ${command.name}`);
    expect(command.flags).toEqual({ enginesDir, rulesDir });
    const folder = folderWith({ 'app/a.py': 'print(1)\n' });
    const uri = folder.file('app/a.py');
    const rec = recording();
    const lsp = await start({ flags: command.flags, deps: { extension: rec.extension } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    expect(await lsp.pull(uri)).toMatchObject({ kind: 'full', items: [] });
    expect(rec.inputs.at(-1)?.local?.skipped).toEqual([
      { engine: 'qualor', reason: NOT_GIVEN },
      { engine: 'quality', reason: NOT_GIVEN },
      { engine: 'gitleaks', reason: NOT_GIVEN },
      { engine: 'ruff', reason: NOT_GIVEN },
    ]);
    const info = lsp.logMessages.filter((m) => m.type === MessageType.Info);
    const off = info.find((m) => m.message.includes('--engines-dir'))?.message ?? '';
    expect(off).toContain('empty');
    expect(off).toContain('--rules-dir');
    expect(warnings(lsp.logMessages)).toEqual([]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it("serves an opened document's diagnostics after one analysis, without the debounce", async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const lsp = await start({ deps: { analyze, debounceMs: 60_000 } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'x = 1\neval(x)\nprint(x)\n');
    const items = await lsp.pullUntil(uri, (d) => d.length === 2, 5_000);
    expect(items.map((d) => [d.code, d.range.start.line, d.source])).toEqual([
      ['qualor:fake/eval', 1, 'Qualor'],
      ['ruff:T201', 2, 'Qualor'],
    ]);
    expect(items[0]?.data).toEqual({
      ruleKey: 'qualor:fake/eval',
      engine: 'qualor',
      origin: 'local',
      folderUri: folder.uri,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.input).toMatchObject({ root: folder.dir, relPath: 'app/main.py' });
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('uses a 500 ms debounce unless told otherwise', async () => {
    expect(LSP_DEBOUNCE_MS).toBe(500);
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const lsp = await start({ deps: { analyze, debounceMs: undefined } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    await lsp.pullUntil(uri, (d) => d.length === 1);
    const changedAt = performance.now();
    await lsp.change(uri, 2, 'x = 1\nprint(2)\n');
    await lsp.pullUntil(uri, (d) => d[0]?.range.start.line === 1);
    expect(calls).toHaveLength(2);
    expect((calls[1]?.at ?? 0) - changedAt).toBeGreaterThanOrEqual(LSP_DEBOUNCE_MS - 10);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('cancels the running analysis when the document changes, and never returns its findings', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze((input) =>
      input.text.startsWith('# v1') ? untilAborted(input) : Promise.resolve(fakeResult(input)),
    );
    const lsp = await start({ deps: { analyze } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', '# v1\nprint(a)\n');
    const first = lsp.pull(uri).then(
      () => null,
      (e: unknown) => e,
    );
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    await lsp.change(uri, 2, '# v2\n\nprint(b)\n');
    expect(await first).toMatchObject({
      code: LSPErrorCodes.ServerCancelled,
      data: { retriggerRequest: true },
    });
    const items = await lsp.pullUntil(uri, (d) => d.length > 0);
    expect(items.map((d) => d.range.start.line)).toEqual([2]);
    expect(calls[0]?.input.signal.aborted).toBe(true);
    expect(calls.slice(1).every((c) => c.input.text.startsWith('# v2'))).toBe(true);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('sends workspace/diagnostic/refresh when a save run finishes with no request waiting', async () => {
    for (const refreshSupport of [true, false]) {
      const folder = folderWith();
      const uri = folder.file('app/main.py');
      const { analyze, calls } = fakeAnalyze();
      const lsp = await start({ deps: { analyze } });
      await lsp.initialize({ folders: [folder.uri], refreshSupport });
      await lsp.open(uri, 'python', 'print(1)\n');
      await lsp.pullUntil(uri, (d) => d.length === 1);
      await delay(150);
      const before = lsp.refreshes;
      await lsp.save(uri);
      await vi.waitFor(() => expect(calls).toHaveLength(2));
      if (refreshSupport) {
        await vi.waitFor(() => expect(lsp.refreshes).toBe(before + 1));
      } else {
        await delay(150);
        expect(lsp.serverRequests.map((r) => r.method)).not.toContain(
          'workspace/diagnostic/refresh',
        );
      }
      expect(await lsp.shutdownAndExit()).toBe(0);
    }
  });

  it('answers unchanged when the previous result id still holds, and analyses nothing again after a refresh', async () => {
    const folder = folderWith();
    const a = folder.file('app/a.py');
    const b = folder.file('app/b.py');
    const { analyze, calls } = fakeAnalyze();
    const lsp = await start({ deps: { analyze } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(a, 'python', 'print(1)\n');
    const first = await lsp.pull(a);
    if (first.kind !== 'full') throw new Error('expected a full report');
    expect(first.items).toHaveLength(1);
    expect(first.resultId).toMatch(/^1:[0-9a-f]{16}$/);
    expect(await lsp.pull(a, first.resultId)).toEqual({
      kind: 'unchanged',
      resultId: first.resultId,
    });
    expect(await lsp.pull(a, '1:0000000000000000')).toMatchObject({ kind: 'full' });
    // Ruling F16: b's run ends with no request waiting, so a refresh goes out; a's result holds.
    await delay(150);
    const refreshes = lsp.refreshes;
    await lsp.open(b, 'python', 'print(2)\n');
    await vi.waitFor(() => expect(lsp.refreshes).toBeGreaterThan(refreshes));
    expect(await lsp.pull(a, first.resultId)).toEqual({
      kind: 'unchanged',
      resultId: first.resultId,
    });
    expect(calls.filter((c) => c.input.relPath === 'app/a.py')).toHaveLength(1);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('returns no diagnostics for a file outside every folder, an untitled document and an excluded file', async () => {
    const folder = folderWith({
      'qualor.yml': 'version: 1\nsources:\n  exclude:\n    - "gen/**"\n',
      'gen/a.py': 'print(1)\n',
    });
    const outside = pathToFileURL(path.join(tmp('qualor-lsp-outside-'), 'b.py')).href;
    const untitled = 'untitled:Untitled-1';
    const excluded = folder.file('gen/a.py');
    const fakes = fakeEngines();
    const prepares = (['qualor', 'gitleaks', 'ruff'] as const).map((id) => {
      const spy = vi.fn(fakes[id].prepare);
      fakes[id] = { ...fakes[id], prepare: spy };
      return spy;
    });
    const { analyze, calls } = fakeAnalyze(withFakeEngines(fakes));
    const lsp = await start({
      flags: { enginesDir: filledDir(), rulesDir: filledDir() },
      deps: { analyze },
    });
    await lsp.initialize({ folders: [folder.uri] });
    for (const uri of [outside, untitled, excluded]) await lsp.open(uri, 'python', 'print(1)\n');
    expect(await lsp.pull(outside)).toEqual({ kind: 'full', items: [] });
    expect(await lsp.pull(untitled)).toEqual({ kind: 'full', items: [] });
    expect(await lsp.pull(excluded)).toMatchObject({ kind: 'full', items: [] });
    expect(calls.map((c) => c.input.relPath)).toEqual(['gen/a.py']);
    for (const spy of prepares) expect(spy).not.toHaveBeenCalled();
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it("clears an open file's diagnostics after qualor.yml starts excluding it", async () => {
    const folder = folderWith({ 'app/a.py': 'print("x")\n', 'app/b.py': 'print("y")\n' });
    const uri = folder.file('app/a.py');
    const other = folder.file('app/b.py');
    const rec = recording();
    const lsp = await start({
      flags: { enginesDir: filledDir(), rulesDir: filledDir() },
      deps: { analyze: withFakeEngines(), extension: rec.extension },
    });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print("x")\n');
    await lsp.open(other, 'python', 'print("y")\n');
    const before = await lsp.pullUntil(uri, (d) => d.length > 0);
    expect(before.map((d) => d.code)).toEqual(['ruff:T201']);
    expect(await lsp.pullUntil(other, (d) => d.length > 0)).toHaveLength(1);
    const changes = rec.foldersChanged.length;
    writeFileSync(
      path.join(folder.dir, 'qualor.yml'),
      'version: 1\nsources:\n  exclude:\n    - "app/**"\n',
    );
    await lsp.save(uri);
    expect(await lsp.pullUntil(uri, (d) => d.length === 0)).toEqual([]);
    expect(rec.inputs.at(-1)?.local?.inScope).toBe(false);
    // The folder's other open document is analysed again, with the new qualor.yml.
    expect(await lsp.pullUntil(other, (d) => d.length === 0)).toEqual([]);
    expect(rec.foldersChanged.length).toBeGreaterThan(changes);
    expect(rec.hosts[0]?.folders()[0]?.config).toMatchObject({ kind: 'ok' });
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('analyses nothing in a folder whose qualor.yml is invalid, and says so once', async () => {
    const folder = folderWith({ 'qualor.yml': 'version: 1\nsources: 7\n' });
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const lsp = await start({ deps: { analyze } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    expect(await lsp.pull(uri)).toMatchObject({ kind: 'full', items: [] });
    for (const version of [2, 3]) {
      await lsp.change(uri, version, `print(${version})\n`);
      expect(await lsp.pullUntil(uri, () => true)).toEqual([]);
    }
    expect(calls).toEqual([]);
    const said = warnings(lsp.logMessages).filter((m) => m.message.includes('qualor.yml'));
    expect(said).toHaveLength(1);
    expect(said[0]?.message).toContain(folder.uri);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('takes in a workspace folder added later: its settings are pulled and its documents analysed', async () => {
    const first = folderWith();
    const added = folderWith();
    const uri = added.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const rec = recording();
    const lsp = await start({ deps: { analyze, extension: rec.extension } });
    await lsp.initialize({ folders: [first.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    expect(await lsp.pull(uri)).toEqual({ kind: 'full', items: [] });
    await lsp.notify('workspace/didChangeWorkspaceFolders', {
      event: { added: [{ uri: added.uri, name: 'added' }], removed: [] },
    });
    expect(await lsp.pullUntil(uri, (d) => d.length === 1)).toHaveLength(1);
    expect(calls.map((c) => c.input.root)).toEqual([added.dir]);
    expect(configurationPulls(lsp).at(-1)?.params).toEqual({
      items: [
        { scopeUri: first.uri, section: 'qualor' },
        { scopeUri: added.uri, section: 'qualor' },
      ],
    });
    expect(rec.foldersChanged.at(-1)).toEqual([first.uri, added.uri]);
    await lsp.notify('workspace/didChangeWorkspaceFolders', {
      event: { added: [], removed: [{ uri: added.uri, name: 'added' }] },
    });
    expect(await lsp.pullUntil(uri, (d) => d.length === 0)).toEqual([]);
    expect(rec.foldersChanged.at(-1)).toEqual([first.uri]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('logs the reason an engine is skipped once per folder and engine, not per analysis', async () => {
    const folder = folderWith({
      'qualor.yml': 'version: 1\nanalyzers:\n  ruff:\n    enabled: false\n',
    });
    const uri = folder.file('app/a.py');
    const lsp = await start({
      flags: { enginesDir: filledDir(), rulesDir: filledDir() },
      deps: { analyze: withFakeEngines() },
    });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    await lsp.pull(uri);
    for (const version of [2, 3]) {
      await lsp.change(uri, version, `print(${version})\n`);
      await lsp.pullUntil(uri, () => true);
    }
    const ruff = lsp.logMessages.filter(
      (m) => m.message.includes('ruff') && m.message.includes('disabled in qualor.yml'),
    );
    expect(ruff).toHaveLength(1);
    expect(ruff[0]?.type).toBe(MessageType.Warning);
    expect(ruff[0]?.message).toContain(folder.uri);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('the board hears every analysis', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze } = fakeAnalyze((input) =>
      Promise.resolve({ ...fakeResult(input), timingsMs: { qualor: 12 } }),
    );
    const lsp = await start({ deps: { analyze, enginesDelayMs: 20 } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    await lsp.pull(uri);
    const first = (await lsp.nextNotification('qualor/engines')) as { folderUri: string };
    expect(first.folderUri).toBe(folder.uri);
    const next = (await lsp.nextNotification('qualor/engines')) as {
      folderUri: string;
      engines: Array<{ engine: string; state: string; lastFile: string | null }>;
    };
    expect(next.folderUri).toBe(folder.uri);
    expect(next.engines).toHaveLength(8);
    expect(next.engines.find((e) => e.engine === 'qualor')).toMatchObject({
      state: 'ran',
      lastFile: 'app/main.py',
    });
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('a blocked engine is named once', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const reason = blockedReason('C:\\engines\\ast-grep.exe');
    const { analyze } = fakeAnalyze((input) =>
      Promise.resolve({ ...fakeResult(input), skipped: [{ engine: 'quality', reason }] }),
    );
    const lsp = await start({ deps: { analyze } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    await lsp.pull(uri);
    await lsp.change(uri, 2, 'print(2)\n');
    await lsp.pullUntil(uri, () => true);
    expect(await lsp.nextNotification('window/showMessage')).toEqual({
      type: 2,
      message: `Windows blocked ast-grep.exe (Smart App Control or an application control policy), so the editor runs without Qualor code quality rules.`,
    });
    await expect(lsp.nextNotification('window/showMessage', 300)).rejects.toThrow();
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('keeps serving when an analysis throws, and logs it once', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze(() => Promise.reject(new Error('the engine exploded')));
    const lsp = await start({ deps: { analyze } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    expect(await lsp.pull(uri)).toMatchObject({ kind: 'full', items: [] });
    for (const version of [2, 3]) {
      await lsp.change(uri, version, `print(${version})\n`);
      expect(await lsp.pullUntil(uri, () => true)).toEqual([]);
    }
    expect(calls).toHaveLength(3);
    expect(await lsp.codeActions(uri, [])).toEqual([]);
    expect(lsp.logMessages.filter((m) => m.message.includes('the engine exploded'))).toHaveLength(
      1,
    );
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('offers qualor.showRule for each Qualor diagnostic and asks the extension for more', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze } = fakeAnalyze();
    const rec = recording((data: QualorDiagnosticData): CodeAction[] => [
      { title: `Mark ${data.ruleKey} as a false positive`, kind: CodeActionKind.QuickFix },
    ]);
    const lsp = await start({ deps: { analyze, extension: rec.extension } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'eval(x)\nprint(x)\n');
    const items = await lsp.pullUntil(uri, (d) => d.length === 2);
    const foreign: Diagnostic = { ...items[0]!, source: 'eslint' };
    const actions = await lsp.codeActions(uri, [...items, foreign]);
    expect(actions.map((a) => a.title)).toEqual([
      'Show the description of qualor:fake/eval',
      'Show the description of ruff:T201',
      'Mark qualor:fake/eval as a false positive',
      'Mark ruff:T201 as a false positive',
    ]);
    expect(actions[0]?.command).toEqual({
      title: 'Show the description of qualor:fake/eval',
      command: SHOW_RULE_COMMAND,
      arguments: [items[0]?.data],
    });
    expect(rec.hosts).toHaveLength(1);
    expect(rec.hosts[0]?.client?.clientName).toBe('qualor-test-client');
    expect(rec.hosts[0]?.documents().map((d) => [d.uri, d.relPath])).toEqual([
      [uri, 'app/main.py'],
    ]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('attaches the extension before the first configuration pull completes, so a notification sent right after initialized reaches it', async () => {
    const folder = folderWith();
    const received: unknown[] = [];
    const extension: LspExtension = {
      ...LOCAL_ONLY,
      attach: (host) => {
        host.connection.onNotification('qualor/setToken', (params: unknown) => {
          received.push(params);
        });
      },
    };
    const configuration = gate();
    const lsp = await start({ deps: { extension } });
    let answered = false;
    lsp.onRequest('workspace/configuration', async (params) => {
      await configuration.wait;
      answered = true;
      return (params as ConfigurationParams).items.map(() => ({}));
    });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.notify('qualor/setToken', { kind: 'pat' });
    await vi.waitFor(() => expect(received).toEqual([{ kind: 'pat' }]));
    expect(answered).toBe(false);
    configuration.open();
    await vi.waitFor(() => expect(answered).toBe(true));
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('reports each folder with settingsReady false during the first settings pull, then tells the extension of the pulled settings with settingsReady true', async () => {
    const folder = folderWith();
    const hosts: LspHost[] = [];
    const changes: Array<Array<{ uri: string; settingsReady: boolean; gitleaks: boolean }>> = [];
    const extension: LspExtension = {
      ...LOCAL_ONLY,
      attach: (host) => {
        hosts.push(host);
      },
      foldersChanged: (folders) => {
        changes.push(
          folders.map((f) => ({
            uri: f.uri,
            settingsReady: f.settingsReady,
            gitleaks: f.settings.localAnalysis.gitleaks,
          })),
        );
      },
    };
    const configuration = gate();
    const lsp = await start({ deps: { extension } });
    lsp.onRequest('workspace/configuration', async (params) => {
      await configuration.wait;
      return (params as ConfigurationParams).items.map(() => ({
        localAnalysis: { gitleaks: false },
      }));
    });
    await lsp.initialize({ folders: [folder.uri] });
    await vi.waitFor(() => expect(configurationPulls(lsp)).toHaveLength(1));
    const [host] = hosts;
    expect(host?.folders().map((f) => [f.uri, f.settingsReady])).toEqual([[folder.uri, false]]);
    expect(changes.flat().some((f) => f.settingsReady)).toBe(false);
    configuration.open();
    await vi.waitFor(() =>
      expect(changes.at(-1)).toEqual([{ uri: folder.uri, settingsReady: true, gitleaks: false }]),
    );
    expect(host?.folders().map((f) => [f.uri, f.settingsReady])).toEqual([[folder.uri, true]]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('runs nothing for a folder until its settings arrive, then analyses with them', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const configuration = gate();
    const lsp = await start({ deps: { analyze } });
    lsp.onRequest('workspace/configuration', async (params) => {
      await configuration.wait;
      return (params as ConfigurationParams).items.map(() => ({
        localAnalysis: { gitleaks: false },
      }));
    });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    const pending = lsp.pull(uri);
    await delay(200);
    expect(calls).toEqual([]);
    configuration.open();
    expect(await pending).toMatchObject({ kind: 'full', items: [{ code: 'ruff:T201' }] });
    expect(calls.map((c) => c.enabled)).toEqual([['quality', 'qualor', 'ruff']]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('keeps a notification the server sent before nextNotification was called', async () => {
    const extension: LspExtension = {
      ...LOCAL_ONLY,
      attach: (host) => {
        void host.connection.sendNotification('qualor/binding', { n: 1 });
        void host.connection.sendNotification('qualor/binding', { n: 2 });
      },
    };
    const lsp = await start({ deps: { extension } });
    await lsp.initialize({ folders: [folderWith().uri] });
    await delay(100);
    expect(await lsp.nextNotification('qualor/binding')).toEqual({ n: 1 });
    expect(await lsp.nextNotification('qualor/binding')).toEqual({ n: 2 });
    await expect(lsp.nextNotification('qualor/binding', 50)).rejects.toThrow('qualor/binding');
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('shutdown aborts the runs and removes the work directory; exit then returns 0', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze(untilAborted);
    const tmpRoot = tmp('qualor-lsp-tmproot-');
    const lsp = await start({ deps: { analyze, tmpRoot } });
    await lsp.initialize({ folders: [folder.uri] });
    expect(workDirsIn(tmpRoot)).toHaveLength(1);
    await lsp.open(uri, 'python', 'print(1)\n');
    const pending = lsp.pull(uri).catch((e: unknown) => e);
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    const killed = kills.count;
    expect(await lsp.shutdownAndExit()).toBe(0);
    expect(kills.count).toBe(killed);
    expect(calls[0]?.input.signal.aborted).toBe(true);
    expect(workDirsIn(tmpRoot)).toEqual([]);
    await pending;
  });

  it('returns 1 on exit without shutdown, and on the end of the input stream, and cleans up both times', async () => {
    const folder = folderWith({ 'app/a.py': 'import os\n' });
    const uri = folder.file('app/a.py');
    const pidFile = path.join(tmp('qualor-lsp-pid-'), 'pid.txt');
    const hanging: Analyzer = {
      id: 'ruff',
      languages: ['python'],
      prepare: (ctx) =>
        Promise.resolve({
          run: {
            command: process.execPath,
            args: [
              '-e',
              "require('fs').writeFileSync(process.argv[1], String(process.pid)); setInterval(() => {}, 1000);",
              pidFile,
            ],
            cwd: ctx.root,
            sarifPath: path.join(ctx.workDir, 'out.sarif'),
            okExitCodes: [0, 1],
          },
        }),
    };
    const tmpRoot = tmp('qualor-lsp-tmproot-');
    const exiting = await start({
      flags: { enginesDir: filledDir(), rulesDir: filledDir() },
      deps: { analyze: withFakeEngines({ ...fakeEngines(), ruff: hanging }), tmpRoot },
    });
    await exiting.initialize({
      folders: [folder.uri],
      settings: { localAnalysis: { qualor: false, gitleaks: false } },
    });
    await exiting.open(uri, 'python', 'import os\n');
    const pending = exiting.pull(uri).catch((e: unknown) => e);
    await vi.waitFor(
      () => {
        if (!existsSync(pidFile) || readFileSync(pidFile, 'utf8') === '')
          throw new Error('not yet');
      },
      { timeout: 15_000, interval: 50 },
    );
    const pid = Number(readFileSync(pidFile, 'utf8'));
    const killed = kills.count;
    expect(await exiting.exitOnly()).toBe(1);
    expect(kills.count).toBe(killed + 1);
    await vi.waitFor(() => expect(alive(pid)).toBe(false), { timeout: 5_000 });
    expect(workDirsIn(tmpRoot)).toEqual([]);
    await pending;

    const { analyze, calls } = fakeAnalyze(untilAborted);
    const otherRoot = tmp('qualor-lsp-tmproot-');
    const ending = await start({ deps: { analyze, tmpRoot: otherRoot } });
    await ending.initialize({ folders: [folder.uri] });
    await ending.open(uri, 'python', 'import os\n');
    const waiting = ending.pull(uri).catch((e: unknown) => e);
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    expect(await ending.endInput()).toBe(1);
    expect(kills.count).toBe(killed + 2);
    expect(calls[0]?.input.signal.aborted).toBe(true);
    expect(workDirsIn(otherRoot)).toEqual([]);
    await waiting;
  });

  it('returns 1 when the parent process named in initialize is gone', async () => {
    const child = spawn(process.execPath, ['-e', ''], { stdio: 'ignore' });
    await once(child, 'exit');
    const pid = child.pid;
    if (pid === undefined) throw new Error('the child has no pid');
    const lsp = await start({ deps: { parentCheckMs: 20 } });
    // On a busy machine the check ends the server before its answer arrives; the exit code counts.
    await lsp.initialize({ folders: [folderWith().uri], processId: pid }).catch(() => undefined);
    expect(await lsp.exited).toBe(1);
  });

  it('adds no SIGINT, SIGTERM or SIGHUP listener', async () => {
    const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
    const count = () => signals.map((s) => process.listenerCount(s));
    const exit = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('process.exit called');
    });
    const before = count();
    const during: number[][] = [];
    const fakes = fakeEngines();
    const gitleaks: Analyzer = {
      ...fakes.gitleaks,
      prepare: (ctx) => {
        during.push(count());
        return fakes.gitleaks.prepare(ctx);
      },
    };
    const folder = folderWith();
    const uri = folder.file('app/a.py');
    const lsp = await start({
      flags: { enginesDir: filledDir(), rulesDir: filledDir() },
      deps: { analyze: withFakeEngines({ ...fakes, gitleaks }) },
    });
    await lsp.initialize({ folders: [folder.uri] });
    expect(count()).toEqual(before);
    await lsp.open(uri, 'python', `token = "${SECRET}"\n`);
    await lsp.pullUntil(uri, (d) => d.length > 0);
    expect(during.length).toBeGreaterThan(0);
    for (const counts of during) expect(counts).toEqual(before);
    expect(await lsp.shutdownAndExit()).toBe(0);
    expect(count()).toEqual(before);
    expect(exit).not.toHaveBeenCalled();
  });

  it('with securityRulesWhileTyping false, analyses with the qualor engine on open and save only', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const lsp = await start({ deps: { analyze } });
    await lsp.initialize({ folders: [folder.uri], settings: { securityRulesWhileTyping: false } });
    await lsp.open(uri, 'python', 'eval(x)\nprint(x)\n');
    await lsp.pullUntil(uri, (d) => d.length === 2);
    await lsp.change(uri, 2, 'eval(x)\nprint(y)\n');
    await lsp.pullUntil(uri, () => true);
    expect(calls).toHaveLength(2);
    await lsp.save(uri);
    await vi.waitFor(() => expect(calls).toHaveLength(3));
    expect(calls.map((c) => c.enabled)).toEqual([
      ['gitleaks', 'quality', 'qualor', 'ruff'],
      ['gitleaks', 'quality', 'ruff'],
      ['gitleaks', 'quality', 'qualor', 'ruff'],
    ]);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it("masks the protocol library's own lines, such as a failing handler's message, in the log file and window/logMessage", async () => {
    const logFile = path.join(tmp('qualor-lsp-log-'), 'lsp.log');
    const extension: LspExtension = {
      ...LOCAL_ONLY,
      attach: (host) => {
        host.log.addSecrets([SECRET]);
        host.connection.onNotification('qualor/fails', () => {
          throw new Error(`the handler read ${SECRET}`);
        });
      },
    };
    const lsp = await start({ flags: { logFile }, deps: { extension } });
    await lsp.initialize({ folders: [folderWith().uri] });
    await lsp.notify('qualor/fails', {});
    const failed = "Notification handler 'qualor/fails' failed with message: the handler read";
    await vi.waitFor(() =>
      expect(lsp.logMessages.map((m) => m.message)).toContainEqual(expect.stringContaining(failed)),
    );
    expect(await lsp.shutdownAndExit()).toBe(0);
    expect(JSON.stringify(lsp.logMessages)).not.toContain(SECRET);
    const written = readFileSync(logFile, 'utf8');
    expect(written).toContain(failed);
    expect(written).not.toContain(SECRET);
  });

  it('writes no secret Gitleaks found to the log file or window/logMessage, even at debug', async () => {
    const text = `import os\nprint("${SECRET}")\ntoken = "${SECRET}"\n`;
    const folder = folderWith({ 'app/a.py': text });
    const uri = folder.file('app/a.py');
    const logFile = path.join(tmp('qualor-lsp-log-'), 'lsp.log');
    const lsp = await start({
      flags: { enginesDir: filledDir(), rulesDir: filledDir(), logFile },
      deps: { analyze: withFakeEngines() },
      env: { QUALOR_LOG_LEVEL: 'debug' },
    });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', text);
    const items = await lsp.pullUntil(uri, (d) => d.some((x) => x.code === 'gitleaks:fake-secret'));
    expect(items.length).toBeGreaterThan(1);
    expect(await lsp.shutdownAndExit()).toBe(0);
    const written = readFileSync(logFile, 'utf8');
    expect(written).toMatch(/ DEBUG /);
    expect(lsp.logMessages.some((m) => m.type === MessageType.Log)).toBe(true);
    expect(written).not.toContain(SECRET);
    for (const m of lsp.logMessages) expect(m.message).not.toContain(SECRET);
  });

  it('writes debug lines only when QUALOR_LOG_LEVEL is debug, and console output to the log, never to stdout', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const logFile = path.join(tmp('qualor-lsp-log-'), 'lsp.log');
    const { analyze } = fakeAnalyze();
    const write = vi.spyOn(process.stdout, 'write');
    const original = console.log;
    const lsp = await start({ flags: { logFile }, deps: { analyze } });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(1)\n');
    await lsp.pullUntil(uri, (d) => d.length === 1);
    console.log('a stray console line');
    console.dir({ marker: 'dir-marker' });
    console.table([{ marker: 'table-marker' }]);
    console.count('count-marker');
    console.group('group-marker');
    console.groupEnd();
    console.trace('trace-marker');
    console.assert(false, 'assert-marker');
    expect(await lsp.shutdownAndExit()).toBe(0);
    expect(console.log).toBe(original);
    const written = readFileSync(logFile, 'utf8');
    expect(written).toMatch(/ INFO .*a stray console line/);
    for (const marker of [
      'dir-marker',
      'table-marker',
      'count-marker: 1',
      'group-marker',
      'trace-marker',
      'assert-marker',
    ]) {
      expect(written, marker).toContain(marker);
    }
    expect(written).toMatch(/ INFO .*--engines-dir/);
    expect(written).not.toMatch(/ DEBUG /);
    expect(lsp.logMessages.some((m) => m.type === MessageType.Log)).toBe(false);
    expect(write).not.toHaveBeenCalled();
  });

  it('exits 2 when the log file cannot be opened', async () => {
    const tmpRoot = tmp('qualor-lsp-tmproot-');
    const logFile = path.join(tmp('qualor-lsp-log-'), 'missing', 'lsp.log');
    const lsp = await start({ flags: { logFile }, deps: { tmpRoot } });
    expect(await lsp.exited).toBe(2);
    expect(workDirsIn(tmpRoot)).toEqual([]);
  });

  it('applies the default settings when the client does not answer workspace/configuration in time, and warns once per folder', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const lsp = await start({ deps: { analyze, configTimeoutMs: 200 } });
    lsp.onRequest('workspace/configuration', () => new Promise(() => undefined));
    await lsp.initialize({ folders: [folder.uri] });
    const opened = performance.now();
    await lsp.open(uri, 'python', 'eval(x)\nprint(x)\n');
    expect(await lsp.pullUntil(uri, (d) => d.length === 2, 3_000)).toHaveLength(2);
    expect(performance.now() - opened).toBeLessThan(3_000);
    expect(calls.map((c) => c.enabled)).toEqual([['gitleaks', 'quality', 'qualor', 'ruff']]);
    // A second pull left unanswered too says nothing more.
    await lsp.notify('workspace/didChangeConfiguration', { settings: null });
    await vi.waitFor(() => expect(configurationPulls(lsp)).toHaveLength(2));
    await delay(400);
    const late = warnings(lsp.logMessages).filter((m) => m.message.includes('did not arrive'));
    expect(late).toHaveLength(1);
    expect(late[0]?.message).toContain(folder.uri);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it('applies settings that arrive after the timeout as a settings change', async () => {
    const folder = folderWith();
    const uri = folder.file('app/main.py');
    const { analyze, calls } = fakeAnalyze();
    const configuration = gate();
    const lsp = await start({ deps: { analyze, configTimeoutMs: 100 } });
    lsp.onRequest('workspace/configuration', async (params) => {
      await configuration.wait;
      return (params as ConfigurationParams).items.map(() => ({ localAnalysis: { ruff: false } }));
    });
    await lsp.initialize({ folders: [folder.uri] });
    await lsp.open(uri, 'python', 'print(x)\n');
    expect(await lsp.pullUntil(uri, (d) => d.length === 1, 3_000)).toHaveLength(1);
    configuration.open();
    expect(await lsp.pullUntil(uri, (d) => d.length === 0)).toEqual([]);
    expect(calls.at(-1)?.enabled).toEqual(['gitleaks', 'quality', 'qualor']);
    expect(await lsp.shutdownAndExit()).toBe(0);
  });

  it("refuses an engines or rules directory inside any workspace folder, not only the document's own", async () => {
    const a = folderWith({ 'app/a.py': 'print(1)\n' });
    const b = folderWith({ 'tools/bin/README.txt': 'x\n', 'tools/rules/README.txt': 'x\n' });
    const cases = [
      {
        flags: { enginesDir: path.join(b.dir, 'tools', 'bin'), rulesDir: filledDir() },
        withheld: ['qualor', 'quality', 'gitleaks', 'ruff'],
        dir: '--engines-dir',
      },
      {
        flags: { enginesDir: filledDir(), rulesDir: path.join(b.dir, 'tools', 'rules') },
        withheld: ['qualor', 'quality'],
        dir: '--rules-dir',
      },
    ];
    for (const { flags, withheld, dir } of cases) {
      const fakes = fakeEngines();
      const prepares = new Map(
        (['qualor', 'gitleaks', 'ruff'] as const).map((id) => {
          const spy = vi.fn(fakes[id].prepare);
          fakes[id] = { ...fakes[id], prepare: spy };
          return [id, spy] as const;
        }),
      );
      const rec = recording();
      const lsp = await start({
        flags,
        deps: { analyze: withFakeEngines(fakes), extension: rec.extension },
      });
      await lsp.initialize({ folders: [a.uri, b.uri] });
      const uri = a.file('app/a.py');
      await lsp.open(uri, 'python', 'print(1)\n');
      await lsp.pullUntil(uri, () => true);
      const skipped = rec.inputs.at(-1)?.local?.skipped ?? [];
      expect(skipped.map((s) => s.engine)).toEqual(withheld);
      for (const s of skipped) {
        expect(s.reason).toContain(`${dir} lies inside the workspace folder ${b.uri}`);
      }
      for (const [id, spy] of prepares) {
        expect(spy.mock.calls.length > 0, id).toBe(!withheld.includes(id));
      }
      expect(warnings(lsp.logMessages).some((m) => m.message.includes(`${dir} lies inside`))).toBe(
        true,
      );
      expect(await lsp.shutdownAndExit()).toBe(0);
    }
  });

  describe('sonarjs', () => {
    const SOURCE = 'export const a = 1;\n';

    /** Opens a TypeScript file in the first folder and returns what the run skipped. */
    async function skippedWith(flags: Partial<LspFlags>, folders: Folder[]) {
      const rec = recording();
      const fakes = fakeEngines();
      const lsp = await start({
        flags: { enginesDir: filledDir(), rulesDir: filledDir(), ...flags },
        deps: { analyze: withFakeEngines(fakes), extension: rec.extension },
      });
      await lsp.initialize({ folders: folders.map((f) => f.uri) });
      const uri = (folders[0] as Folder).file('src/app.ts');
      await lsp.open(uri, 'typescript', SOURCE);
      await lsp.pullUntil(uri, () => true);
      const skipped = rec.inputs.at(-1)?.local?.skipped ?? [];
      return { lsp, skipped };
    }

    it('skips sonarjs without --node, and starts no process', async () => {
      const a = folderWith({ 'src/app.ts': SOURCE });
      const spawned = vi.spyOn(SonarjsWorker.prototype, 'lint');
      const { lsp, skipped } = await skippedWith({}, [a]);
      expect(skipped).toContainEqual({
        engine: 'sonarjs',
        reason: 'sonarjs runs in trusted workspaces only',
      });
      expect(spawned).not.toHaveBeenCalled();
      expect(await lsp.shutdownAndExit()).toBe(0);
    });

    it('skips sonarjs when --node does not exist', async () => {
      const a = folderWith({ 'src/app.ts': SOURCE });
      const missing = path.join(tmp('qualor-lsp-node-'), 'no-such-node');
      const { lsp, skipped } = await skippedWith({ node: missing }, [a]);
      expect(skipped).toContainEqual({
        engine: 'sonarjs',
        reason: `--node ${missing} does not exist`,
      });
      expect(await lsp.shutdownAndExit()).toBe(0);
    });

    it('withholds sonarjs when --node lies inside a workspace folder', async () => {
      const a = folderWith({ 'src/app.ts': SOURCE });
      const b = folderWith({ 'tools/node': 'not a real node\n' });
      const spawned = vi.spyOn(SonarjsWorker.prototype, 'lint');
      const { lsp, skipped } = await skippedWith({ node: path.join(b.dir, 'tools', 'node') }, [
        a,
        b,
      ]);
      expect(skipped).toContainEqual({
        engine: 'sonarjs',
        reason: `--node lies inside the workspace folder ${b.uri}; the editor's Node is never taken from a repository`,
      });
      expect(spawned).not.toHaveBeenCalled();
      expect(await lsp.shutdownAndExit()).toBe(0);
    });

    it('runs sonarjs with one worker per session, handed to analyzeFile, and disposes it on exit', async () => {
      const a = folderWith({ 'src/app.ts': SOURCE });
      const dispose = vi.spyOn(SonarjsWorker.prototype, 'dispose');
      const { analyze, calls } = fakeAnalyze();
      const lsp = await start({
        flags: { enginesDir: filledDir(), rulesDir: filledDir(), node: process.execPath },
        deps: { analyze },
      });
      await lsp.initialize({ folders: [a.uri] });
      const uri = a.file('src/app.ts');
      await lsp.open(uri, 'typescript', SOURCE);
      await lsp.pullUntil(uri, () => true);
      await lsp.change(uri, 2, 'export const a = 2;\n');
      await lsp.pullUntil(uri, () => true);
      expect(calls.length).toBeGreaterThan(1);
      for (const call of calls) expect(call.enabled).toContain('sonarjs');
      const workers = new Set(calls.map((c) => c.deps?.sonarjs));
      expect(workers.size).toBe(1);
      expect([...workers][0]).toBeInstanceOf(SonarjsWorker);
      expect(dispose).not.toHaveBeenCalled();
      expect(await lsp.shutdownAndExit()).toBe(0);
      expect(dispose).toHaveBeenCalledTimes(1);
    });
  });

  describe('PMD and the Go engines', () => {
    const JAVA = 'class A {}\n';
    const GO = 'package a\n';
    const LANGUAGES = new Map([
      ['.java', 'java'],
      ['.go', 'go'],
    ] as const);

    /** fakeResult, for a file of the language its extension names (Python for any other). */
    function byLanguage(input: AnalyzeFileInput): Promise<AnalyzeFileResult> {
      const language = LANGUAGES.get(path.extname(input.relPath) as '.java') ?? 'python';
      return Promise.resolve({ ...fakeResult(input), file: { language, kind: 'main' } });
    }

    /** A session with these flags and folders; `open` opens a file of the first folder and returns what its analysis skipped. */
    async function session(
      flags: Partial<LspFlags>,
      folders: Folder[],
      respond: (input: AnalyzeFileInput) => Promise<AnalyzeFileResult> = byLanguage,
    ) {
      const rec = recording();
      const { analyze, calls } = fakeAnalyze(respond);
      const lsp = await start({
        flags: { enginesDir: filledDir(), rulesDir: filledDir(), ...flags },
        deps: { analyze, extension: rec.extension },
      });
      await lsp.initialize({ folders: folders.map((f) => f.uri) });
      const open = async (rel: string, languageId: string, text: string) => {
        const uri = (folders[0] as Folder).file(rel);
        await lsp.open(uri, languageId, text);
        await lsp.pullUntil(uri, () => true);
        return rec.inputs.filter((i) => i.document.uri === uri).at(-1)?.local?.skipped ?? [];
      };
      return { lsp, calls, open };
    }

    it('withholds PMD and the Go engines without --node', async () => {
      const { lsp, calls, open } = await session({}, [folderWith()]);
      expect(await open('src/A.java', 'java', JAVA)).toContainEqual({
        engine: 'pmd',
        reason: untrusted('pmd'),
      });
      const go = await open('src/a.go', 'go', GO);
      expect(go).toContainEqual({ engine: 'staticcheck', reason: untrusted('staticcheck') });
      expect(go).toContainEqual({ engine: 'govet', reason: untrusted('govet') });
      expect(calls).toHaveLength(2);
      for (const call of calls) {
        expect(call.enabled).toEqual(['gitleaks', 'quality', 'qualor', 'ruff']);
        expect(call.deps?.trusted).toBeUndefined();
      }
      expect(await lsp.shutdownAndExit()).toBe(0);
    });

    it('a --node inside a folder withholds the Go engines, not PMD', async () => {
      const a = folderWith();
      const b = folderWith({ 'tools/node': 'not a real node\n' });
      const node = path.join(b.dir, 'tools', 'node');
      const { lsp, calls, open } = await session({ node }, [a, b]);
      const reason = `--node lies inside the workspace folder ${b.uri}; the editor's Node is never taken from a repository`;
      const go = await open('src/a.go', 'go', GO);
      expect(go).toContainEqual({ engine: 'staticcheck', reason });
      expect(go).toContainEqual({ engine: 'govet', reason });
      const java = await open('src/A.java', 'java', JAVA);
      expect(java.map((s) => s.engine)).not.toContain('pmd');
      expect(calls.map((c) => c.enabled)).toEqual([
        ['gitleaks', 'pmd', 'quality', 'qualor', 'ruff'],
        ['gitleaks', 'pmd', 'quality', 'qualor', 'ruff'],
      ]);
      expect(calls.at(-1)?.deps?.trusted?.node).toBe(node);
      expect(await lsp.shutdownAndExit()).toBe(0);
    });

    it('passes every workspace folder to the toolchain checks', async () => {
      const a = folderWith();
      const b = folderWith();
      const { lsp, calls, open } = await session({ node: process.execPath }, [a, b]);
      await open('src/a.go', 'go', GO);
      expect(calls.at(-1)?.enabled).toEqual([
        'gitleaks',
        'govet',
        'pmd',
        'quality',
        'qualor',
        'ruff',
        'sonarjs',
        'staticcheck',
      ]);
      expect(calls.at(-1)?.deps?.trusted).toEqual({
        node: process.execPath,
        folders: [
          { root: a.dir, uri: a.uri },
          { root: b.dir, uri: b.uri },
        ],
      });
      expect(await lsp.shutdownAndExit()).toBe(0);
    });

    it('GO_UNSAVED is not logged as a warning', async () => {
      const skipped: AnalyzeFileResult['skipped'] = [
        { engine: 'gitleaks', reason: 'gitleaks crashed' },
        { engine: 'staticcheck', reason: GO_UNSAVED },
        { engine: 'govet', reason: GO_UNSAVED },
      ];
      const { lsp, open } = await session({ node: process.execPath }, [folderWith()], (input) =>
        byLanguage(input).then((r) => ({ ...r, skipped })),
      );
      expect(await open('src/a.go', 'go', GO)).toEqual(skipped);
      const warned = () => warnings(lsp.logMessages).map((m) => m.message);
      await vi.waitFor(() =>
        expect(warned().some((m) => m.includes('gitleaks crashed'))).toBe(true),
      );
      expect(warned().filter((m) => m.includes(GO_UNSAVED))).toEqual([]);
      expect(await lsp.shutdownAndExit()).toBe(0);
    });

    it("logs each of the Go engines' warnings once per folder, at warn", async () => {
      const notLoaded =
        'package example.com/a: not loaded: no required module provides package dep';
      const goWarnings: AnalyzeFileResult['warnings'] = [
        { engine: 'staticcheck', text: notLoaded },
        { engine: 'govet', text: notLoaded },
      ];
      const folder = folderWith();
      const { lsp, calls, open } = await session({ node: process.execPath }, [folder], (input) =>
        byLanguage(input).then((r) => ({ ...r, warnings: goWarnings })),
      );
      // Two analyses, of two files of the folder, give the same warnings.
      await open('src/a.go', 'go', GO);
      await open('src/b.go', 'go', GO);
      expect(calls).toHaveLength(2);
      const warned = () => warnings(lsp.logMessages).map((m) => m.message);
      const expected = [
        `staticcheck in ${folder.uri}: ${notLoaded}`,
        `govet in ${folder.uri}: ${notLoaded}`,
      ];
      await vi.waitFor(() => expect(warned()).toEqual(expect.arrayContaining(expected)));
      expect(await lsp.shutdownAndExit()).toBe(0);
      expect(
        warned()
          .filter((m) => m.includes(notLoaded))
          .sort(),
      ).toEqual([...expected].sort());
    });
  });

  it('destroys its input stream itself when the session ends, even when cleaning up fails', async () => {
    for (const fail of [false, true]) {
      const tmpRoot = tmp('qualor-lsp-tmproot-');
      const input = new PassThrough();
      const output = new PassThrough();
      const done = runLsp(
        { enginesDir: null, rulesDir: null },
        captureIO().io,
        createLogger('error', () => undefined),
        { input, output, tmpRoot },
      );
      kills.fail = fail;
      input.end();
      if (fail) await expect(done).rejects.toThrow('killing the engines failed');
      else expect(await done).toBe(1);
      expect(input.destroyed).toBe(true);
      expect(workDirsIn(tmpRoot)).toEqual([]);
    }
  });

  it('keeps console output routed while another session still runs, whichever ends first', async () => {
    const original = console.log;
    const fileA = path.join(tmp('qualor-lsp-log-'), 'a.log');
    const fileB = path.join(tmp('qualor-lsp-log-'), 'b.log');
    const a = await start({ flags: { logFile: fileA } });
    await a.initialize({ folders: [folderWith().uri] });
    const b = await start({ flags: { logFile: fileB } });
    await b.initialize({ folders: [folderWith().uri] });
    expect(await a.shutdownAndExit()).toBe(0);
    expect(console.log).not.toBe(original);
    console.log('after the first session ended');
    expect(await b.shutdownAndExit()).toBe(0);
    expect(console.log).toBe(original);
    expect(readFileSync(fileB, 'utf8')).toContain('after the first session ended');
    expect(readFileSync(fileA, 'utf8')).not.toContain('after the first session ended');
  });

  it('sends no workspace/configuration pull after shutdown', async () => {
    const lsp = await start();
    await lsp.initialize({ folders: [folderWith().uri] });
    await vi.waitFor(() => expect(configurationPulls(lsp)).toHaveLength(1));
    await lsp.request('shutdown', undefined);
    await lsp.notify('workspace/didChangeConfiguration', { settings: null });
    await delay(150);
    expect(configurationPulls(lsp)).toHaveLength(1);
    expect(await lsp.exitOnly()).toBe(0);
  });
});
