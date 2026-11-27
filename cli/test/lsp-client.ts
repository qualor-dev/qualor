import { spawn } from 'node:child_process';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import {
  CancellationTokenSource,
  CodeActionRequest,
  createMessageConnection,
  DidChangeTextDocumentNotification,
  DidCloseTextDocumentNotification,
  DidOpenTextDocumentNotification,
  DidSaveTextDocumentNotification,
  DocumentDiagnosticRequest,
  ErrorCodes,
  ExitNotification,
  InitializedNotification,
  InitializeRequest,
  LSPErrorCodes,
  ResponseError,
  ShutdownRequest,
  StreamMessageReader,
  StreamMessageWriter,
  type CancellationToken,
  type CodeAction,
  type ConfigurationParams,
  type Diagnostic,
  type DocumentDiagnosticReport,
  type InitializeParams,
  type InitializeResult,
  type LogMessageParams,
} from 'vscode-languageserver-protocol/node';
import type { LspFlags } from '../src/args';
import { killTreeAsync } from '../src/analyzers/process';
import { createLogger, parseLogLevel } from '../src/log';
import { runLsp, type LspDeps } from '../src/lsp/run';
import { captureIO } from './io';

/** `settings` of `initialize`: one qualor section for every folder, or a function of the folder URI. */
type Settings = unknown;

export interface TestLsp {
  /**
   * Sends initialize, then initialized. `settings`: one qualor section for every folder, or one per
   * folder URI; `setSettings` changes what later pulls get. `folders` are folder URIs. Without
   * `initializationOptions` the client names itself `qualor-test-client`; pass `undefined` to send
   * none.
   */
  initialize(o?: {
    folders?: string[];
    processId?: number | null;
    settings?: Settings | ((folderUri: string) => unknown);
    refreshSupport?: boolean;
    initializationOptions?: unknown;
  }): Promise<InitializeResult>;
  setSettings(settings: Settings | ((folderUri: string) => unknown)): void;
  /** didOpen at version 1. */
  open(uri: string, languageId: string, text: string): Promise<void>;
  /** didChange with the whole new text. */
  change(uri: string, version: number, text: string): Promise<void>;
  save(uri: string): Promise<void>;
  close(uri: string): Promise<void>;
  pull(uri: string, previousResultId?: string): Promise<DocumentDiagnosticReport>;
  /** Pulls until `done(items)` holds or `timeoutMs` (default 10 000) passes. */
  pullUntil(
    uri: string,
    done: (items: Diagnostic[]) => boolean,
    timeoutMs?: number,
  ): Promise<Diagnostic[]>;
  codeActions(uri: string, diagnostics: Diagnostic[]): Promise<CodeAction[]>;
  /** A client-to-server request; cancelling `token` sends `$/cancelRequest` for it (plan 4's qualor/ai). */
  request<R>(method: string, params: unknown, token?: CancellationToken): Promise<R>;
  notify(method: string, params: unknown): Promise<void>;
  /**
   * The oldest notification of `method` not yet taken, waiting up to `timeoutMs` (default 10 000)
   * for one. Every notification is recorded from the start (ruling F4), so one the server sent
   * before this call is not missed.
   */
  nextNotification(method: string, timeoutMs?: number): Promise<unknown>;
  /**
   * Answers a server-to-client request (e.g. qualor/selectProject). Unhandled ones other than
   * workspace/configuration, workspace/diagnostic/refresh and client/(un)registerCapability get
   * MethodNotFound.
   */
  onRequest(method: string, handler: (params: unknown) => unknown): void;
  /** Every server-to-client request received, in order, so a test can assert one never arrived. */
  readonly serverRequests: ReadonlyArray<{ method: string; params: unknown }>;
  readonly refreshes: number;
  readonly logMessages: LogMessageParams[];
  /** What runLsp returned, however the session ended. */
  readonly exited: Promise<number>;
  shutdownAndExit(): Promise<number>;
  exitOnly(): Promise<number>;
  endInput(): Promise<number>;
}

const DEFAULT_CLIENT = {
  clientName: 'qualor-test-client',
  clientVersion: '0.0.0',
  uriScheme: 'vscode',
};
const PULL_INTERVAL_MS = 25;
const DEFAULT_TIMEOUT_MS = 10_000;

const delay = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

function folderName(uri: string): string {
  try {
    return path.posix.basename(new URL(uri).pathname) || uri;
  } catch {
    return uri;
  }
}

/** The ends a client talks over, and how its session ends. */
interface Wire {
  /** The server's output. */
  fromServer: NodeJS.ReadableStream;
  /** The server's input. */
  toServer: NodeJS.WritableStream;
  /** The server's exit code, however the session ended. */
  ended: Promise<number>;
  /** Called once the session ended: releases the wire. */
  release(): void;
  /** Closes the server's input. */
  endInput(): void;
}

/**
 * `runLsp` in this process on a pair of in-memory streams, and a client on their other ends. The
 * client keeps every notification and server request it receives; `env` is the CLI's environment
 * (QUALOR_LOG_LEVEL among it), empty unless given.
 */
export function startInProcessLsp(o: {
  flags: LspFlags;
  deps?: LspDeps;
  env?: Record<string, string>;
}): Promise<TestLsp> {
  const toServer = new PassThrough();
  const fromServer = new PassThrough();
  const env = o.env ?? {};
  const captured = captureIO({ env });
  const log = createLogger(parseLogLevel(env['QUALOR_LOG_LEVEL']), captured.io.stderr);
  const ended = runLsp(o.flags, captured.io, log, {
    ...o.deps,
    input: toServer,
    output: fromServer,
  });
  return Promise.resolve(
    clientOn({
      fromServer,
      toServer,
      ended,
      release() {
        fromServer.destroy();
        toServer.destroy();
      },
      endInput: () => toServer.end(),
    }),
  );
}

/** What a child `qualor lsp` leaves for the test to look at. */
export type ChildLsp = TestLsp & {
  stdoutBytes(): Buffer;
  stderr(): string;
  pid: number;
  /** Kills the child and everything it started; resolves once the kill command ran. */
  kill(): Promise<void>;
};

/** How long `stopChild` lets a child end on its own before it kills it. */
export const STOP_GRACE_MS = 3_000;
/** How long `stopChild` waits for the child to be gone after the kill. */
export const STOP_KILL_WAIT_MS = 5_000;

/**
 * The backstop of a test's cleanup: closes the child's input, gives it STOP_GRACE_MS to end, then
 * kills its process tree and waits up to STOP_KILL_WAIT_MS for it to be gone. Never rejects or
 * hangs; false (and a line on stderr) when the child was still there after the kill.
 */
export async function stopChild(lsp: ChildLsp, graceMs = STOP_GRACE_MS): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  const grace = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, graceMs);
  });
  await Promise.race([
    lsp.endInput().then(
      () => undefined,
      () => undefined,
    ),
    grace,
  ]);
  clearTimeout(timer);
  await lsp.kill();
  let gone: NodeJS.Timeout | undefined;
  const bound = new Promise<boolean>((resolve) => {
    gone = setTimeout(() => resolve(false), STOP_KILL_WAIT_MS);
  });
  const ended = await Promise.race([
    lsp.exited.then(
      () => true,
      () => true,
    ),
    bound,
  ]);
  clearTimeout(gone);
  if (!ended)
    console.error(`stopChild: pid ${lsp.pid} did not end ${STOP_KILL_WAIT_MS} ms after its kill`);
  return ended;
}

const CLI_ROOT = path.resolve(import.meta.dirname, '..');

/**
 * `node --import tsx <cli>/src/cli.ts lsp --stdio …` with cwd cli/ (the pattern of runner.test.ts).
 * `env` is added to the test's own; an undefined value removes the variable. The flags are given
 * as they are, relative or not. `entry` replaces the CLI's script (a test of the cleanup uses a
 * child that ignores its input).
 */
export function startChildLsp(o: {
  flags: LspFlags;
  env?: Record<string, string | undefined>;
  extraArgs?: string[];
  entry?: string;
}): Promise<ChildLsp> {
  const args = [
    '--import',
    'tsx',
    o.entry ?? path.join(CLI_ROOT, 'src', 'cli.ts'),
    'lsp',
    '--stdio',
  ];
  if (o.flags.enginesDir !== null) args.push('--engines-dir', o.flags.enginesDir);
  if (o.flags.rulesDir !== null) args.push('--rules-dir', o.flags.rulesDir);
  if (o.flags.logFile !== undefined) args.push('--log-file', o.flags.logFile);
  args.push(...(o.extraArgs ?? []));
  const env: Record<string, string | undefined> = {
    ...process.env,
    QUALOR_TELEMETRY: 'false',
    ...o.env,
  };
  const child = spawn(process.execPath, args, {
    cwd: CLI_ROOT,
    env: Object.fromEntries(Object.entries(env).filter(([, v]) => v !== undefined)),
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: process.platform !== 'win32',
  });
  const out: Buffer[] = [];
  const err: Buffer[] = [];
  child.stdout.on('data', (c: Buffer) => out.push(c));
  child.stderr.on('data', (c: Buffer) => err.push(c));
  const ended = new Promise<number>((resolve, reject) => {
    child.once('error', reject);
    // 'close', not 'exit': the output has been read to its end by then.
    child.once('close', (code, signal) => resolve(code ?? (signal === null ? -1 : -2)));
  });
  // The child ending first (a usage error) must not raise EPIPE in the client's writes.
  child.stdin.on('error', () => undefined);
  const client = clientOn({
    fromServer: child.stdout,
    toServer: child.stdin,
    ended,
    release: () => void killTreeAsync(child.pid),
    endInput: () => child.stdin.end(),
  });
  return Promise.resolve(
    Object.assign(client, {
      stdoutBytes: () => Buffer.concat(out),
      stderr: () => Buffer.concat(err).toString('utf8'),
      pid: child.pid ?? -1,
      kill: () => killTreeAsync(child.pid),
    }),
  );
}

/** A client of the server on the other end of `wire`. */
function clientOn(wire: Wire): TestLsp {
  const client = createMessageConnection(
    new StreamMessageReader(wire.fromServer),
    new StreamMessageWriter(wire.toServer),
  );
  let code: number | null = null;
  const exited = wire.ended.then((c) => {
    code = c;
    client.dispose();
    wire.release();
    return c;
  });

  let settings: Settings = undefined;
  let refreshes = 0;
  const serverRequests: Array<{ method: string; params: unknown }> = [];
  const logMessages: LogMessageParams[] = [];
  const handlers = new Map<string, (params: unknown) => unknown>();
  const queues = new Map<string, unknown[]>();
  const waiting = new Map<string, Array<(params: unknown) => void>>();

  const settingsFor = (folderUri: string | undefined): unknown =>
    typeof settings === 'function'
      ? (settings as (uri: string) => unknown)(folderUri ?? '')
      : (settings ?? null);

  client.onNotification((method: string, params: unknown) => {
    if (method === 'window/logMessage') logMessages.push(params as LogMessageParams);
    const waiter = waiting.get(method)?.shift();
    if (waiter !== undefined) {
      waiter(params);
      return;
    }
    const queue = queues.get(method) ?? [];
    queue.push(params);
    queues.set(method, queue);
  });

  client.onRequest(async (method: string, params: unknown) => {
    serverRequests.push({ method, params });
    if (method === 'workspace/diagnostic/refresh') refreshes++;
    const handler = handlers.get(method);
    if (handler !== undefined) return await handler(params);
    switch (method) {
      case 'workspace/configuration':
        return (params as ConfigurationParams).items.map((item) =>
          item.section === 'qualor' ? settingsFor(item.scopeUri) : null,
        );
      case 'workspace/diagnostic/refresh':
      case 'client/registerCapability':
      case 'client/unregisterCapability':
        return null;
      default:
        throw new ResponseError(
          ErrorCodes.MethodNotFound,
          `the test client does not handle ${method}`,
        );
    }
  });
  client.listen();

  const pull = (uri: string, previousResultId?: string, token?: CancellationToken) =>
    client.sendRequest(
      DocumentDiagnosticRequest.type,
      { textDocument: { uri }, ...(previousResultId !== undefined && { previousResultId }) },
      ...(token === undefined ? [] : [token]),
    );

  const lsp: TestLsp = {
    async initialize(i = {}) {
      const folders = i.folders ?? [];
      if ('settings' in i) settings = i.settings;
      const params: InitializeParams = {
        processId: i.processId === undefined ? null : i.processId,
        rootUri: folders[0] ?? null,
        workspaceFolders:
          folders.length === 0 ? null : folders.map((uri) => ({ uri, name: folderName(uri) })),
        capabilities: {
          workspace: {
            configuration: true,
            workspaceFolders: true,
            didChangeConfiguration: { dynamicRegistration: true },
            diagnostics: { refreshSupport: i.refreshSupport ?? true },
          },
          textDocument: {
            synchronization: { dynamicRegistration: false, didSave: true },
            diagnostic: { dynamicRegistration: false, relatedDocumentSupport: false },
            codeAction: { dynamicRegistration: false },
          },
        },
        initializationOptions:
          'initializationOptions' in i ? i.initializationOptions : DEFAULT_CLIENT,
      };
      const result = await client.sendRequest(InitializeRequest.type, params);
      await client.sendNotification(InitializedNotification.type, {});
      return result;
    },
    setSettings(next) {
      settings = next;
    },
    open: (uri, languageId, text) =>
      client.sendNotification(DidOpenTextDocumentNotification.type, {
        textDocument: { uri, languageId, version: 1, text },
      }),
    change: (uri, version, text) =>
      client.sendNotification(DidChangeTextDocumentNotification.type, {
        textDocument: { uri, version },
        contentChanges: [{ text }],
      }),
    save: (uri) =>
      client.sendNotification(DidSaveTextDocumentNotification.type, { textDocument: { uri } }),
    close: (uri) =>
      client.sendNotification(DidCloseTextDocumentNotification.type, { textDocument: { uri } }),
    pull: (uri, previousResultId) => pull(uri, previousResultId),
    async pullUntil(uri, done, timeoutMs = DEFAULT_TIMEOUT_MS) {
      const deadline = Date.now() + timeoutMs;
      let resultId: string | undefined;
      let items: Diagnostic[] = [];
      for (;;) {
        const source = new CancellationTokenSource();
        const timer = setTimeout(() => source.cancel(), Math.max(deadline - Date.now(), 0));
        try {
          const report = await pull(uri, resultId, source.token);
          if (report.kind === 'full') {
            items = report.items;
            resultId = report.resultId;
          }
          if (done(items)) return items;
        } catch (e) {
          const retry =
            e instanceof ResponseError &&
            (e.code === LSPErrorCodes.ServerCancelled || e.code === LSPErrorCodes.RequestCancelled);
          if (!retry) throw e;
        } finally {
          clearTimeout(timer);
          source.dispose();
        }
        if (Date.now() >= deadline) {
          throw new Error(
            `pullUntil(${uri}): not reached within ${timeoutMs} ms; last items: ${JSON.stringify(items)}`,
          );
        }
        await delay(PULL_INTERVAL_MS);
      }
    },
    async codeActions(uri, diagnostics) {
      const zero = { line: 0, character: 0 };
      const actions = await client.sendRequest(CodeActionRequest.type, {
        textDocument: { uri },
        range: diagnostics[0]?.range ?? { start: zero, end: zero },
        context: { diagnostics },
      });
      // A bare Command has a string `command`; a CodeAction carries its Command as an object.
      return (actions ?? []).filter((a): a is CodeAction => typeof a.command !== 'string');
    },
    request<R>(method: string, params: unknown, token?: CancellationToken): Promise<R> {
      // Undefined params send none (jsonrpc would send [null]), as for shutdown.
      const args: unknown[] = [
        ...(params === undefined ? [] : [params]),
        ...(token === undefined ? [] : [token]),
      ];
      return client.sendRequest<R>(method, ...args);
    },
    notify: (method, params) => client.sendNotification(method, params),
    nextNotification(method, timeoutMs = DEFAULT_TIMEOUT_MS) {
      const queued = queues.get(method);
      if (queued !== undefined && queued.length > 0) return Promise.resolve(queued.shift());
      return new Promise((resolve, reject) => {
        const list = waiting.get(method) ?? [];
        waiting.set(method, list);
        const waiter = (params: unknown): void => {
          clearTimeout(timer);
          resolve(params);
        };
        const timer = setTimeout(() => {
          list.splice(list.indexOf(waiter), 1);
          reject(new Error(`no ${method} notification within ${timeoutMs} ms`));
        }, timeoutMs);
        list.push(waiter);
      });
    },
    onRequest(method, handler) {
      handlers.set(method, handler);
    },
    serverRequests,
    get refreshes() {
      return refreshes;
    },
    logMessages,
    exited,
    async shutdownAndExit() {
      if (code !== null) return code;
      await client.sendRequest(ShutdownRequest.type);
      await client.sendNotification(ExitNotification.type);
      return await exited;
    },
    async exitOnly() {
      if (code !== null) return code;
      await client.sendNotification(ExitNotification.type);
      return await exited;
    },
    async endInput() {
      if (code === null) wire.endInput();
      return await exited;
    },
  };
  return lsp;
}
