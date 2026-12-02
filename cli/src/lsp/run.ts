import { createHash } from 'node:crypto';
import { Console } from 'node:console';
import { existsSync, readdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { format } from 'node:util';
import {
  CodeActionKind,
  ConfigurationRequest,
  DidChangeConfigurationNotification,
  DocumentDiagnosticReportKind,
  LogMessageNotification,
  LSPErrorCodes,
  MessageType,
  ResponseError,
  TextDocuments,
  TextDocumentSyncKind,
  type CancellationToken,
  type DocumentDiagnosticParams,
  type DocumentDiagnosticReport,
  type InitializeParams,
  type InitializeResult,
  type ServerCapabilities,
  type TextDocumentChangeEvent,
  type WorkspaceFoldersChangeEvent,
} from 'vscode-languageserver';
import { TextDocument } from 'vscode-languageserver-textdocument';
import { isInside } from '../analyzers/binary';
import { isBlockedReason, killActiveProcesses } from '../analyzers/process';
import { createProbeCache } from '../analyzers/runner';
import type { LspFlags } from '../args';
import { CliError, type ExitCode } from '../errors';
import { VERSION } from '../index';
import type { CliIO } from '../io';
import { parseLogLevel, type Logger, type LogLevel } from '../log';
import {
  analyzeFile,
  applicableEngines,
  GO_UNSAVED,
  LOCAL_ENGINES,
  untrusted,
  type AnalyzeFileResult,
  type LocalEngine,
} from './analyze-file';
import { codeActionsFor } from './code-actions';
import { createLspConnection, type LspConnection } from './connection';
import { directoryProblem } from './engines';
import { ENGINE_LABELS } from './engine-labels';
import {
  FolderConfigCache,
  folderFor,
  relPathOf,
  resolveFolderRoot,
  uriToPath,
  type FolderConfig,
  type LspFolder,
  type OpenDocument,
} from './folders';
import { LOCAL_ONLY, type LspClientInfo, type LspExtension, type LspHost } from './host';
import { LspLog } from './log';
import { SonarjsWorker } from './sonarjs-worker';
import { createLspWorkDir, releaseLspWorkDir, sweepStaleWorkDirs } from './mirror';
import {
  AnalysisScheduler,
  LSP_DEBOUNCE_MS,
  MAX_CONCURRENT_DOCUMENTS,
  type DocumentSnapshot,
} from './scheduler';
import { EngineStatusBoard } from './engine-status';
import { ENGINES } from './engines-protocol';
import { DEFAULT_SETTINGS, enabledEngines, parseSettings, type QualorSettings } from './settings';

export interface LspDeps {
  /** process.stdin and process.stdout unless given. */
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  /** LOCAL_ONLY unless given; plan 4 passes its own. */
  extension?: LspExtension;
  analyze?: typeof analyzeFile;
  /** LSP_DEBOUNCE_MS unless given. */
  debounceMs?: number;
  parentCheckMs?: number;
  /** Where the work directory is made (and stale ones swept); os.tmpdir() unless given. */
  tmpRoot?: string;
  /** CONFIG_PULL_TIMEOUT_MS unless given (tests). */
  configTimeoutMs?: number;
  /** The least time between two `qualor/engines` messages of a folder (tests); 1 s unless given. */
  enginesDelayMs?: number;
}

/** workspace/diagnostic/refresh requests within this time go out as one. */
const REFRESH_COALESCE_MS = 50;
/** Contracts §C5 initializationOptions: each a string of at most this many characters. */
const MAX_CLIENT_FIELD_CHARS = 200;
/** The longest a workspace/configuration pull is waited for before the defaults apply. */
export const CONFIG_PULL_TIMEOUT_MS = 5_000;
/** The longest the end of the session waits for the analyses, then the extension, to settle. */
const TEARDOWN_WAIT_MS = 5_000;

/** Contracts §C5: pull diagnostics, quick fixes; no executeCommandProvider (the client runs qualor.showRule). */
export function serverCapabilities(): ServerCapabilities {
  return {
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
  };
}

const MESSAGE_TYPES: Readonly<Record<LogLevel, MessageType>> = {
  error: MessageType.Error,
  warn: MessageType.Warning,
  info: MessageType.Info,
  debug: MessageType.Log,
};

/** The console methods that write one message, and the level each writes at. */
const CONSOLE_LEVELS: Readonly<Record<string, LogLevel>> = {
  log: 'info',
  info: 'info',
  debug: 'debug',
  warn: 'warn',
  error: 'error',
};
/** Console functions that write nothing (a constructor, a factory of other consoles, a task). */
const CONSOLE_KEPT: ReadonlySet<string> = new Set(['Console', 'context', 'createTask']);

const LF = '\n';

/** A stream that hands each line written to it to `write`. */
function lineSink(write: (line: string) => void): Writable {
  let pending = '';
  return new Writable({
    write(chunk: Buffer | string, _encoding, done) {
      pending += String(chunk);
      for (let i = pending.indexOf(LF); i >= 0; i = pending.indexOf(LF)) {
        write(pending.slice(0, i));
        pending = pending.slice(i + 1);
      }
      done();
    },
  });
}

/** Every function of the console, own or inherited, but those that write nothing. */
function consoleFunctions(target: Record<string, unknown>): string[] {
  const names = new Set<string>();
  for (let o: object | null = target; o !== null && o !== Object.prototype;) {
    for (const name of Object.getOwnPropertyNames(o)) {
      if (!CONSOLE_KEPT.has(name) && !name.startsWith('_') && typeof target[name] === 'function') {
        names.add(name);
      }
    }
    o = Object.getPrototypeOf(o) as object | null;
  }
  return [...names];
}

/**
 * While sessions run, every console function writes to the newest session's log: stdout carries
 * the protocol only, in Node and in Bun. Sessions may overlap (tests run several in one process)
 * and end in any order; the console is restored when the last one ends.
 */
const consoleRoute: { logs: Logger[]; restore: (() => void) | null } = {
  logs: [],
  restore: null,
};

function installConsoleRoute(): () => void {
  const target = console as unknown as Record<string, unknown>;
  const newest = (): Logger | undefined => consoleRoute.logs.at(-1);
  // table, dir, count, group, trace, assert…: formatted by a Console of our own, its stdout lines
  // at info and its stderr lines at warn.
  const sink = new Console({
    stdout: lineSink((line) => newest()?.info(line)),
    stderr: lineSink((line) => newest()?.warn(line)),
    colorMode: false,
  }) as unknown as Record<string, unknown>;
  const saved: Array<{ name: string; own: boolean; value: unknown }> = [];
  for (const name of consoleFunctions(target)) {
    saved.push({ name, own: Object.hasOwn(target, name), value: target[name] });
    const level = CONSOLE_LEVELS[name];
    const formatted = sink[name];
    if (level !== undefined) {
      target[name] = (...args: unknown[]) => newest()?.[level](format(...args));
    } else if (typeof formatted === 'function') {
      target[name] = (formatted as (...args: unknown[]) => unknown).bind(sink);
    } else {
      target[name] = (...args: unknown[]) => newest()?.info(format(...args));
    }
  }
  return () => {
    for (const { name, own, value } of saved) {
      // An inherited one shows through again once our own property is gone.
      if (own) target[name] = value;
      else Reflect.deleteProperty(target, name);
    }
  };
}

/** Routes the console to `log` until the returned function is called. */
function routeConsole(log: Logger): () => void {
  consoleRoute.logs.push(log);
  consoleRoute.restore ??= installConsoleRoute();
  let routed = true;
  return () => {
    if (!routed) return;
    routed = false;
    consoleRoute.logs.splice(consoleRoute.logs.lastIndexOf(log), 1);
    if (consoleRoute.logs.length > 0) return;
    consoleRoute.restore?.();
    consoleRoute.restore = null;
  };
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function cancelled(): ResponseError {
  return new ResponseError(LSPErrorCodes.RequestCancelled, 'the request was cancelled');
}

function hasEntries(dir: string): boolean {
  try {
    return readdirSync(dir).length > 0;
  } catch {
    return false;
  }
}

/** Why the engines (or rules) directory gives no engine: not given, or empty or unreadable (ruling F8); null when usable. */
function offReason(dir: string | null, what: 'engines' | 'rules'): string | null {
  if (dir === null) return `qualor lsp was started without --${what}-dir`;
  if (hasEntries(dir)) return null;
  return `--${what}-dir ${dir} is empty or cannot be read, which counts as not given`;
}

/** The one info line saying which local engines are off and why, or null when all can run. */
function enginesOffLine(flags: LspFlags): string | null {
  const engines = offReason(flags.enginesDir, 'engines');
  const rules = offReason(flags.rulesDir, 'rules');
  if (engines !== null) {
    const why = rules === null ? engines : `${engines}; ${rules}`;
    return `local analysis is off (the qualor engine, Gitleaks and Ruff do not run): ${why}`;
  }
  if (rules !== null) return `the qualor engine is off (Gitleaks and Ruff still run): ${rules}`;
  return null;
}

/** Contracts §C5 initializationOptions: three strings of at most 200 characters, else null. */
function clientInfo(options: unknown): LspClientInfo | null {
  if (typeof options !== 'object' || options === null) return null;
  const o = options as Record<string, unknown>;
  const field = (key: keyof LspClientInfo): string | null => {
    const v = o[key];
    return typeof v === 'string' && v.length <= MAX_CLIENT_FIELD_CHARS ? v : null;
  };
  const clientName = field('clientName');
  const clientVersion = field('clientVersion');
  const uriScheme = field('uriScheme');
  if (clientName === null || clientVersion === null || uriScheme === null) return null;
  return { clientName, clientVersion, uriScheme };
}

/**
 * The engines that run only with --node (a trusted workspace): sonarjs on the editor's Node, PMD
 * on the developer's Java, staticcheck and go vet on the developer's Go toolchain.
 */
const TRUSTED_ENGINES = ['sonarjs', 'pmd', 'staticcheck', 'govet'] as const;
/** Of them, those that run the editor's Node, which --node names: sonarjs and the Go runner. */
const NODE_ENGINES = ['sonarjs', 'staticcheck', 'govet'] as const;

/** `result` with a skip reason for each withheld engine that would have analysed its file. */
function withWithheld(
  result: AnalyzeFileResult,
  withheld: ReadonlyMap<LocalEngine, string>,
): AnalyzeFileResult {
  if (withheld.size === 0 || result.file === null) return result;
  const added = applicableEngines(result.file.language, new Set(withheld.keys())).map((engine) => ({
    engine,
    reason: withheld.get(engine) ?? '',
  }));
  const order = (s: { engine: LocalEngine }) => LOCAL_ENGINES.indexOf(s.engine);
  return { ...result, skipped: [...result.skipped, ...added].sort((a, b) => order(a) - order(b)) };
}

const sameSettings = (a: QualorSettings, b: QualorSettings): boolean =>
  JSON.stringify(a) === JSON.stringify(b);

const snapshot = (doc: TextDocument): DocumentSnapshot => ({
  uri: doc.uri,
  version: doc.version,
  text: doc.getText(),
});

interface FolderState {
  /** Until `folder.settingsReady` (ruling F3), nothing of the folder is analysed. */
  readonly folder: LspFolder;
  readonly whenReady: Promise<void>;
  /** Sets `folder.settingsReady` and resolves `whenReady`. */
  markReady(): void;
}

/** One `qualor lsp` session: the connection, the open documents and their analyses. */
class Session {
  private readonly lsp: LspConnection;
  private readonly documents = new TextDocuments(TextDocument);
  private readonly folders = new Map<string, FolderState>();
  private readonly configs: FolderConfigCache;
  private readonly scheduler: AnalysisScheduler;
  private readonly extension: LspExtension;
  private readonly analyze: typeof analyzeFile;
  private readonly probes = createProbeCache();
  /** What each local engine did, per folder (`qualor/engines`). */
  private readonly board: EngineStatusBoard;
  private readonly workDir: string;
  /** '' for a directory not given, empty or unreadable (ruling F8), as analyzeFile takes it. */
  private readonly dirs: { enginesDir: string; rulesDir: string };
  /** The one sonarjs worker of the session; none without --node and a usable engines directory. */
  private readonly sonarjs: SonarjsWorker | null;
  private client: LspClientInfo | null = null;
  private caps = { configuration: false, refresh: false, dynamic: false, folders: false };
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;
  /** The time limits of settings pulls still waited for. */
  private readonly pullTimers = new Set<ReturnType<typeof setTimeout>>();
  private readonly configTimeoutMs: number;
  /** The newest settings pull; an older one's answer is dropped. */
  private pulls = 0;
  private ended = false;
  private teardown: Promise<void> | null = null;

  constructor(
    private readonly flags: LspFlags,
    private readonly io: CliIO,
    private readonly log: LspLog,
    deps: LspDeps,
  ) {
    const tmpRoot = deps.tmpRoot ?? os.tmpdir();
    sweepStaleWorkDirs(tmpRoot, log);
    this.workDir = createLspWorkDir(tmpRoot);
    this.extension = deps.extension ?? LOCAL_ONLY;
    this.analyze = deps.analyze ?? analyzeFile;
    this.configTimeoutMs = deps.configTimeoutMs ?? CONFIG_PULL_TIMEOUT_MS;
    this.board = new EngineStatusBoard({
      send: (p) =>
        this.safely(
          'telling the extension the engines changed',
          () => void this.lsp.connection.sendNotification(ENGINES, p),
        ),
      now: () => Date.now(),
      ...(deps.enginesDelayMs !== undefined && { delayMs: deps.enginesDelayMs }),
    });
    this.dirs = {
      enginesDir: offReason(flags.enginesDir, 'engines') === null ? (flags.enginesDir ?? '') : '',
      rulesDir: offReason(flags.rulesDir, 'rules') === null ? (flags.rulesDir ?? '') : '',
    };
    // Nothing starts until the first lint; a --node that is missing or inside a folder never lints.
    this.sonarjs =
      flags.node !== undefined && this.dirs.enginesDir !== ''
        ? new SonarjsWorker({
            node: flags.node,
            script: path.join(this.dirs.enginesDir, 'sonarjs', 'worker.mjs'),
            env: io.env,
            log,
            roots: () => this.folderList().map((f) => f.root),
          })
        : null;
    this.configs = new FolderConfigCache({ env: io.env, log });
    this.lsp = createLspConnection({
      input: deps.input ?? process.stdin,
      output: deps.output ?? process.stdout,
      log,
      ...(deps.parentCheckMs !== undefined && { parentCheckMs: deps.parentCheckMs }),
    });
    this.scheduler = new AnalysisScheduler({
      debounceMs: deps.debounceMs ?? LSP_DEBOUNCE_MS,
      maxConcurrent: MAX_CONCURRENT_DOCUMENTS,
      log,
      settingsOf: (uri) => this.settingsOf(uri),
      run: (doc, engines, signal) => this.run(doc, engines, signal),
      onSettled: (uri, _version, waited) => {
        if (!waited && this.locate(uri) !== null) this.refresh();
      },
    });
  }

  /** Serves until the session ends; then cleans up and returns the LSP exit code. */
  async serve(): Promise<ExitCode> {
    const c = this.lsp.connection;
    c.onInitialize((params) => this.initialize(params));
    c.onInitialized(() => this.initialized());
    c.onShutdown(() => this.tearDown());
    // Contracts §C5: its `settings` is null and never read; the settings are pulled.
    c.onDidChangeConfiguration(() => void this.pullSettings());
    c.languages.diagnostics.on((params, token) => this.diagnostics(params, token));
    c.onCodeAction((params) => codeActionsFor(params, this.extension));
    this.wireDocuments();
    this.documents.listen(c);
    c.listen();

    const code = await this.lsp.exited;
    try {
      // Without shutdown nothing has stopped the engines yet: kill every tree at once.
      if (!this.lsp.shutdownReceived()) killActiveProcesses();
    } finally {
      try {
        await this.tearDown();
      } finally {
        // Whatever failed above: the connection ends and the input is released.
        this.log.attach(() => undefined);
        this.lsp.dispose();
      }
    }
    return code;
  }

  private initialize(params: InitializeParams): InitializeResult {
    // window/logMessage may be sent while initialize is answered (LSP 3.17 §initialize).
    this.log.attach((level, line) => {
      void this.lsp.connection
        .sendNotification(LogMessageNotification.type, {
          type: MESSAGE_TYPES[level],
          message: line,
        })
        .catch(() => undefined);
    });
    const folderUris =
      params.workspaceFolders?.map((f) => f.uri) ??
      (typeof params.rootUri === 'string' ? [params.rootUri] : []);
    for (const uri of folderUris) this.addFolder(uri);
    this.client = clientInfo(params.initializationOptions);
    if (this.client === null) {
      this.log.warn(
        `initializationOptions do not name the client (clientName, clientVersion and uriScheme, strings of at most ${MAX_CLIENT_FIELD_CHARS} characters); serving it anyway`,
      );
    }
    const workspace = params.capabilities.workspace;
    this.caps = {
      configuration: workspace?.configuration === true,
      refresh: workspace?.diagnostics?.refreshSupport === true,
      dynamic: workspace?.didChangeConfiguration?.dynamicRegistration === true,
      folders: workspace?.workspaceFolders === true,
    };
    return { capabilities: serverCapabilities(), serverInfo: { name: 'qualor', version: VERSION } };
  }

  private initialized(): void {
    // Ruling F2: plan 4 registers its handlers in attach, so whatever the client sends right
    // after initialized (qualor/setToken) finds them, the configuration pull not yet answered.
    this.safely('attaching the extension', () => this.extension.attach(this.host()));
    if (this.caps.folders) {
      // Only once initialize is answered: the library then knows the client sends folder
      // changes unasked (changeNotifications) and registers nothing for them.
      this.lsp.connection.workspace.onDidChangeWorkspaceFolders((e) => this.foldersEdited(e));
    }
    if (this.caps.dynamic) {
      this.lsp.connection.client
        .register(DidChangeConfigurationNotification.type, { section: 'qualor' })
        .catch((e: unknown) => {
          this.log.debug(`registering workspace/didChangeConfiguration failed: ${messageOf(e)}`);
        });
    }
    const off = enginesOffLine(this.flags);
    if (off !== null) this.log.info(off);
    void this.pullSettings();
  }

  private host(): LspHost {
    return {
      connection: this.lsp.connection,
      log: this.log,
      client: this.client,
      folders: () => this.folderList(),
      documents: () => this.openDocuments(),
      refreshDiagnostics: () => this.refresh(),
    };
  }

  private wireDocuments(): void {
    // TextDocuments fires onDidChangeContent with the same event right after onDidOpen.
    let opening: TextDocumentChangeEvent<TextDocument> | null = null;
    this.documents.onDidOpen((e) => {
      opening = e;
      this.scheduler.opened(snapshot(e.document));
    });
    this.documents.onDidChangeContent((e) => {
      if (e === opening) {
        opening = null;
        return;
      }
      this.scheduler.changed(snapshot(e.document));
    });
    this.documents.onDidSave((e) => this.scheduler.saved(snapshot(e.document)));
    this.documents.onDidClose((e) => this.scheduler.closed(e.document.uri));
  }

  private folderList(): LspFolder[] {
    return [...this.folders.values()].map((s) => s.folder);
  }

  /** The folder a document belongs to and its path below the folder's root; null for none or no file: URI. */
  private locate(uri: string): { folder: LspFolder; relPath: string } | null {
    const file = uriToPath(uri);
    if (file === null) return null;
    const abs = path.resolve(file);
    const folder = folderFor(this.folderList(), abs);
    const relPath = folder === null ? null : relPathOf(folder.root, abs);
    return folder === null || relPath === null ? null : { folder, relPath };
  }

  private openDocuments(): OpenDocument[] {
    return this.documents.all().flatMap((doc) => {
      const at = this.locate(doc.uri);
      return at === null ? [] : [{ uri: doc.uri, version: doc.version, ...at }];
    });
  }

  private addFolder(uri: string): void {
    if (this.folders.has(uri)) return;
    const file = uriToPath(uri);
    if (file === null) {
      this.log.info(`${uri} is not a folder on disk; nothing in it is analysed locally`);
      return;
    }
    const folderPath = path.resolve(file);
    const root = resolveFolderRoot(folderPath);
    const { config, changed } = this.configs.get(root);
    if (changed) this.configChanged(root, config);
    const folder: LspFolder = {
      uri,
      path: folderPath,
      root,
      settings: DEFAULT_SETTINGS,
      settingsReady: false,
      config,
    };
    let resolve: () => void = () => undefined;
    const whenReady = new Promise<void>((r) => {
      resolve = r;
    });
    const state: FolderState = {
      folder,
      whenReady,
      markReady: () => {
        folder.settingsReady = true;
        resolve();
      },
    };
    this.folders.set(uri, state);
  }

  /** Ruling F3: null (nothing runs) until the document's folder has its settings. */
  private settingsOf(uri: string): QualorSettings | null {
    const at = this.locate(uri);
    if (at === null) return null;
    return at.folder.settingsReady ? at.folder.settings : null;
  }

  /** Resolves once the folder's settings arrived; rejects RequestCancelled on `token`. */
  private settingsReady(folder: LspFolder, token: CancellationToken): Promise<void> {
    const state = this.folders.get(folder.uri);
    if (state === undefined || state.folder.settingsReady) return Promise.resolve();
    if (token.isCancellationRequested) return Promise.reject(cancelled());
    return new Promise((resolve, reject) => {
      const listener = token.onCancellationRequested(() => {
        listener.dispose();
        reject(cancelled());
      });
      void state.whenReady.then(() => {
        listener.dispose();
        resolve();
      });
    });
  }

  /** The scheduler's run: the document's folder, its qualor.yml, then analyzeFile. */
  private async run(
    doc: DocumentSnapshot,
    engines: ReadonlySet<LocalEngine>,
    signal: AbortSignal,
  ): Promise<AnalyzeFileResult | null> {
    const at = this.locate(doc.uri);
    if (at === null) return null;
    const { folder, relPath } = at;
    const { config, changed } = this.configs.get(folder.root);
    if (changed) this.configChanged(folder.root, config);
    if (config.kind === 'error') {
      this.log.once(
        `${folder.uri}|qualor.yml|${config.message}`,
        'warn',
        `nothing is analysed locally in ${folder.uri}: qualor.yml cannot be used: ${config.message}`,
      );
      return null;
    }
    const started = performance.now();
    const withheld = this.withheld(engines);
    const node = this.flags.node;
    const analysed = await this.analyze(
      {
        root: folder.root,
        relPath,
        text: doc.text,
        config: config.config,
        engines: { ...this.dirs, enabled: new Set([...engines].filter((e) => !withheld.has(e))) },
        workDir: this.workDir,
        signal,
      },
      {
        env: this.io.env,
        log: this.log,
        probes: this.probes,
        ...(this.sonarjs !== null && { sonarjs: this.sonarjs }),
        // A --node that cannot be used has withheld the engines that run it; PMD still runs.
        ...(node !== undefined && {
          trusted: { node, folders: this.folderList().map(({ root, uri }) => ({ root, uri })) },
        }),
        onSecrets: (texts) => this.log.addSecrets(texts),
      },
    );
    const result = withWithheld(analysed, withheld);
    this.board.analysed(folder.uri, relPath, result);
    // Not given (or empty) is said once, by the info line at initialized; unsaved changes are
    // no fault, and a save ends them.
    const quiet = new Set([
      directoryProblem('', folder.root, 'engines'),
      directoryProblem('', folder.root, 'rules'),
      GO_UNSAVED,
    ]);
    for (const { engine, reason } of result.skipped) {
      if (quiet.has(reason)) continue;
      this.log.once(
        `${folder.uri}|${engine}|${reason}`,
        'warn',
        `${engine} does not run in ${folder.uri}: ${reason}`,
      );
      this.tellBlocked(engine, reason);
    }
    // A package the Go engines could not load settles with no finding: its warning says why.
    for (const { engine, text } of result.warnings) {
      this.log.once(
        `${folder.uri}|${engine}|warning|${text}`,
        'warn',
        `${engine} in ${folder.uri}: ${text}`,
      );
    }
    this.log.debug(
      `${relPath} (version ${doc.version}) in ${folder.uri}: ${result.findings.length} finding(s) from ${[...engines].join(', ') || 'no engine'} in ${Math.round(performance.now() - started)} ms`,
    );
    return result;
  }

  /** Engines already named to the person as blocked by Windows: once per engine per process. */
  private readonly blockedTold = new Set<LocalEngine>();

  private tellBlocked(engine: LocalEngine, reason: string): void {
    if (!isBlockedReason(reason) || this.blockedTold.has(engine)) return;
    this.blockedTold.add(engine);
    void this.lsp.connection.sendNotification('window/showMessage', {
      type: MessageType.Warning,
      message: `${reason}, so the editor runs without ${ENGINE_LABELS[engine]}.`,
    });
  }

  /**
   * The engines a directory inside any workspace folder's root withholds, and why: an engines
   * directory every engine, a rules directory the qualor engine (design §7.4 Safety). analyzeFile
   * refuses one inside the document's own folder; this covers the other folders of the workspace.
   */
  private withheld(engines: ReadonlySet<LocalEngine>): Map<LocalEngine, string> {
    const owner = (dir: string): LspFolder | undefined =>
      dir === '' ? undefined : this.folderList().find((f) => isInside(f.root, dir));
    const out = new Map<LocalEngine, string>();
    const enginesIn = owner(this.dirs.enginesDir);
    if (enginesIn !== undefined) {
      const reason = `--engines-dir lies inside the workspace folder ${enginesIn.uri}; engines are never taken from a repository`;
      for (const engine of engines) out.set(engine, reason);
      return out;
    }
    this.withholdTrusted(engines, owner, out);
    const rulesIn = owner(this.dirs.rulesDir);
    if (rulesIn !== undefined) {
      const reason = `--rules-dir lies inside the workspace folder ${rulesIn.uri}; rules are never taken from a repository`;
      for (const engine of ['qualor', 'quality'] as const) {
        if (engines.has(engine)) out.set(engine, reason);
      }
    }
    return out;
  }

  /**
   * sonarjs, PMD and the Go engines run only in a trusted workspace: without --node (an untrusted
   * one) each is withheld. sonarjs and the Go runner run the editor's Node, which `--node` names
   * as --engines-dir names the engines: a missing file, or one inside a workspace folder, withholds
   * them too; PMD runs on the developer's Java and still runs.
   */
  private withholdTrusted(
    engines: ReadonlySet<LocalEngine>,
    owner: (dir: string) => LspFolder | undefined,
    out: Map<LocalEngine, string>,
  ): void {
    const node = this.flags.node;
    if (node === undefined) {
      for (const engine of TRUSTED_ENGINES) {
        if (engines.has(engine)) out.set(engine, untrusted(engine));
      }
      return;
    }
    const inside = owner(node);
    let reason: string | null = null;
    if (inside !== undefined) {
      reason = `--node lies inside the workspace folder ${inside.uri}; the editor's Node is never taken from a repository`;
    } else if (!existsSync(node)) {
      reason = `--node ${node} does not exist`;
    }
    if (reason === null) return;
    for (const engine of NODE_ENGINES) {
      if (engines.has(engine)) out.set(engine, reason);
    }
  }

  /**
   * qualor.yml of `root` appeared, changed or went: every folder at that root takes the new
   * configuration, and once the current run has handed over, their documents are analysed again.
   */
  private configChanged(root: string, config: FolderConfig): void {
    for (const s of this.folders.values()) {
      if (s.folder.root === root) s.folder.config = config;
    }
    // Not from inside the scheduler's run: invalidating starts runs of its own.
    queueMicrotask(() => {
      if (this.ended) return;
      for (const d of this.openDocuments()) {
        if (d.folder.root === root) this.scheduler.invalidate(d.uri);
      }
      this.foldersChanged();
      this.refresh();
    });
  }

  private async diagnostics(
    params: DocumentDiagnosticParams,
    token: CancellationToken,
  ): Promise<DocumentDiagnosticReport> {
    const uri = params.textDocument.uri;
    const doc = this.documents.get(uri);
    const at = this.locate(uri);
    if (doc === undefined || at === null)
      return { kind: DocumentDiagnosticReportKind.Full, items: [] };
    const { version } = doc;
    const text = doc.getText();
    await this.settingsReady(at.folder, token);
    const local = await this.scheduler.resultFor(uri, version, token);
    const document: OpenDocument = { uri, version, folder: at.folder, relPath: at.relPath };
    const items = await this.extension.diagnostics(
      { folder: at.folder, document, text, local },
      token,
    );
    const digest = createHash('sha256').update(JSON.stringify(items)).digest('hex');
    const resultId = `${version}:${digest.slice(0, 16)}`;
    if (params.previousResultId === resultId) {
      return { kind: DocumentDiagnosticReportKind.Unchanged, resultId };
    }
    return { kind: DocumentDiagnosticReportKind.Full, resultId, items };
  }

  /**
   * Pulls the qualor section of every folder: the defaults without workspace/configuration, when
   * the pull fails or, for the folders still waiting, when no answer comes within the time limit.
   */
  private async pullSettings(): Promise<void> {
    // Nothing is asked of the client once the session is ending.
    if (this.ended) return;
    const seq = ++this.pulls;
    const states = [...this.folders.values()];
    if (states.length === 0) return;
    const answer = this.readSettings(states);
    const first = await this.within(answer, this.configTimeoutMs);
    if (first !== 'late') {
      this.applySettings(seq, states, first.value);
      return;
    }
    if (this.ended || seq !== this.pulls) return;
    // A client that does not answer must not hold every folder back: the defaults apply to the
    // folders still waiting, and the answer, if it comes, applies as a settings change.
    for (const s of states) {
      this.log.once(
        `${s.folder.uri}|settings late`,
        'warn',
        `the qualor settings of ${s.folder.uri} did not arrive within ${this.configTimeoutMs} ms, so the defaults apply until they do`,
      );
    }
    this.applySettings(
      seq,
      states.filter((s) => !s.folder.settingsReady),
      states.filter((s) => !s.folder.settingsReady).map(() => DEFAULT_SETTINGS),
    );
    this.applySettings(seq, states, await answer);
  }

  /**
   * Takes the settings of a pull that is still the newest. The documents of the folders whose
   * settings arrived or changed are analysed again, the extension hears of it and the client is
   * asked to pull.
   */
  private applySettings(
    seq: number,
    states: readonly FolderState[],
    values: readonly QualorSettings[],
  ): void {
    if (this.ended || seq !== this.pulls) return;
    const changed = states.filter((s, i) => {
      if (this.folders.get(s.folder.uri) !== s) return false;
      const next = values[i] ?? DEFAULT_SETTINGS;
      if (s.folder.settingsReady && sameSettings(s.folder.settings, next)) return false;
      s.folder.settings = next;
      return true;
    });
    if (changed.length === 0) return;
    const uris = new Set(changed.map((s) => s.folder.uri));
    for (const d of this.openDocuments()) {
      if (uris.has(d.folder.uri)) this.scheduler.invalidate(d.uri);
    }
    // After the invalidation: a request waiting for these settings then finds no stale result.
    for (const s of changed) {
      const fresh = !s.folder.settingsReady;
      s.markReady();
      const enabled = enabledEngines(s.folder.settings);
      if (fresh) this.board.folderAdded(s.folder.uri, enabled);
      else this.board.settings(s.folder.uri, enabled);
    }
    this.foldersChanged();
    this.refresh();
  }

  /** `work`'s value, or 'late' once `ms` passed; the timer is cleared either way, and at teardown. */
  private within<T>(work: Promise<T>, ms: number): Promise<{ value: T } | 'late'> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pullTimers.delete(timer);
        resolve('late');
      }, ms);
      this.pullTimers.add(timer);
      void work.then((value) => {
        clearTimeout(timer);
        this.pullTimers.delete(timer);
        resolve({ value });
      });
    });
  }

  /** The folders' settings; the defaults when the client cannot give them. Never rejects. */
  private async readSettings(states: readonly FolderState[]): Promise<QualorSettings[]> {
    if (!this.caps.configuration) return states.map(() => DEFAULT_SETTINGS);
    try {
      const raw: unknown = await this.lsp.connection.sendRequest(ConfigurationRequest.type, {
        items: states.map((s) => ({ scopeUri: s.folder.uri, section: 'qualor' })),
      });
      return states.map((_, i) => parseSettings(Array.isArray(raw) ? raw[i] : undefined));
    } catch (e) {
      if (!this.ended) {
        this.log.warn(
          `the qualor settings could not be read, so the defaults apply: ${messageOf(e)}`,
        );
      }
      return states.map(() => DEFAULT_SETTINGS);
    }
  }

  private foldersEdited(event: WorkspaceFoldersChangeEvent): void {
    for (const { uri } of event.removed) {
      this.folders.get(uri)?.markReady();
      this.folders.delete(uri);
      this.board.folderRemoved(uri);
    }
    for (const { uri } of event.added) this.addFolder(uri);
    // A document may now belong to another folder, or to none.
    for (const doc of this.documents.all()) this.scheduler.invalidate(doc.uri);
    this.foldersChanged();
    this.refresh();
    void this.pullSettings();
  }

  private foldersChanged(): void {
    this.safely('telling the extension the folders changed', () =>
      this.extension.foldersChanged(this.folderList()),
    );
  }

  /** workspace/diagnostic/refresh, coalesced, and only to a client that supports it. */
  private refresh(): void {
    if (!this.caps.refresh || this.ended || this.refreshTimer !== null) return;
    this.refreshTimer = setTimeout(() => {
      this.refreshTimer = null;
      if (this.ended) return;
      this.lsp.connection.languages.diagnostics.refresh().catch((e: unknown) => {
        this.log.debug(`workspace/diagnostic/refresh failed: ${messageOf(e)}`);
      });
    }, REFRESH_COALESCE_MS);
  }

  private safely(what: string, fn: () => void): void {
    try {
      fn();
    } catch (e) {
      this.log.error(`${what} failed: ${messageOf(e)}`);
    }
  }

  /** Shutdown, or the end of the session without one: once. */
  private tearDown(): Promise<void> {
    this.teardown ??= this.release();
    return this.teardown;
  }

  private async release(): Promise<void> {
    this.ended = true;
    if (this.refreshTimer !== null) clearTimeout(this.refreshTimer);
    this.refreshTimer = null;
    for (const timer of this.pullTimers) clearTimeout(timer);
    this.pullTimers.clear();
    this.board.dispose();
    for (const s of this.folders.values()) s.markReady();
    await this.settled('the local analyses', this.scheduler.dispose());
    await this.settled('the sonarjs worker', this.sonarjs?.dispose() ?? Promise.resolve());
    await this.settled(
      'the extension',
      Promise.resolve().then(() => this.extension.dispose()),
    );
    try {
      releaseLspWorkDir(this.workDir);
    } catch (e) {
      this.log.warn(`the work directory ${this.workDir} could not be removed: ${messageOf(e)}`);
    }
  }

  /** Waits for `work` at most TEARDOWN_WAIT_MS; its failure or delay is logged, never thrown. */
  private async settled(what: string, work: Promise<unknown>): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<'late'>((resolve) => {
      timer = setTimeout(() => resolve('late'), TEARDOWN_WAIT_MS);
    });
    try {
      const outcome = await Promise.race([work.then(() => 'done' as const), late]);
      if (outcome === 'late') this.log.warn(`${what} did not end within ${TEARDOWN_WAIT_MS} ms`);
    } catch (e) {
      this.log.warn(`ending ${what} failed: ${messageOf(e)}`);
    } finally {
      clearTimeout(timer);
    }
  }
}

/**
 * `qualor lsp --stdio` (contracts §C5, design §7.8): the editor's language server for the local
 * engines. It installs no signal handler and never calls process.exit: every way the session ends
 * resolves the connection's `exited`, after which it cleans up and returns 0 (shutdown, then
 * exit) or 1 (anything else). 2: the log file cannot be opened, or QUALOR_LOG_LEVEL is invalid.
 */
export async function runLsp(
  flags: LspFlags,
  io: CliIO,
  log: Logger,
  deps: LspDeps = {},
): Promise<ExitCode> {
  let lspLog: LspLog;
  try {
    lspLog = new LspLog({
      level: parseLogLevel(io.env['QUALOR_LOG_LEVEL']),
      file: flags.logFile ?? null,
    });
  } catch (e) {
    if (!(e instanceof CliError)) throw e;
    log.error(e.message);
    return e.exitCode;
  }
  const restoreConsole = routeConsole(lspLog);
  try {
    return await new Session(flags, io, lspLog, deps).serve();
  } finally {
    restoreConsole();
    lspLog.close();
  }
}
