import { existsSync } from 'node:fs';
import * as vscode from 'vscode';
import {
  CloseAction,
  DidChangeConfigurationNotification,
  ErrorAction,
  LanguageClient,
  ResponseError,
  RevealOutputChannelOn,
  State,
  type CancellationToken,
  type CloseHandlerResult,
  type ConfigurationParams,
  type ConfigurationRequest,
  type LanguageClientOptions,
  type LSPAny,
  type ServerOptions,
} from 'vscode-languageclient/node';
import {
  BINDING,
  ENGINES,
  SELECT_PROJECT,
  TOKEN_EXPIRED,
  type EnginesParams,
  type InitializationOptions,
  type QualorBinding,
  type QualorSettings,
  type SelectProjectParams,
  type SelectProjectResult,
  type TokenExpiredParams,
} from '../protocol';
import type { RedactingChannel } from './output';
import { RestartPolicy } from './restart-policy';
import type { CliKind, ServerCommand } from './server-command';
import {
  blockedStartMessage,
  closeAction,
  mergeConfiguration,
  otherSections,
  STOPPED_AFTER_CRASHES,
  versionRefusal,
} from './client-logic';

export const CLIENT_NAME = 'qualor-vscode';
const RESTARTING = "Qualor's analysis stopped unexpectedly and is restarting.";
const START_FAILED = "Qualor's analysis could not start. See the output for details.";
const NOT_RUNNING = "Qualor's analysis is not running.";

export interface QualorClientDeps {
  context: vscode.ExtensionContext;
  output: RedactingChannel;
  /** Called before every start; a refusal leaves the client `unavailable`. */
  command: () => ServerCommand;
  settingsFor: (scopeUri: string | undefined) => QualorSettings;
  onBinding: (b: QualorBinding) => void;
  onEngines: (p: EnginesParams) => void;
  onTokenExpired: (serverUrl: string) => void;
  onSelectProject: (
    p: SelectProjectParams,
    token: vscode.CancellationToken,
  ) => Promise<SelectProjectResult>;
  /** After every start, restarts included, once the LSP is initialized. */
  onRunning: () => void;
  onStopped: (reason: string) => void;
  /**
   * E11: the extension's version, read once by the caller. It is sent as clientVersion, and a
   * CLI from qualor.cliPath must match its major.minor.
   */
  expectVersion: string | null;
}

type ClientState = 'starting' | 'running' | 'stopped' | 'unavailable';

/** `qualor lsp` behind vscode-languageclient: crash restarts within the budget, E8 and E11. */
export class QualorClient implements vscode.Disposable {
  private readonly policy = new RestartPolicy(() => Date.now());
  private client: LanguageClient | undefined;
  private subscription: vscode.Disposable | undefined;
  private current: ClientState = 'stopped';
  private cli: CliKind = 'bundledJs';
  private generation = 0;
  private settling: Promise<void> = Promise.resolve();
  private queue: Promise<void> = Promise.resolve();
  private disposed = false;
  private blockedShown = false;

  constructor(private readonly deps: QualorClientDeps) {}

  state(): ClientState {
    return this.current;
  }

  start(): Promise<void> {
    return this.serial(() => this.startNow());
  }

  /** Stops and starts again with a fresh restart budget and the current launch command. */
  restart(): Promise<void> {
    return this.serial(async () => {
      this.policy.reset();
      await this.stopNow();
      await this.startNow();
    });
  }

  stop(): Promise<void> {
    return this.serial(() => this.stopNow());
  }

  /** Forgets earlier crashes, as a restart does. */
  resetRestartBudget(): void {
    this.policy.reset();
  }

  notify(method: string, params: unknown): void {
    const client = this.client;
    if (this.current !== 'running' || client === undefined) return;
    client.sendNotification(method, params).catch((error: unknown) => {
      this.deps.output.warn(`Sending ${method} to Qualor failed.`, error);
    });
  }

  async request<R>(method: string, params: unknown, token?: vscode.CancellationToken): Promise<R> {
    const client = this.client;
    if (this.current !== 'running' || client === undefined) throw new Error(NOT_RUNNING);
    // An explicit `undefined` token would reach vscode-jsonrpc as a second positional parameter.
    return token === undefined
      ? client.sendRequest<R>(method, params)
      : client.sendRequest<R>(method, params, token);
  }

  /** E8: the LSP pulls workspace/configuration again. */
  configurationChanged(): void {
    this.notify(DidChangeConfigurationNotification.type.method, { settings: null });
  }

  dispose(): void {
    this.disposed = true;
    this.current = 'stopped';
    this.generation += 1;
    void this.serial(() => this.discard());
  }

  /** start, stop, restart and dispose run one at a time, in call order. */
  private serial(task: () => Promise<void>): Promise<void> {
    const run = this.queue.then(task, task);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async startNow(): Promise<void> {
    if (this.disposed || this.current === 'starting' || this.current === 'running') return;
    let command: ServerCommand;
    try {
      command = this.deps.command();
    } catch (error) {
      this.current = 'stopped';
      this.deps.output.error(START_FAILED, error);
      this.deps.onStopped(START_FAILED);
      return;
    }
    if (!command.ok) {
      this.current = 'unavailable';
      this.deps.output.warn(command.message);
      this.deps.onStopped(command.message);
      return;
    }
    this.current = 'starting';
    await this.discard();
    this.cli = command.cli;
    const client = this.create(command);
    this.client = client;
    try {
      await client.start();
    } catch (error) {
      // The client logged why; its StartFailed state reports it. A program Windows blocks gets a
      // plainer word, shown once per session; the output log keeps it either way.
      this.reportBlocked(error, command);
    }
    await this.settling;
  }

  private reportBlocked(error: unknown, command: Extract<ServerCommand, { ok: true }>): void {
    const message = blockedStartMessage(error, command, process.platform, existsSync);
    if (message === null) return;
    this.deps.output.warn(message);
    this.deps.onStopped(message);
    if (this.blockedShown) return;
    this.blockedShown = true;
    void vscode.window.showWarningMessage(message);
  }

  private async stopNow(): Promise<void> {
    this.current = 'stopped';
    this.generation += 1;
    const client = this.client;
    if (client !== undefined) await this.halt(client);
  }

  private create(command: Extract<ServerCommand, { ok: true }>): LanguageClient {
    const serverOptions: ServerOptions = {
      command: command.command,
      args: command.args,
      options: { env: command.env },
    };
    const initializationOptions: InitializationOptions = {
      clientName: CLIENT_NAME,
      clientVersion: this.deps.expectVersion ?? '',
      uriScheme: vscode.env.uriScheme,
    };
    /** The client this handler belongs to, set once it exists. */
    const owner: { client?: LanguageClient } = {};
    const clientOptions: LanguageClientOptions = {
      documentSelector: [{ scheme: 'file' }],
      diagnosticCollectionName: 'qualor',
      diagnosticPullOptions: { onChange: true, onSave: true },
      outputChannel: this.deps.output,
      traceOutputChannel: this.deps.output,
      // languageclient's own popups ("Request X failed." with the error's data) are not shown:
      // the line goes to the channel, redacted, and the extension reports what the user needs.
      revealOutputChannelOn: RevealOutputChannelOn.Never,
      initializationOptions,
      markdown: { isTrusted: false, supportHtml: false },
      middleware: {
        workspace: {
          configuration: (params, token, next) => this.configuration(params, token, next),
        },
      },
      errorHandler: {
        error: () => ({ action: ErrorAction.Continue, handled: true }),
        closed: () => this.closed(owner.client),
      },
    };
    const client = new LanguageClient('qualor', 'Qualor', serverOptions, clientOptions);
    owner.client = client;
    client.onNotification(BINDING, (binding: QualorBinding) => {
      this.deps.onBinding(binding);
    });
    client.onNotification(ENGINES, (params: EnginesParams) => {
      this.deps.onEngines(params);
    });
    client.onNotification(TOKEN_EXPIRED, (params: TokenExpiredParams) => {
      this.deps.onTokenExpired(params.serverUrl);
    });
    client.onRequest(
      SELECT_PROJECT,
      (params: SelectProjectParams, token: vscode.CancellationToken) =>
        this.deps.onSelectProject(params, token),
    );
    this.subscription = client.onDidChangeState((e) => {
      this.stateChanged(client, e.newState);
    });
    return client;
  }

  /** Section `qualor` is answered here, per folder; any other section goes to the default. */
  private async configuration(
    params: ConfigurationParams,
    token: CancellationToken,
    next: ConfigurationRequest.HandlerSignature,
  ): Promise<LSPAny[] | ResponseError<void>> {
    const others = otherSections(params.items);
    let answered: LSPAny[] = [];
    if (others.length > 0) {
      const result = await next({ items: others }, token);
      if (result instanceof ResponseError) return result;
      answered = result;
    }
    return mergeConfiguration(params.items, answered, this.deps.settingsFor) as LSPAny[];
  }

  /** The connection closed without a stop: restart within the budget, else stop for good. */
  private closed(client: LanguageClient | undefined): CloseHandlerResult {
    const action = closeAction({
      current: client !== undefined && client === this.client,
      stopped: this.current === 'stopped',
      policy: this.policy,
    });
    if (action === 'ignore') return { action: CloseAction.DoNotRestart, handled: true };
    if (action === 'restart') {
      this.current = 'starting';
      return { action: CloseAction.Restart, handled: true, message: RESTARTING };
    }
    this.current = 'stopped';
    this.deps.onStopped(STOPPED_AFTER_CRASHES);
    return { action: CloseAction.DoNotRestart, handled: true, message: STOPPED_AFTER_CRASHES };
  }

  private stateChanged(client: LanguageClient, state: State): void {
    if (client !== this.client) return;
    if (state === State.Starting) {
      if (this.current !== 'stopped') this.current = 'starting';
    } else if (state === State.Running) {
      this.generation += 1;
      this.settling = this.settle(client, this.generation);
    } else if (state === State.StartFailed && this.current !== 'stopped') {
      this.current = 'stopped';
      this.deps.onStopped(START_FAILED);
    }
  }

  /**
   * Runs once the start that reached State.Running has finished (initialized sent): the E11 check
   * for a CLI from qualor.cliPath, then onRunning.
   */
  private async settle(client: LanguageClient, generation: number): Promise<void> {
    try {
      await client.start(); // the start in progress
    } catch {
      return;
    }
    const stale =
      client !== this.client ||
      generation !== this.generation ||
      this.current !== 'starting' ||
      client.state !== State.Running;
    if (stale) return;
    const problem = versionRefusal({
      cli: this.cli,
      expectVersion: this.deps.expectVersion,
      serverVersion: client.initializeResult?.serverInfo?.version,
    });
    if (problem !== null) {
      this.current = 'stopped';
      this.deps.output.error(problem);
      await this.halt(client);
      this.deps.onStopped(problem);
      return;
    }
    this.current = 'running';
    try {
      this.deps.onRunning();
    } catch (error) {
      this.deps.output.error('Qualor could not finish starting.', error);
    }
  }

  private async halt(client: LanguageClient): Promise<void> {
    if (client.state === State.Starting) await client.start().catch(() => undefined);
    if (client.state === State.Running) {
      await client.stop().catch((error: unknown) => {
        this.deps.output.error('Stopping Qualor failed.', error);
      });
    }
  }

  private async discard(): Promise<void> {
    const client = this.client;
    this.client = undefined;
    this.subscription?.dispose();
    this.subscription = undefined;
    if (client === undefined) return;
    await this.halt(client);
    await client.dispose().catch(() => undefined);
  }
}
