import fs from 'node:fs';
import path from 'node:path';
import * as vscode from 'vscode';
import { registerActions } from './actions/commands';
import { callbackQuery, PendingSignIns, redirectUriOf } from './auth/authorize';
import { BindingStore } from './bindings';
import { QualorAuthProvider } from './auth/provider';
import { TokenRefresher } from './auth/refresher';
import type { SecretStore } from './auth/secret-store';
import { SessionStore, type StoredSession } from './auth/session-store';
import { SignIn } from './auth/sign-in';
import { signOut } from './auth/sign-out';
import { signInTarget, signOutTarget, type ServerChoice } from './auth/targets';
import { refreshTokens, type TokenResult } from './auth/token-endpoint';
import { TokenPusher } from './auth/token-pusher';
import {
  AUTH_PROVIDER_ID,
  AUTH_PROVIDER_LABEL,
  COMMANDS,
  EXTENSION_ID,
  URI_AUTH_PATH,
  URI_OPEN_PATH,
} from './constants';
import { serverHttp, userAgent, type HttpFn } from './http';
import { QualorClient } from './lsp/client';
import { launchChanged } from './lsp/client-logic';
import { RedactingChannel } from './lsp/output';
import {
  EMPTY_ENGINES,
  EMPTY_RULES,
  serverCommand,
  type ServerCommand,
} from './lsp/server-command';
import { REFRESH, SET_TOKEN } from './protocol';
import { normalizeServerUrl, serverHost } from './server-url';
import { ServerConfirmations } from './settings/confirmations';
import { readMachineSettings, readRawSettings } from './settings/reader';
import {
  effectiveServer,
  toLspSettings,
  usedServers,
  type EffectiveServer,
  type TrustGate,
} from './settings/settings';
import { createTestApi, type QualorTestApi } from './test-api';
import { ProjectPicker } from './ui/project-picker';
import { fileDeps, handleOpenLink, parseOpenLink } from './open-link';
import { PromptsRef } from './ui/prompts';
import { refreshTriggers } from './ui/refresh-triggers';
import { FolderView, type FolderViewDeps } from './ui/folder-view';
import { StatusBar, type StatusItem } from './ui/status-bar';
import { vscodePrompts } from './ui/vscode-prompts';
import {
  connectionRows,
  connectionWelcome,
  isBound,
  openInQualorTarget,
} from './views/connection-model';
import { IssuesView, type LocalIssuesSource } from './views/issues-view';
import { localCheckRowsFor, type LocalChecksMode } from './views/local-checks-model';
import { extractLocalDiagnostics, type RawDiagnostic } from './views/local-diagnostics';
import { RowsProvider } from './views/tree';
import { MarkdownPanels } from './webview/panel';

const PAT_SIGNED_OUT =
  'Signed out. Your personal access token stays valid until you revoke it in Qualor.';
const CONFIRM_DETAIL =
  "The address comes from the workspace's settings, which the repository can change. Your Qualor sign-in is sent only to servers you confirm.";
const ADDRESS_PROMPT = 'Address of your Qualor server';
const NOT_AN_ADDRESS = 'Enter an https:// address, for example https://qualor.example.com.';
const PICK_SIGN_IN = 'Choose the Qualor server to sign in to';
const PICK_SIGN_OUT = 'Choose the Qualor server to sign out of';
const NOT_SIGNED_IN = 'You are not signed in to a Qualor server.';
const PROJECT_FROM_SETTINGS =
  "This folder's project comes from qualor.projectKey, qualor.yml or the git remote. Set qualor.projectKey to choose another.";

const ignored = (reason: string): string =>
  `Ignored a sign-in answer that matches no sign-in in progress (${reason}).`;

let running: QualorClient | undefined;

function secretStore(secrets: vscode.SecretStorage): SecretStore {
  return {
    get: async (key) => secrets.get(key),
    store: async (key, value) => secrets.store(key, value),
    delete: async (key) => secrets.delete(key),
    onDidChange: (listener) => secrets.onDidChange((e) => listener(e.key)),
  };
}

/**
 * serverCommand compares canonical paths, so 8.3 names and junctions are resolved here. Only an
 * absolute, existing path is resolved; a Windows device path (\\.\) stays as it is, for
 * serverCommand to refuse.
 */
function realPath(value: string): string {
  const device = process.platform === 'win32' && /^[\\/]{2}\.[\\/]/.test(value);
  if (value === '' || device || !path.isAbsolute(value)) return value;
  try {
    return fs.realpathSync.native(value);
  } catch {
    return value;
  }
}

/** The stub LSP of the integration tests; outside ExtensionMode.Test the variable is never read. */
function testStub(testMode: boolean): string | null {
  if (!testMode) return null;
  const stub = process.env.QUALOR_VSCODE_TEST_LSP ?? '';
  return stub === '' ? null : stub;
}

/** The launch command, after creating the folders it names (none exist on a fresh profile). */
function launchCommand(context: vscode.ExtensionContext, testMode: boolean): ServerCommand {
  const storageDir = context.globalStorageUri.fsPath;
  const logDir = context.logUri.fsPath;
  for (const dir of [
    logDir,
    path.join(storageDir, EMPTY_ENGINES),
    path.join(storageDir, EMPTY_RULES),
  ]) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const machine = readMachineSettings();
  return serverCommand({
    extensionPath: context.extensionPath,
    platform: process.platform,
    enginesPath: realPath(machine.enginesPath),
    cliPath: realPath(machine.cliPath),
    trusted: vscode.workspace.isTrusted,
    workspaceFolders: (vscode.workspace.workspaceFolders ?? [])
      .filter((folder) => folder.uri.scheme === 'file')
      .map((folder) => realPath(folder.uri.fsPath)),
    storageDir,
    logFile: path.join(logDir, 'lsp.log'),
    env: process.env,
    exists: (p) => fs.existsSync(p),
    testStub: testStub(testMode),
    nodePath: process.execPath,
  });
}

/** `refreshTokens` for a stored OAuth session; a session without its endpoint cannot refresh. */
function refreshSession(
  s: StoredSession,
  http: (serverUrl: string) => HttpFn,
): Promise<TokenResult> {
  if (
    s.tokenEndpoint === null ||
    s.issuer === null ||
    s.clientId === null ||
    s.refreshToken === null
  ) {
    return Promise.resolve({
      ok: false,
      error: 'other',
      message: 'the session has no token endpoint',
    });
  }
  return refreshTokens(
    {
      tokenEndpoint: s.tokenEndpoint,
      issuer: s.issuer,
      clientId: s.clientId,
      refreshToken: s.refreshToken,
    },
    http(s.serverUrl),
    Date.now,
  );
}

/** The folder a command acts on: the active editor's, else the only one. */
function activeFolder(): vscode.WorkspaceFolder | undefined {
  const uri = vscode.window.activeTextEditor?.document.uri;
  const own = uri === undefined ? undefined : vscode.workspace.getWorkspaceFolder(uri);
  if (own !== undefined) return own;
  const all = vscode.workspace.workspaceFolders ?? [];
  return all.length === 1 ? all[0] : undefined;
}

/** Live source of local-only Qualor diagnostics from VS Code's diagnostic store. */
function vscodeLocalIssues(): LocalIssuesSource & vscode.Disposable {
  const changed = new vscode.EventEmitter<void>();
  const sub = vscode.languages.onDidChangeDiagnostics(() => {
    changed.fire();
  });
  return {
    get: (folderUri) =>
      extractLocalDiagnostics(
        vscode.languages
          .getDiagnostics()
          .map(([uri, diags]) => [uri.toString(), diags as readonly RawDiagnostic[]] as const),
        folderUri,
        process.platform,
      ),
    onChange: changed.event,
    dispose: () => {
      sub.dispose();
      changed.dispose();
    },
  };
}

/** The status bar item behind the view StatusBar renders. */
function statusItem(item: vscode.StatusBarItem): StatusItem {
  return {
    render: (view) => {
      item.text = view.text;
      item.tooltip = view.tooltip;
      item.command = view.command ?? undefined;
    },
    show: () => {
      item.show();
    },
    dispose: () => {
      item.dispose();
    },
  };
}

export function activate(context: vscode.ExtensionContext): QualorTestApi | undefined {
  const testMode = context.extensionMode === vscode.ExtensionMode.Test;
  const output = new RedactingChannel(
    vscode.window.createOutputChannel('Qualor', { log: true }),
    testMode,
  );
  const confirmations = new ServerConfirmations(context.globalState);
  const secrets = secretStore(context.secrets);
  const sessions = new SessionStore(secrets);
  const pending = new PendingSignIns(Date.now);
  const bindingStore = new BindingStore();
  /** The dialogs every flow uses; the integration tests replace them through the test API. */
  const prompts = new PromptsRef(vscodePrompts());
  const panels = new MarkdownPanels(context.extensionUri);
  /** How an AI fix is applied; the integration tests replace it through the test API. */
  let applyEdit = (edit: vscode.WorkspaceEdit): Thenable<boolean> =>
    vscode.workspace.applyEdit(edit);
  /** Read once: the LSP gets it as clientVersion, and E11 compares the CLI's version with it. */
  const packageVersion = (context.extension.packageJSON as { version?: unknown }).version;
  const version = typeof packageVersion === 'string' ? packageVersion : null;

  const gate = (): TrustGate => ({
    trusted: vscode.workspace.isTrusted,
    confirmed: confirmations.all(),
  });
  const http = (serverUrl: string): HttpFn =>
    serverHttp(serverUrl, {
      caFile: readMachineSettings().caFile || null,
      userAgent: userAgent(version ?? 'unknown'),
    });
  const folders = (): readonly vscode.WorkspaceFolder[] => vscode.workspace.workspaceFolders ?? [];
  const serverOf = (folder: vscode.WorkspaceFolder): EffectiveServer =>
    effectiveServer(readRawSettings(folder.uri).serverUrl, gate());
  /** The servers that get tokens: the folders' LSP serverUrls, past the trust and confirmation gates. */
  const servers = (): Set<string> =>
    usedServers(folders().map((f) => toLspSettings(readRawSettings(f.uri), gate())));

  const refresher = new TokenRefresher({
    sessions,
    now: Date.now,
    refresh: (s) => refreshSession(s, http),
    onSignedOut: (_serverUrl, message) => {
      prompts.error(message);
    },
    log: (line) => {
      output.warn(line);
    },
  });
  const pusher = new TokenPusher({
    sessions,
    refresher,
    servers,
    send: (p) => {
      client.notify(SET_TOKEN, p);
    },
    now: Date.now,
    setTimer: (fn, ms) => {
      const timer = setTimeout(fn, ms);
      return {
        dispose: () => {
          clearTimeout(timer);
        },
      };
    },
    random: Math.random,
    log: (line) => {
      output.warn(line);
    },
  });
  const pushTokens = (): void => {
    pusher.pushAll().catch((error: unknown) => {
      output.error('Sending the sign-in to Qualor failed.', error);
    });
  };

  /** Why the LSP last stopped or could not start (the status bar tooltip of `unavailable`). */
  let stopReason: string | undefined;
  /** The launch command of the LSP started last: a change of it restarts the LSP. */
  let launched: ServerCommand | null = null;
  const client = new QualorClient({
    context,
    output,
    command: () => {
      launched = launchCommand(context, testMode);
      return launched;
    },
    settingsFor: (scopeUri) =>
      toLspSettings(
        readRawSettings(scopeUri === undefined ? undefined : vscode.Uri.parse(scopeUri)),
        gate(),
      ),
    onBinding: (binding) => {
      bindingStore.set(binding);
      folderView.setBinding(binding);
    },
    onEngines: (engines) => {
      folderView.setEngines(engines);
    },
    onTokenExpired: (serverUrl) => {
      pusher.onTokenExpired(serverUrl).catch((error: unknown) => {
        output.error('Refreshing the sign-in failed.', error);
      });
    },
    onSelectProject: (p) => picker.answer(p),
    // A started LSP holds no token: every one is sent again. It has bound no folder and run no
    // engine either: the views drop what the last one said and load again from its first binding.
    onRunning: () => {
      pusher.forget();
      pushTokens();
      folderView.reset();
    },
    onStopped: (reason) => {
      stopReason = reason;
      statusBar.update();
    },
    expectVersion: version,
  });
  running = client;

  /** E8: the LSP pulls its configuration again, and the tokens follow the servers in use. */
  const settingsChanged = (): void => {
    client.configurationChanged();
    pushTokens();
    statusBar.update();
  };
  /**
   * Restarts the LSP when its launch command changed (enginesPath, cliPath, trust); false if not.
   * A command that cannot be built is logged and leaves the running LSP as it is.
   */
  const restartIfLaunchChanged = (): boolean => {
    const changed = launchChanged(
      launched,
      () => launchCommand(context, testMode),
      (line) => {
        output.warn(line);
      },
    );
    if (changed) void client.restart();
    return changed;
  };

  /** The one source of the folder name in both picker placeholders. */
  const folderName = (uri: string): string =>
    folders().find((f) => f.uri.toString() === uri)?.name ?? uri;
  const askProject = async (
    items: ReadonlyArray<{ id: string; key: string; name: string }>,
    name: string,
  ): Promise<string | undefined> => {
    const picked = await prompts.quickPick(
      items.map((c) => ({ label: c.key, description: c.name, id: c.id })),
      { placeHolder: `Qualor project for ${name}` },
    );
    return picked?.id;
  };
  const picker = new ProjectPicker({
    memory: context.workspaceState,
    platform: process.platform,
    folderName,
    pick: askProject,
  });
  const folderViewDeps: FolderViewDeps = {
    platform: process.platform,
    folders: () => folders().map((f) => f.uri.toString()),
    activeFolder: () => activeFolder()?.uri.toString(),
    clientState: () => client.state(),
    stopReason: () => stopReason,
    folderGate: (uri) => {
      const folder = folders().find((f) => f.uri.toString() === uri);
      if (folder === undefined) return { gate: null };
      if (!vscode.workspace.isTrusted) {
        const named = readRawSettings(folder.uri).serverUrl;
        return named.folder !== undefined || named.workspace !== undefined
          ? { gate: 'untrusted' }
          : { gate: null };
      }
      const server = serverOf(folder);
      if (server.needsConfirmation && server.url !== null) {
        return { gate: 'unconfirmed', host: serverHost(server.url) };
      }
      return { gate: null };
    },
  };
  const folderView = new FolderView(folderViewDeps);
  const statusBar = new StatusBar(
    {
      ...folderViewDeps,
      item: statusItem(vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100)),
    },
    folderView,
  );
  const connectionTree = new RowsProvider();
  const localChecksTree = new RowsProvider();
  const welcome: { connection: string | null } = { connection: null };
  /** The context keys set from here, for the integration tests. */
  const contextKeys = new Map<string, unknown>();
  const setContextKey = (key: string, value: unknown): void => {
    contextKeys.set(key, value);
    void vscode.commands.executeCommand('setContext', key, value);
  };
  /** The last link opened, and the last settings search, for the integration tests. */
  const lastOpened: { external: string | null; settings: string | null } = {
    external: null,
    settings: null,
  };
  const openLink = async (url: string): Promise<void> => {
    if (testMode) {
      lastOpened.external = url;
      return;
    }
    await vscode.env.openExternal(vscode.Uri.parse(url));
  };
  const localIssues = vscodeLocalIssues();
  const issuesView = new IssuesView({
    client,
    folderView,
    localIssues,
    state: context.workspaceState,
    openLink,
    setContext: setContextKey,
  });
  const openSettings = async (query: string): Promise<void> => {
    lastOpened.settings = query;
    await vscode.commands.executeCommand('workbench.action.openSettings', query);
  };
  /** Which Local checks rows the view lists; per window, not kept. */
  const localChecks: { mode: LocalChecksMode } = { mode: 'problems' };
  const renderViews = (): void => {
    const shown = folderView.shown();
    const next = connectionWelcome(shown);
    welcome.connection = next;
    connectionTree.set(connectionRows(shown, (iso) => new Date(iso).toLocaleString()));
    const local = localCheckRowsFor(shown, localChecks.mode);
    localChecksTree.set(local.rows);
    setContextKey('qualor.localChecks.visible', local.shown);
    setContextKey('qualor.localChecks.all', localChecks.mode === 'all');
    void vscode.commands.executeCommand('setContext', 'qualor.view.welcome', next ?? '');
    void vscode.commands.executeCommand('setContext', 'qualor.view.bound', isBound(shown));
  };
  const viewsChange = folderView.onChange(renderViews);
  renderViews();
  /** The window focus, a branch change, the 10-minute timer and qualor.refresh end here (E9). */
  const refreshAll = (): void => {
    client.notify(REFRESH, {});
    pushTokens();
  };

  const selectProject = async (): Promise<void> => {
    const uri = activeFolder()?.uri.toString() ?? statusBar.shownFolder();
    if (uri === undefined) return;
    const result = await picker.pickAgain(uri);
    if (result === 'dismissed') return;
    if (result === 'none') await picker.forget(uri);
    refreshAll();
    if (result === 'none') prompts.info(PROJECT_FROM_SETTINGS);
  };

  const signIn = new SignIn({
    secrets,
    sessions,
    pending,
    prompts,
    http,
    redirectUri: async () => {
      const own = vscode.Uri.parse(`${vscode.env.uriScheme}://${EXTENSION_ID}${URI_AUTH_PATH}`);
      const external = await vscode.env.asExternalUri(own);
      return redirectUriOf(own.toString(true), external.toString(true));
    },
    webUi: vscode.env.uiKind === vscode.UIKind.Web,
    appName: vscode.env.appName,
    now: Date.now,
  });

  const pickServer = async (
    choices: readonly ServerChoice[],
    placeHolder: string,
  ): Promise<ServerChoice | null> => {
    const picked = await prompts.quickPick(
      choices.map((choice) => ({ label: serverHost(choice.url), description: choice.url, choice })),
      { placeHolder },
    );
    return picked?.choice ?? null;
  };

  /** Asks for the server's address and keeps it in the user settings. */
  const askServer = async (): Promise<ServerChoice | null> => {
    const typed = await prompts.inputBox({
      prompt: ADDRESS_PROMPT,
      placeHolder: 'https://qualor.example.com',
      validate: (value) => (normalizeServerUrl(value) === null ? NOT_AN_ADDRESS : null),
    });
    if (typed === undefined) return null;
    const url = normalizeServerUrl(typed);
    if (url === null) {
      prompts.error(NOT_AN_ADDRESS);
      return null;
    }
    await vscode.workspace
      .getConfiguration('qualor')
      .update('serverUrl', url, vscode.ConfigurationTarget.Global);
    return { url, needsConfirmation: false };
  };

  /**
   * The server qualor.signIn signs in to. A server the workspace names is confirmed first: until
   * then the LSP has no server for the folder and no request goes to it.
   */
  const chooseSignInServer = async (): Promise<string | null> => {
    const active = activeFolder();
    const target = signInTarget(
      active === undefined ? undefined : serverOf(active),
      folders().map(serverOf),
    );
    let choice: ServerChoice | null;
    if (target.kind === 'problem') {
      prompts.error(target.message);
      return null;
    } else if (target.kind === 'server') {
      choice = target.server;
    } else if (target.kind === 'pick') {
      choice = await pickServer(target.servers, PICK_SIGN_IN);
    } else {
      choice = await askServer();
    }
    if (choice === null) return null;
    if (choice.needsConfirmation) {
      const host = serverHost(choice.url);
      const confirmed = await prompts.confirm(
        `This workspace connects Qualor to ${host}.`,
        CONFIRM_DETAIL,
        `Use ${host}`,
      );
      if (!confirmed) return null;
      await confirmations.add(choice.url);
      settingsChanged();
    }
    return choice.url;
  };

  /** qualor.signIn and the Accounts menu's sign-in: always through the choice and the confirmation. */
  const signInFlow = async (): Promise<StoredSession | null> => {
    const url = await chooseSignInServer();
    return url === null ? null : signIn.run(url);
  };

  const signOutOf = async (serverUrl: string): Promise<void> => {
    const result = await signOut(serverUrl, { sessions, http });
    if (!result.removed) return;
    prompts.info(
      result.kind === 'pat' ? PAT_SIGNED_OUT : `Signed out of ${serverHost(serverUrl)}.`,
    );
  };

  const signOutCommand = async (): Promise<void> => {
    const active = activeFolder();
    const signedIn = (await sessions.list()).map((s) => s.serverUrl);
    const target = signOutTarget(active === undefined ? null : serverOf(active).url, signedIn);
    if (target.kind === 'none') {
      prompts.info(NOT_SIGNED_IN);
      return;
    }
    const url =
      target.kind === 'server'
        ? target.url
        : (
            await pickServer(
              target.urls.map((u) => ({ url: u, needsConfirmation: false })),
              PICK_SIGN_OUT,
            )
          )?.url;
    if (url !== undefined) await signOutOf(url);
  };

  const provider = new QualorAuthProvider({ sessions, signIn: signInFlow, signOut: signOutOf });

  /** An /open link: opens a file only inside a folder bound to its server and project. No request, sign-in or write. */
  const openFromLink = async (query: string): Promise<void> => {
    const link = parseOpenLink(query);
    if ('problem' in link) {
      prompts.error(`Qualor could not open this link: ${link.problem}`);
      return;
    }
    await handleOpenLink(link, {
      folders: folders().map((f) => ({ uri: f.uri, name: f.name })),
      bindings: bindingStore,
      prompts,
      open: async (target, line) => {
        const doc = await vscode.workspace.openTextDocument(target);
        const at = Math.min(line, doc.lineCount) - 1;
        const position = new vscode.Position(at, 0);
        await vscode.window.showTextDocument(doc, {
          preview: false,
          selection: new vscode.Range(position, position),
        });
      },
      hasSession: async (server) => (await sessions.read(server)) !== null,
      trusted: () => vscode.workspace.isTrusted,
      ...fileDeps({
        stat: (target) => vscode.workspace.fs.stat(target),
        file: (fsPath) => vscode.Uri.file(fsPath),
        fileType: vscode.FileType.File,
      }),
    });
  };

  /** Registered once. Never throws; it logs no part of the URI, only why an answer was ignored. */
  const uriHandler: vscode.UriHandler = {
    handleUri: (uri) => {
      try {
        if (uri.path === URI_AUTH_PATH) {
          // Uri.query is percent-decoded: callbackQuery rebuilds what the server sent.
          const answer = pending.deliver(callbackQuery(uri.query));
          if (answer.result === 'ignored') output.warn(ignored(answer.reason));
        } else if (uri.path === URI_OPEN_PATH) {
          openFromLink(uri.query).catch((error: unknown) => {
            output.error('Opening a link from Qualor failed.', error);
          });
        }
      } catch {
        // A link from outside never breaks the extension.
      }
    },
  };

  context.subscriptions.push(
    output,
    client,
    statusBar,
    viewsChange,
    connectionTree,
    localIssues,
    issuesView,
    localChecksTree,
    vscode.window.registerTreeDataProvider('qualor.connection', connectionTree),
    vscode.window.registerTreeDataProvider('qualor.localChecks', localChecksTree),
    refreshTriggers(
      refreshAll,
      (message, error) => {
        output.warn(message, error);
      },
      () => {
        issuesView.refresh();
      },
    ),
    vscode.window.onDidChangeActiveTextEditor(() => {
      statusBar.update();
    }),
    provider,
    panels,
    registerActions({ client, prompts: () => prompts, panels, applyEdit: (e) => applyEdit(e) }),
    { dispose: () => pusher.dispose() },
    vscode.authentication.registerAuthenticationProvider(
      AUTH_PROVIDER_ID,
      AUTH_PROVIDER_LABEL,
      provider,
      { supportsMultipleAccounts: false },
    ),
    vscode.window.registerUriHandler(uriHandler),
    sessions.onDidChange((serverUrl) => {
      provider.fire(serverUrl).catch((error: unknown) => {
        output.error('Updating the Accounts menu failed.', error);
      });
      pushTokens();
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (!e.affectsConfiguration('qualor')) return;
      statusBar.update();
      const launch =
        e.affectsConfiguration('qualor.enginesPath') || e.affectsConfiguration('qualor.cliPath');
      if (launch && restartIfLaunchChanged()) return;
      settingsChanged();
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      if (!restartIfLaunchChanged()) settingsChanged();
      statusBar.update();
    }),
    // A removed folder's server gets its token cleared; an added one gets it.
    vscode.workspace.onDidChangeWorkspaceFolders(() => {
      pushTokens();
      bindingStore.prune(folders().map((f) => f.uri.toString()));
      statusBar.foldersChanged();
    }),
    // Returns nothing: a command's result reaches any extension that runs it.
    vscode.commands.registerCommand(COMMANDS.signIn, async () => {
      await signInFlow();
    }),
    vscode.commands.registerCommand(COMMANDS.signOut, () => signOutCommand()),
    vscode.commands.registerCommand(COMMANDS.showOutput, () => {
      output.show(true);
    }),
    vscode.commands.registerCommand(COMMANDS.refresh, () => {
      issuesView.refresh();
      return client.state() === 'stopped'
        ? client.restart().finally(() => {
            statusBar.update();
          })
        : refreshAll();
    }),
    vscode.commands.registerCommand(COMMANDS.selectProject, () => selectProject()),
    vscode.commands.registerCommand(COMMANDS.openInQualor, async (where?: unknown) => {
      const target = openInQualorTarget(folderView.shown(), where);
      if ('info' in target) prompts.info(target.info);
      else await openLink(target.url);
    }),
    vscode.commands.registerCommand(COMMANDS.openSettings, () =>
      openSettings('@ext:' + EXTENSION_ID),
    ),
    vscode.commands.registerCommand(COMMANDS.showLocalChecks, async () => {
      localChecks.mode = 'all';
      renderViews();
      await vscode.commands.executeCommand('qualor.localChecks.focus');
    }),
    vscode.commands.registerCommand(COMMANDS.hideLocalChecks, () => {
      localChecks.mode = 'problems';
      renderViews();
    }),
    vscode.commands.registerCommand(COMMANDS.engineOpen, async (engine: string, state: string) => {
      if (state === 'off') await openSettings(`qualor.localAnalysis.${engine}`);
      else output.show(true);
    }),
  );
  void client.start();
  // After the start began: the item shows "starting", not the initial "stopped".
  void Promise.resolve().then(() => {
    statusBar.update();
  });

  if (!testMode) return undefined;
  return createTestApi({
    client,
    output,
    globalState: context.globalState,
    workspaceState: context.workspaceState,
    sessions,
    setPrompts: (p) => {
      prompts.set(p);
    },
    handleUri: (uri) => {
      uriHandler.handleUri(vscode.Uri.parse(uri));
    },
    accounts: () => provider.getSessions(),
    createSession: () => provider.createSession(),
    status: () => statusBar.current(),
    lastPanelHtml: (kind) => panels.lastHtml(kind),
    stubApplyEdit: (answer) => {
      applyEdit =
        answer === null
          ? (edit) => vscode.workspace.applyEdit(edit)
          : () => Promise.resolve(answer);
    },
    views: () => ({
      connection: connectionTree.current(),
      localChecks: localChecksTree.current(),
      issues: issuesView.current(),
      welcome: { ...welcome, issues: issuesView.welcome() },
    }),
    issuesBadge: () => issuesView.badge(),
    expandIssues: (group) => issuesView.expand(group),
    reloadIssues: () => {
      issuesView.reload();
    },
    contextKey: (key) => contextKeys.get(key),
    lastExternal: () => lastOpened.external,
    lastSettingsQuery: () => lastOpened.settings,
    resetUi: () => {
      lastOpened.external = null;
      lastOpened.settings = null;
      picker.reset();
      issuesView.reset();
      statusBar.reset();
      bindingStore.reset();
    },
  });
}

export function deactivate(): Promise<void> | undefined {
  const client = running;
  running = undefined;
  return client?.stop();
}
