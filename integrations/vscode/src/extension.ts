import fs from 'node:fs';
import path from 'node:path';
import * as vscode from 'vscode';
import type { SecretStore } from './auth/secret-store';
import { SessionStore } from './auth/session-store';
import { COMMANDS } from './constants';
import { QualorClient } from './lsp/client';
import { RedactingChannel } from './lsp/output';
import {
  EMPTY_ENGINES,
  EMPTY_RULES,
  serverCommand,
  type ServerCommand,
} from './lsp/server-command';
import { REFRESH } from './protocol';
import { ServerConfirmations } from './settings/confirmations';
import { readMachineSettings, readRawSettings } from './settings/reader';
import { toLspSettings } from './settings/settings';
import { createTestApi, type QualorTestApi } from './test-api';
import type { Prompts } from './ui/prompts';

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

export function activate(context: vscode.ExtensionContext): QualorTestApi | undefined {
  const testMode = context.extensionMode === vscode.ExtensionMode.Test;
  const output = new RedactingChannel(
    vscode.window.createOutputChannel('Qualor', { log: true }),
    testMode,
  );
  const confirmations = new ServerConfirmations(context.globalState);
  const sessions = new SessionStore(secretStore(context.secrets));
  /** The dialogs every flow uses; the integration tests replace them. */
  const prompts: { current: Prompts | null } = { current: null };
  /** Read once: the LSP gets it as clientVersion, and E11 compares the CLI's version with it. */
  const version = (context.extension.packageJSON as { version?: unknown }).version;

  const client = new QualorClient({
    context,
    output,
    command: () => launchCommand(context, testMode),
    settingsFor: (scopeUri) =>
      toLspSettings(
        readRawSettings(scopeUri === undefined ? undefined : vscode.Uri.parse(scopeUri)),
        {
          trusted: vscode.workspace.isTrusted,
          confirmed: confirmations.all(),
        },
      ),
    onBinding: () => undefined,
    onTokenExpired: () => undefined,
    onSelectProject: () => Promise.resolve({ projectId: null }),
    onRunning: () => undefined,
    onStopped: () => undefined,
    expectVersion: typeof version === 'string' ? version : null,
  });
  running = client;

  context.subscriptions.push(
    output,
    client,
    vscode.commands.registerCommand(COMMANDS.showOutput, () => {
      output.show(true);
    }),
    vscode.commands.registerCommand(COMMANDS.refresh, () =>
      client.state() === 'stopped' ? client.restart() : client.notify(REFRESH, {}),
    ),
  );
  void client.start();

  if (!testMode) return undefined;
  return createTestApi({
    client,
    output,
    globalState: context.globalState,
    workspaceState: context.workspaceState,
    sessions,
    setPrompts: (p) => {
      prompts.current = p;
    },
  });
}

export function deactivate(): Promise<void> | undefined {
  const client = running;
  running = undefined;
  return client?.stop();
}
