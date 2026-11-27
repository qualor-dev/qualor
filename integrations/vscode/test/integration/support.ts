/// <reference types="mocha" />
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import * as vscode from 'vscode';
import { EXTENSION_ID } from '../../src/constants';
import type { QualorTestApi } from '../../src/test-api';

/** One line the stub LSP recorded (test/stub-lsp/server.ts). */
export interface StubRecord {
  t: number;
  kind: 'argv' | 'env' | 'request' | 'notification' | 'response' | 'cancelled';
  method: string | null;
  params: unknown;
  /** The JSON-RPC id of a request the stub received. */
  id?: number | string;
}

function recordFile(): string {
  const file = process.env.STUB_LSP_RECORD;
  if (file === undefined || file === '') throw new Error('STUB_LSP_RECORD is not set.');
  return file;
}

/** The user-data folder of the VS Code under test: .vscode-test.mjs puts the record in it. */
export function userDataDir(): string {
  return path.dirname(recordFile());
}

/** Every complete line the stub recorded since VS Code started. */
export function allRecords(): StubRecord[] {
  const file = recordFile();
  if (!existsSync(file)) return [];
  const lines = readFileSync(file, 'utf8').split('\n');
  lines.pop(); // '' after the last newline, or a line still being written
  return lines.map((line) => JSON.parse(line) as StubRecord);
}

let mark = 0;

/** The lines recorded since the current test started. */
export function records(): StubRecord[] {
  return allRecords().slice(mark);
}

/** The last record of a kind (and method) in the list, or a failure naming what is missing. */
export function last(
  list: readonly StubRecord[],
  kind: StubRecord['kind'],
  method?: string,
): StubRecord {
  const found = list.filter(
    (r) => r.kind === kind && (method === undefined || r.method === method),
  );
  const hit = found[found.length - 1];
  if (hit === undefined) throw new Error(`The stub recorded no ${kind} ${method ?? ''}`.trim());
  return hit;
}

export function extension(): vscode.Extension<QualorTestApi> {
  const ext = vscode.extensions.getExtension<QualorTestApi>(EXTENSION_ID);
  if (ext === undefined) throw new Error(`${EXTENSION_ID} is not loaded.`);
  return ext;
}

/** The test API the extension returns in ExtensionMode.Test. */
export async function api(): Promise<QualorTestApi> {
  const exports = await extension().activate();
  if (exports === undefined || exports === null) {
    throw new Error('The extension returned no test API.');
  }
  return exports;
}

export async function waitFor(
  pred: () => boolean | Promise<boolean>,
  ms: number,
  what = 'the condition',
): Promise<void> {
  const deadline = Date.now() + ms;
  for (;;) {
    if (await pred()) return;
    if (Date.now() > deadline) throw new Error(`Timed out after ${ms} ms waiting for ${what}.`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

export function workspaceFolder(): vscode.WorkspaceFolder {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (folder === undefined) throw new Error('VS Code opened no workspace folder.');
  return folder;
}

/** Opens a file of the fixture workspace in an editor. */
export async function openFixture(name: string): Promise<vscode.TextEditor> {
  const doc = await vscode.workspace.openTextDocument(
    vscode.Uri.joinPath(workspaceFolder().uri, name),
  );
  return vscode.window.showTextDocument(doc);
}

/** The `qualor.*` setting names the manifest contributes, without the prefix. */
function settingNames(): string[] {
  const manifest = extension().packageJSON as {
    contributes: { configuration: { properties: Record<string, unknown> } };
  };
  return Object.keys(manifest.contributes.configuration.properties).map((key) =>
    key.slice('qualor.'.length),
  );
}

async function clearSettings(): Promise<void> {
  const config = vscode.workspace.getConfiguration('qualor');
  for (const name of settingNames()) {
    const set = config.inspect(name);
    if (set?.globalValue !== undefined) {
      await config.update(name, undefined, vscode.ConfigurationTarget.Global);
    }
    if (set?.workspaceValue !== undefined) {
      await config.update(name, undefined, vscode.ConfigurationTarget.Workspace);
    }
  }
}

/**
 * The suites share one VS Code. Each test sees only the records written after it started, and
 * leaves no `qualor.*` setting, session, confirmation or project choice behind.
 */
export function isolateTests(): void {
  beforeEach(() => {
    mark = allRecords().length;
  });
  afterEach(async () => {
    await clearSettings();
    await (await api()).reset();
  });
}
