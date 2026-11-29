/// <reference types="mocha" />
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import * as vscode from 'vscode';
import { COMMANDS, EXTENSION_ID } from '../../src/constants';
import { STOPPED_AFTER_CRASHES } from '../../src/lsp/client-logic';
import {
  allRecords,
  api,
  extension,
  isolateTests,
  last,
  openFixture,
  records,
  userDataDir,
  waitFor,
  type StubRecord,
} from './support';

/** Windows paths compare case-insensitively: VS Code spells the drive letter either way. */
const spelling = (p: string): string => (process.platform === 'win32' ? p.toLowerCase() : p);

const sameFile = (a: string, b: string): boolean =>
  spelling(path.resolve(a)) === spelling(path.resolve(b));

/** The LSP's arguments after the stub's own path. */
function lspArgs(): string[] {
  const argv = last(allRecords(), 'argv').params as string[];
  const stub = process.env.QUALOR_VSCODE_TEST_LSP ?? '';
  const at = argv.findIndex((arg) => sameFile(arg, stub));
  assert.ok(at > 0, `the stub path ${stub} in ${JSON.stringify(argv)}`);
  return argv.slice(at + 1);
}

/** The value after --log-file. */
function logFileOf(args: readonly string[]): string {
  const at = args.indexOf('--log-file');
  assert.ok(at >= 0, `--log-file in ${JSON.stringify(args)}`);
  return args[at + 1] ?? '';
}

const count = (method: string): number =>
  records().filter((r) => r.kind === 'request' && r.method === method).length;

const uriOf = (r: StubRecord): string | undefined =>
  (r.params as { textDocument?: { uri?: string } } | null)?.textDocument?.uri;

/** A notification `trigger` for the document, then a diagnostic pull of it, since `from`. */
function pulledAfter(from: number, trigger: string, uri: string): boolean {
  const list = records().slice(from);
  const at = list.findIndex(
    (r) => r.kind === 'notification' && r.method === trigger && uriOf(r) === uri,
  );
  return (
    at >= 0 &&
    list
      .slice(at + 1)
      .some(
        (r) => r.kind === 'request' && r.method === 'textDocument/diagnostic' && uriOf(r) === uri,
      )
  );
}

function lastConfiguration(): unknown {
  const answers = allRecords().filter(
    (r) => r.kind === 'response' && r.method === 'workspace/configuration',
  );
  return answers[answers.length - 1]?.params;
}

describe('qualor lsp', () => {
  isolateTests();

  before(async () => {
    const qualor = await api();
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running');
  });

  it('starts the LSP with the launch arguments', () => {
    const args = lspArgs();
    const ext = extension().extensionPath;
    const logFile = logFileOf(args);
    assert.deepEqual(
      args.map(spelling),
      [
        'lsp',
        '--stdio',
        '--engines-dir',
        path.join(ext, 'engines'),
        '--rules-dir',
        path.join(ext, 'rules'),
        // As extension.ts builds it: the editor's Node, in a trusted workspace only.
        ...(vscode.workspace.isTrusted ? ['--node', process.execPath] : []),
        '--log-file',
        logFile,
      ].map(spelling),
    );
    assert.ok(path.isAbsolute(logFile), logFile);
    assert.equal(path.basename(path.dirname(logFile)), EXTENSION_ID);
  });

  it('creates the log folder and the empty engine and rule folders before the start', () => {
    const logFile = logFileOf(lspArgs());
    assert.ok(existsSync(path.dirname(logFile)), path.dirname(logFile));
    const storage = path.join(userDataDir(), 'User', 'globalStorage', EXTENSION_ID);
    assert.ok(existsSync(path.join(storage, 'no-engines')), storage);
    assert.ok(existsSync(path.join(storage, 'no-rules')), storage);
  });

  it('runs the LSP with QUALOR_TELEMETRY=false and no other QUALOR_ variable', () => {
    const inHost = Object.keys(process.env).filter(
      (key) => key.toUpperCase().startsWith('QUALOR_') && key.toUpperCase() !== 'QUALOR_TELEMETRY',
    );
    assert.ok(inHost.length > 0, 'the extension host has QUALOR_ variables to drop');
    assert.deepEqual(last(allRecords(), 'env').params, { QUALOR_TELEMETRY: 'false' });
  });

  it('sends clientName, clientVersion and uriScheme as initialization options', () => {
    const init = last(allRecords(), 'request', 'initialize').params as {
      initializationOptions: unknown;
    };
    const version = (extension().packageJSON as { version: string }).version;
    assert.deepEqual(init.initializationOptions, {
      clientName: 'qualor-vscode',
      clientVersion: version,
      uriScheme: vscode.env.uriScheme,
    });
  });

  it("answers workspace/configuration with the folder's QualorSettings", async () => {
    const expected = [
      {
        serverUrl: null,
        projectKey: null,
        caFile: null,
        localAnalysis: {
          qualor: true,
          quality: true,
          sonarjs: true,
          gitleaks: true,
          ruff: true,
          pmd: true,
          staticcheck: true,
          govet: true,
        },
        securityRulesWhileTyping: false,
      },
    ];
    await waitFor(
      () => isDeepStrictEqual(lastConfiguration(), expected),
      10_000,
      'the configuration answer',
    ).catch(() => undefined);
    assert.deepEqual(lastConfiguration(), expected);
  });

  it('pulls diagnostics on change and on save', async () => {
    const editor = await openFixture('app.py');
    const uri = editor.document.uri.toString();
    await waitFor(
      () =>
        allRecords().some(
          (r) =>
            r.kind === 'notification' && r.method === 'textDocument/didOpen' && uriOf(r) === uri,
        ),
      10_000,
      'app.py opened in the LSP',
    );
    try {
      let from = records().length;
      assert.ok(await editor.edit((edit) => edit.insert(new vscode.Position(2, 0), '# edited\n')));
      await waitFor(
        () => pulledAfter(from, 'textDocument/didChange', uri),
        10_000,
        'a pull after the edit',
      );
      from = records().length;
      assert.ok(await editor.document.save());
      await waitFor(
        () => pulledAfter(from, 'textDocument/didSave', uri),
        10_000,
        'a pull after the save',
      );
    } finally {
      await editor.edit((edit) => edit.delete(new vscode.Range(2, 0, 3, 0)));
      await editor.document.save();
    }
  });

  it('restarts a crashed LSP', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/crash');
    await waitFor(() => count('initialize') === 1, 20_000, 'a second initialize');
    await waitFor(
      () => records().some((r) => r.kind === 'response' && r.method === 'workspace/configuration'),
      20_000,
      'the configuration pulled again',
    );
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running again');
    assert.ok(records().some((r) => r.kind === 'notification' && r.method === 'stub/crash'));
  });

  it('stops after five crashes in three minutes and restarts on qualor.refresh', async function () {
    this.timeout(120_000);
    const qualor = await api();
    for (let crash = 1; crash <= 5; crash += 1) {
      await waitFor(
        () => qualor.clientState() === 'running',
        20_000,
        `running before crash ${crash}`,
      );
      const starts = count('initialize');
      qualor.notifyLsp('stub/crash');
      if (crash < 5) {
        await waitFor(() => count('initialize') > starts, 20_000, `a restart after crash ${crash}`);
      }
    }
    await waitFor(() => qualor.clientState() === 'stopped', 20_000, 'the client stopped');
    assert.equal(count('initialize'), 4);
    assert.ok(qualor.traceText().includes(STOPPED_AFTER_CRASHES), 'the stop is in the output');

    await vscode.commands.executeCommand(COMMANDS.refresh);
    await waitFor(
      () => qualor.clientState() === 'running',
      20_000,
      'the LSP running after refresh',
    );
    assert.equal(count('initialize'), 5);
  });
});
