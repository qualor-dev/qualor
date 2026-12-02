/// <reference types="mocha" />
import assert from 'node:assert/strict';
import * as vscode from 'vscode';
import { COMMANDS } from '../../src/constants';
import { REFRESH, SELECT_PROJECT, type QualorBinding } from '../../src/protocol';
import { FakePrompts } from '../helpers/fake-prompts';
import { api, isolateTests, records, waitFor, workspaceFolder } from './support';

const CANDIDATES = [
  { id: 'p1', key: 'app-a', name: 'App A' },
  { id: 'p2', key: 'app-b', name: 'App B' },
];

function binding(over: Partial<QualorBinding> = {}): QualorBinding {
  return {
    folderUri: workspaceFolder().uri.toString(),
    state: 'connected',
    serverUrl: 'https://qualor.example.com/some/path?token=secret',
    serverVersion: '1.2.0',
    project: { id: 'p1', key: 'app-a', name: 'App A' },
    branch: { id: 'b1', name: 'feature-x', source: 'branch' },
    lastAnalysisAt: null,
    aiAvailable: false,
    gate: null,
    message: null,
    ...over,
  };
}

/** The answers the stub got to its qualor/selectProject requests, since the test started. */
function answers(): unknown[] {
  return records()
    .filter((r) => r.kind === 'response' && r.method === SELECT_PROJECT)
    .map((r) => r.params);
}

const refreshes = (): number =>
  records().filter((r) => r.kind === 'notification' && r.method === REFRESH).length;

describe('status bar and project picker', () => {
  isolateTests();

  let prompts: FakePrompts;

  before(async () => {
    const qualor = await api();
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running');
  });

  beforeEach(async () => {
    prompts = new FakePrompts();
    (await api()).setPrompts(prompts);
  });

  it('qualor.selectProject without candidates points to the settings and refreshes', async () => {
    const before = refreshes();
    await vscode.commands.executeCommand(COMMANDS.selectProject);
    assert.deepEqual(prompts.infos, [
      "This folder's project comes from qualor.projectKey, qualor.yml or the git remote. Set qualor.projectKey to choose another.",
    ]);
    await waitFor(() => refreshes() > before, 10_000, 'qualor/refresh');
  });

  it('shows the binding of the folder the stub reports', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/binding', binding());
    await waitFor(() => qualor.status().text.startsWith('$(check)'), 10_000, 'the binding');
    const view = qualor.status();
    assert.equal(view.text, '$(check) Qualor: app-a · feature-x');
    assert.equal(view.command, COMMANDS.selectProject);
    assert.ok(view.tooltip.startsWith('qualor.example.com · App A · feature-x'));
    // no token and no URL path or query on screen
    assert.ok(!view.tooltip.includes('secret') && !view.tooltip.includes('/some/path'));
  });

  it('says when it shows the main branch', async () => {
    const qualor = await api();
    qualor.notifyLsp(
      'stub/binding',
      binding({ branch: { id: 'b0', name: 'main', source: 'mainFallback' } }),
    );
    await waitFor(
      () => qualor.status().text === '$(check) Qualor: app-a · main (showing main)',
      10_000,
      'the main-branch text',
    );
  });

  it('shows the signed-out state with the server host', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/binding', binding({ state: 'signedOut', project: null, branch: null }));
    await waitFor(() => qualor.status().text === '$(account) Qualor: sign in', 10_000, 'sign in');
    assert.equal(qualor.status().tooltip, 'Sign in to qualor.example.com to see its issues.');
  });

  it('answers qualor/selectProject from the picker, then from memory', async () => {
    const qualor = await api();
    prompts.quickPickIndexes.push(1);
    const params = { folderUri: workspaceFolder().uri.toString(), candidates: CANDIDATES };
    qualor.notifyLsp('stub/selectProject', params);
    await waitFor(() => answers().length === 1, 10_000, 'the first answer');
    qualor.notifyLsp('stub/selectProject', params);
    await waitFor(() => answers().length === 2, 10_000, 'the second answer');
    assert.deepEqual(answers(), [{ projectId: 'p2' }, { projectId: 'p2' }]);
    assert.equal(prompts.callsOf('quickPick').length, 1);
  });

  it('qualor.selectProject reopens the picker with the last candidates and refreshes', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/binding', binding());
    prompts.quickPickIndexes.push(1, 0);
    qualor.notifyLsp('stub/selectProject', {
      folderUri: workspaceFolder().uri.toString(),
      candidates: CANDIDATES,
    });
    await waitFor(() => answers().length === 1, 10_000, 'the first answer');
    const before = refreshes();

    await vscode.commands.executeCommand(COMMANDS.selectProject);

    const asked = prompts.calls.filter((c) => c.method === 'quickPick');
    assert.equal(asked.length, 2);
    assert.deepEqual(
      (asked[1]?.args[0] as Array<{ label: string }>).map((i) => i.label),
      ['app-a', 'app-b'],
    );
    await waitFor(() => refreshes() > before, 10_000, 'qualor/refresh');
    // the new choice is what the LSP gets the next time it asks
    qualor.notifyLsp('stub/selectProject', {
      folderUri: workspaceFolder().uri.toString(),
      candidates: CANDIDATES,
    });
    await waitFor(() => answers().length === 2, 10_000, 'the answer from memory');
    assert.deepEqual(answers()[1], { projectId: 'p1' });
    assert.equal(prompts.callsOf('quickPick').length, 2);
  });
});

describe('links from Qualor', () => {
  isolateTests();

  let prompts: FakePrompts;

  before(async () => {
    const qualor = await api();
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running');
  });

  beforeEach(async () => {
    prompts = new FakePrompts();
    (await api()).setPrompts(prompts);
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
  });

  const link = (query: Record<string, string>): string =>
    `vscode://qualor.qualor-vscode/open?${Object.entries(query)
      .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
      .join('&')}`;

  it('opens a link for the bound folder', async () => {
    const qualor = await api();
    qualor.notifyLsp(
      'stub/binding',
      binding({
        serverUrl: 'https://qualor.example',
        project: { id: 'p1', key: 'demo', name: 'Demo' },
      }),
    );
    await waitFor(() => qualor.status().text.startsWith('$(check)'), 10_000, 'the binding');

    qualor.handleUri(
      link({ server: 'https://qualor.example', project: 'demo', path: 'app.py', line: '2' }),
    );
    // The editor becomes active a moment before showTextDocument's selection lands.
    await waitFor(
      () =>
        vscode.window.activeTextEditor?.document.uri.path.endsWith('/app.py') === true &&
        vscode.window.activeTextEditor.selection.active.line === 1,
      10_000,
      'app.py in the editor, at line 2',
    );
    assert.equal(vscode.window.activeTextEditor?.selection.active.line, 1);
    assert.equal(vscode.window.activeTextEditor?.selection.active.character, 0);

    // a path with a plus sign and a slash survives the link's encoding (contracts C3)
    const route = vscode.Uri.joinPath(workspaceFolder().uri, 'src', 'routes', '+page.svelte');
    await vscode.workspace.fs.writeFile(route, new TextEncoder().encode('<h1>a</h1>\n<p>b</p>\n'));
    try {
      await vscode.commands.executeCommand('workbench.action.closeAllEditors');
      qualor.handleUri(
        link({
          server: 'https://qualor.example',
          project: 'demo',
          path: 'src/routes/+page.svelte',
          line: '2',
        }),
      );
      await waitFor(
        () =>
          vscode.window.activeTextEditor?.document.uri.path.endsWith('/+page.svelte') === true &&
          vscode.window.activeTextEditor.selection.active.line === 1,
        10_000,
        '+page.svelte in the editor, at line 2',
      );
      assert.equal(vscode.window.activeTextEditor?.selection.active.line, 1);
    } finally {
      await vscode.commands.executeCommand('workbench.action.closeAllEditors');
      await vscode.workspace.fs.delete(vscode.Uri.joinPath(workspaceFolder().uri, 'src'), {
        recursive: true,
      });
    }

    qualor.handleUri(
      link({ server: 'https://qualor.example', project: 'demo', path: '../x', line: '1' }),
    );
    await waitFor(() => prompts.errors.length === 1, 10_000, 'the path problem');
    assert.deepEqual(prompts.errors, [
      'Qualor could not open this link: its path is not a repository path',
    ]);
    assert.equal(vscode.window.activeTextEditor, undefined);
  });
});
