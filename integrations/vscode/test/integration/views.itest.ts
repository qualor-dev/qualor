/// <reference types="mocha" />
import assert from 'node:assert/strict';
import * as vscode from 'vscode';
import { COMMANDS } from '../../src/constants';
import type { EngineStatus, QualorBinding } from '../../src/protocol';
import { branchUrl } from '../../src/views/links';
import { api, isolateTests, waitFor, workspaceFolder } from './support';

const CONDITION = 'Coverage on new code: 61.5% (fails when less than 80%)';

function binding(over: Partial<QualorBinding> = {}): QualorBinding {
  return {
    folderUri: workspaceFolder().uri.toString(),
    state: 'connected',
    serverUrl: 'https://review.qualor.dev',
    serverVersion: '0.18.0',
    project: { id: 'p 1', key: 'qualor-cc', name: 'Qualor CC' },
    branch: { id: 'b1', name: 'main', source: 'branch' },
    lastAnalysisAt: '2026-11-29T10:00:00Z',
    aiAvailable: false,
    gate: { status: 'failed', failed: [CONDITION] },
    message: null,
    ...over,
  };
}

function status(over: Partial<EngineStatus>): EngineStatus {
  return {
    engine: 'ruff',
    state: 'idle',
    reason: null,
    lastFile: null,
    durationMs: null,
    at: null,
    ...over,
  };
}

describe('the Qualor view', () => {
  isolateTests();

  before(async () => {
    const qualor = await api();
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running');
  });

  it('shows the quality gate of the connected binding with its failed condition', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/binding', binding());
    await waitFor(
      () => qualor.views().connection.some((r) => r.label === 'Quality gate'),
      10_000,
      'the Connection rows',
    );
    const gate = qualor.views().connection.find((r) => r.label === 'Quality gate');
    assert.equal(gate?.description, 'Failed');
    assert.equal(gate?.children?.[0]?.label, CONDITION);
    assert.equal(qualor.views().welcome.connection, null);
  });

  it('lists the local engines in the order received', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/engines', {
      folderUri: workspaceFolder().uri.toString(),
      engines: [
        status({ engine: 'ruff', state: 'ran', lastFile: 'a.py', durationMs: 30 }),
        status({ engine: 'pmd', state: 'off' }),
      ],
    });
    await waitFor(() => qualor.views().localChecks.length === 2, 10_000, 'the Local checks rows');
    assert.deepEqual(
      qualor.views().localChecks.map((r) => r.label),
      ['Ruff (Python)', 'PMD (Java, on save)'],
    );
  });

  it('shows the sign-in welcome for a signed-out binding', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/binding', binding({ state: 'signedOut', gate: null }));
    await waitFor(() => qualor.views().welcome.connection === 'signIn', 10_000, 'the welcome');
  });

  it('qualor.openInQualor opens the branch page in the browser', async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/binding', binding());
    await waitFor(() => qualor.views().connection.length > 0, 10_000, 'the Connection rows');
    await vscode.commands.executeCommand(COMMANDS.openInQualor);
    assert.equal(qualor.lastExternal(), branchUrl('https://review.qualor.dev', 'p 1', 'b1'));
  });

  it('qualor.engine.open on an engine that is off opens its setting', async () => {
    const qualor = await api();
    await vscode.commands.executeCommand(COMMANDS.engineOpen, 'ruff', 'off');
    assert.equal(qualor.lastSettingsQuery(), 'qualor.localAnalysis.ruff');
  });
});
