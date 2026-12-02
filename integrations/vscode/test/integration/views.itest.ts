/// <reference types="mocha" />
import assert from 'node:assert/strict';
import * as vscode from 'vscode';
import { COMMANDS } from '../../src/constants';
import {
  BRANCH_ISSUES,
  TRANSITION,
  type BranchIssue,
  type BranchIssuesParams,
  type BranchIssuesResult,
  type EngineStatus,
  type QualorBinding,
} from '../../src/protocol';
import type { QualorTestApi } from '../../src/test-api';
import { branchUrl, issueUrl } from '../../src/views/links';
import { FakePrompts } from '../helpers/fake-prompts';
import { api, isolateTests, records, waitFor, workspaceFolder } from './support';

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

  it('lists the local engines in the order received, once the full list is asked for', async () => {
    const qualor = await api();
    await vscode.commands.executeCommand(COMMANDS.showLocalChecks);
    try {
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
    } finally {
      // Back to problems only, so a failure here does not leave the full list for later tests.
      await vscode.commands.executeCommand(COMMANDS.hideLocalChecks);
    }
  });

  it('shows the Local checks view only for a problem, or when the full list is asked for', async () => {
    const qualor = await api();
    const folderUri = workspaceFolder().uri.toString();
    await waitFor(
      () => qualor.contextKey('qualor.localChecks.visible') === false,
      10_000,
      'the view hidden',
    );
    await vscode.commands.executeCommand(COMMANDS.showLocalChecks);
    try {
      assert.equal(qualor.contextKey('qualor.localChecks.visible'), true);
      assert.equal(qualor.contextKey('qualor.localChecks.all'), true);
    } finally {
      await vscode.commands.executeCommand(COMMANDS.hideLocalChecks);
    }
    assert.equal(qualor.contextKey('qualor.localChecks.visible'), false);
    assert.equal(qualor.contextKey('qualor.localChecks.all'), false);
    qualor.notifyLsp('stub/engines', {
      folderUri,
      engines: [
        status({ engine: 'ruff', state: 'ran' }),
        status({ engine: 'pmd', state: 'skipped', reason: 'Java 17 or newer is needed.' }),
      ],
    });
    await waitFor(
      () => qualor.contextKey('qualor.localChecks.visible') === true,
      10_000,
      'the view shown for a problem',
    );
    assert.deepEqual(
      qualor.views().localChecks.map((r) => r.label),
      ['PMD (Java, on save)'],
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

  it('qualor.openInQualor says why it opens nothing', async () => {
    const qualor = await api();
    const prompts = new FakePrompts();
    qualor.setPrompts(prompts);
    qualor.notifyLsp('stub/binding', binding({ state: 'signedOut', gate: null }));
    await waitFor(() => qualor.views().welcome.connection === 'signIn', 10_000, 'the welcome');
    await vscode.commands.executeCommand(COMMANDS.openInQualor);
    qualor.notifyLsp('stub/binding', binding({ branch: null, lastAnalysisAt: null, gate: null }));
    await waitFor(() => qualor.contextKey('qualor.issues.welcome') === 'noBranch', 10_000, 'bound');
    await vscode.commands.executeCommand(COMMANDS.openInQualor, 'issues');
    assert.deepEqual(prompts.infos, [
      'Sign in to a Qualor server first.',
      'No analysis of this branch yet.',
    ]);
    assert.equal(qualor.lastExternal(), null);
  });

  it('qualor.engine.open on an engine that is off opens its setting', async () => {
    const qualor = await api();
    await vscode.commands.executeCommand(COMMANDS.engineOpen, 'ruff', 'off');
    assert.equal(qualor.lastSettingsQuery(), 'qualor.localAnalysis.ruff');
  });
});

type Groups = Extract<BranchIssuesResult, { kind: 'groups' }>;
type Listed = Extract<BranchIssuesResult, { kind: 'issues' }>;

function groupsAnswer(over: Partial<Groups> = {}): Groups {
  return {
    ok: true,
    kind: 'groups',
    branchId: 'b1',
    total: 7,
    groups: [{ key: 'src/app.ts', count: 2 }],
    rest: 5,
    ...over,
  };
}

function branchIssue(over: Partial<BranchIssue> = {}): BranchIssue {
  return {
    id: 'i1',
    ruleKey: 'qualor:java/sqli',
    engine: 'qualor',
    severity: 'high',
    message: 'Query built from user input',
    path: 'src/app.ts',
    startLine: 3,
    startColumn: 1,
    endLine: 3,
    endColumn: 4,
    uri: vscode.Uri.joinPath(workspaceFolder().uri, 'app.py').toString(),
    ...over,
  };
}

function listed(issues: BranchIssue[], over: Partial<Listed> = {}): Listed {
  return { ok: true, kind: 'issues', branchId: 'b1', issues, truncated: false, ...over };
}

function answer(
  qualor: QualorTestApi,
  group: string | null,
  result: BranchIssuesResult,
  delayMs = 0,
): void {
  qualor.notifyLsp('stub/branchIssues', { group, answer: result, delayMs });
}

function branchRequests(): BranchIssuesParams[] {
  return records()
    .filter((r) => r.kind === 'request' && r.method === BRANCH_ISSUES)
    .map((r) => r.params as BranchIssuesParams);
}

describe('the Issues view', () => {
  isolateTests();

  before(async () => {
    const qualor = await api();
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running');
  });

  afterEach(async () => {
    const qualor = await api();
    qualor.notifyLsp('stub/branchIssues', { group: null, reset: true });
    await vscode.commands.executeCommand(COMMANDS.issuesAllCode);
    await vscode.commands.executeCommand(COMMANDS.issuesGroupByFile);
  });

  async function connect(over: Partial<QualorBinding> = {}): Promise<QualorTestApi> {
    const qualor = await api();
    qualor.notifyLsp('stub/binding', binding(over));
    return qualor;
  }

  it('shows groups and the rest row, and the issues of an expanded group', async () => {
    const qualor = await api();
    answer(qualor, null, groupsAnswer());
    answer(qualor, 'src/app.ts', listed([branchIssue(), branchIssue({ id: 'i2' })]));
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the group rows');
    const [group, rest] = qualor.views().issues;
    assert.equal(group?.label, 'app.ts');
    assert.equal(rest?.label, '5 more issues in other files');
    await qualor.expandIssues('src/app.ts');
    assert.deepEqual(branchRequests().slice(-1), [
      {
        folderUri: workspaceFolder().uri.toString(),
        group: 'src/app.ts',
        groupBy: 'file',
        newCodeOnly: false,
      },
    ]);
    assert.equal(qualor.views().issues[0]?.children?.length, 2);
    assert.equal(qualor.views().issues[0]?.children?.[0]?.label, 'Query built from user input');
  });

  it('opens an issue with a file at its line, and one without in Qualor', async () => {
    const qualor = await api();
    answer(qualor, null, groupsAnswer());
    answer(qualor, 'src/app.ts', listed([branchIssue(), branchIssue({ id: 'i 2', uri: null })]));
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the group rows');
    await qualor.expandIssues('src/app.ts');
    const [first, second] = qualor.views().issues[0]?.children ?? [];
    await vscode.commands.executeCommand(
      first?.command?.command ?? '',
      ...(first?.command?.arguments ?? []),
    );
    const editor = vscode.window.activeTextEditor;
    assert.equal(editor?.document.uri.toString(), branchIssue().uri);
    assert.equal(editor?.selection.start.line, 2);
    await vscode.commands.executeCommand(
      second?.command?.command ?? '',
      ...(second?.command?.arguments ?? []),
    );
    assert.equal(qualor.lastExternal(), issueUrl('https://review.qualor.dev', 'p 1', 'i 2'));
  });

  it('selects the range of the issue, the end column being inclusive', async () => {
    const qualor = await api();
    answer(qualor, null, groupsAnswer());
    answer(
      qualor,
      'src/app.ts',
      listed([
        branchIssue({ startLine: 2, startColumn: 5, endLine: 2, endColumn: 10 }),
        branchIssue({ id: 'i2', startLine: 2, startColumn: 5, endLine: 2, endColumn: 5 }),
      ]),
    );
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the group rows');
    await qualor.expandIssues('src/app.ts');
    const rows = qualor.views().issues[0]?.children ?? [];
    const run = async (i: number): Promise<vscode.Selection | undefined> => {
      await vscode.commands.executeCommand(
        rows[i]?.command?.command ?? '',
        ...(rows[i]?.command?.arguments ?? []),
      );
      return vscode.window.activeTextEditor?.selection;
    };
    const wide = await run(0);
    assert.deepEqual(
      [wide?.start.line, wide?.start.character, wide?.end.line, wide?.end.character],
      [1, 4, 1, 10],
    );
    const one = await run(1);
    assert.deepEqual([one?.start.character, one?.end.character], [4, 5]);
  });

  it('opens the page of the issue from the row menu command', async () => {
    const qualor = await api();
    answer(qualor, null, groupsAnswer());
    answer(qualor, 'src/app.ts', listed([branchIssue({ id: 'i 9' })]));
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the group rows');
    await qualor.expandIssues('src/app.ts');
    await vscode.commands.executeCommand(
      COMMANDS.issueOpenInQualor,
      qualor.views().issues[0]?.children?.[0],
    );
    assert.equal(qualor.lastExternal(), issueUrl('https://review.qualor.dev', 'p 1', 'i 9'));
  });

  it('keeps the toggles in the requests, the context keys and the workspace state', async () => {
    const qualor = await api();
    answer(qualor, null, groupsAnswer());
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the group rows');
    await vscode.commands.executeCommand(COMMANDS.issuesNewCodeOnly);
    await waitFor(
      () => branchRequests().some((p) => p.newCodeOnly),
      10_000,
      'the new code request',
    );
    assert.equal(qualor.contextKey('qualor.issues.newCodeOnly'), true);
    await vscode.commands.executeCommand(COMMANDS.issuesGroupBySeverity);
    await waitFor(
      () => branchRequests().some((p) => p.groupBy === 'severity' && p.newCodeOnly),
      10_000,
      'the severity request',
    );
    assert.equal(qualor.contextKey('qualor.issues.groupBy'), 'severity');
    const before = branchRequests().length;
    qualor.reloadIssues();
    await waitFor(() => branchRequests().length > before, 10_000, 'the request after a reload');
    assert.deepEqual(branchRequests().slice(-1)[0], {
      folderUri: workspaceFolder().uri.toString(),
      group: null,
      groupBy: 'severity',
      newCodeOnly: true,
    });
  });

  it('drops an answer for another branch', async () => {
    const qualor = await api();
    answer(
      qualor,
      null,
      groupsAnswer({ branchId: 'b-1', groups: [{ key: 'old.ts', count: 1 }], rest: 0 }),
      1_500,
    );
    await connect({ branch: { id: 'b-1', name: 'one', source: 'branch' } });
    // At least one, not exactly one: a request the previous test's afterEach (the toggle commands)
    // sent late is recorded after this test's mark, and would make an exact count never come true.
    await waitFor(() => branchRequests().length >= 1, 10_000, 'the first request');
    answer(
      qualor,
      null,
      groupsAnswer({ branchId: 'b-2', groups: [{ key: 'new.ts', count: 1 }], rest: 0 }),
    );
    qualor.notifyLsp(
      'stub/binding',
      binding({ branch: { id: 'b-2', name: 'two', source: 'branch' } }),
    );
    await waitFor(() => qualor.views().issues[0]?.label === 'new.ts', 10_000, 'the b-2 rows');
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    assert.deepEqual(
      qualor.views().issues.map((r) => r.label),
      ['new.ts'],
    );
  });

  it('refreshes the list after a triage', async () => {
    const qualor = await api();
    const prompts = new FakePrompts();
    prompts.inputAnswers.push('Reviewed: not reachable from user input');
    qualor.setPrompts(prompts);
    answer(qualor, null, groupsAnswer());
    answer(qualor, 'src/app.ts', listed([branchIssue()]));
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the group rows');
    await qualor.expandIssues('src/app.ts');
    const row = qualor.views().issues[0]?.children?.[0];
    await vscode.commands.executeCommand(COMMANDS.issueMarkFalsePositive, row);
    const wanted = (): ReturnType<typeof records> =>
      records().filter(
        (r) => r.kind === 'request' && (r.method === TRANSITION || r.method === BRANCH_ISSUES),
      );
    const at = wanted().findIndex((r) => r.method === TRANSITION);
    assert.ok(at >= 0, 'a transition was sent');
    await waitFor(
      () =>
        wanted()
          .slice(at + 1)
          .some((r) => (r.params as BranchIssuesParams).group === null),
      10_000,
      'the groups request after the transition',
    );
  });

  it('drops the rows of a crashed LSP and lists the same branch again from the new one', async function () {
    this.timeout(60_000);
    const qualor = await api();
    answer(qualor, null, groupsAnswer());
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the group rows');
    qualor.notifyLsp('stub/crash');
    await waitFor(
      () => records().some((r) => r.kind === 'request' && r.method === 'initialize'),
      20_000,
      'the restarted LSP',
    );
    await waitFor(() => qualor.clientState() === 'running', 20_000, 'the LSP running again');
    // Nothing the dead process listed stays: its rows would triage into NOT_ON_BRANCH.
    await waitFor(() => qualor.views().issues.length === 0, 10_000, 'the old rows dropped');
    const before = branchRequests().length;
    // The new process has none of the stub's answers; it binds the folder as the old one did.
    answer(qualor, null, groupsAnswer());
    answer(qualor, 'src/app.ts', listed([branchIssue()]));
    await connect();
    await waitFor(() => qualor.views().issues.length === 2, 10_000, 'the rows of the new LSP');
    assert.ok(branchRequests().length > before, 'the new LSP was asked');
    const prompts = new FakePrompts();
    prompts.inputAnswers.push('Reviewed: not reachable from user input');
    qualor.setPrompts(prompts);
    await qualor.expandIssues('src/app.ts');
    const row = qualor.views().issues[0]?.children?.[0];
    await vscode.commands.executeCommand(COMMANDS.issueMarkFalsePositive, row);
    assert.ok(records().some((r) => r.kind === 'request' && r.method === TRANSITION));
    assert.deepEqual(prompts.infos, ['Marked as false positive.']);
  });

  it('shows a failure as one row that opens the output', async () => {
    const qualor = await api();
    answer(qualor, null, {
      ok: false,
      status: 0,
      code: null,
      title: 'Cannot reach https://q.example',
    });
    await connect();
    await waitFor(
      () => qualor.views().issues[0]?.label === 'Cannot reach https://q.example',
      10_000,
      'the failure row',
    );
    assert.equal(qualor.views().issues.length, 1);
    assert.equal(qualor.views().issues[0]?.command?.command, COMMANDS.showOutput);
  });

  it('shows the number of open issues as the badge', async () => {
    const qualor = await api();
    answer(qualor, null, groupsAnswer({ total: 7 }));
    await connect();
    await waitFor(() => qualor.issuesBadge()?.value === 7, 10_000, 'the badge');
  });
});
