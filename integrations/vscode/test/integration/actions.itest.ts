/// <reference types="mocha" />
import assert from 'node:assert/strict';
import * as vscode from 'vscode';
import { COMMANDS } from '../../src/constants';
import { AI, RULE_DESCRIPTION, TRANSITION, type QualorDiagnosticData } from '../../src/protocol';
import { FakePrompts } from '../helpers/fake-prompts';
import { allRecords, api, isolateTests, last, records, waitFor, workspaceFolder } from './support';

function data(over: Partial<QualorDiagnosticData> = {}): QualorDiagnosticData {
  return {
    ruleKey: 'ruff:S101',
    engine: 'ruff',
    origin: 'both',
    issueId: 'i1',
    folderUri: workspaceFolder().uri.toString(),
    ...over,
  };
}

/** A FakePrompts whose progress cancels once the stub has received the qualor/ai request. */
class CancelAfterSent extends FakePrompts {
  override async progress<T>(
    title: string,
    task: (signal: AbortSignal) => Promise<T>,
  ): Promise<T | 'cancelled'> {
    this.progressTitles.push(title);
    const controller = new AbortController();
    const running = task(controller.signal);
    const seen = allRecords().length;
    await waitFor(
      () =>
        allRecords()
          .slice(seen)
          .some((r) => r.kind === 'request' && r.method === AI),
      10_000,
      'the qualor/ai request',
    );
    controller.abort();
    await running.catch(() => undefined);
    return 'cancelled';
  }
}

describe('rule descriptions, transitions and explanations', () => {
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

  it('shows the rule description in a webview without scripts', async () => {
    await vscode.commands.executeCommand(COMMANDS.showRule, data());
    const html = (await api()).lastPanelHtml('rule');
    assert.ok(html !== null, 'the rule panel was not shown');
    assert.ok(html.includes(`default-src 'none'`), 'no strict policy');
    assert.ok(html.includes('&lt;script&gt;'), 'the script text is not shown as text');
    assert.ok(!/<script/i.test(html), 'the page holds a script');
    assert.ok(!html.includes('javascript:'), 'a javascript: link survived');
    assert.ok(html.includes('href="https://docs.astral.sh/ruff/rules/assert/"'));
    assert.deepEqual(last(records(), 'request', RULE_DESCRIPTION).params, {
      folderUri: workspaceFolder().uri.toString(),
      ruleKey: 'ruff:S101',
    });
  });

  it("opens the rule's page when the server has no description", async () => {
    await vscode.commands.executeCommand(COMMANDS.showRule, data({ ruleKey: 'custom:R1' }));
    assert.deepEqual(prompts.opened, ['https://rules.example.com/custom/R1']);
  });

  it('says so when the server has neither a description nor a page', async () => {
    await vscode.commands.executeCommand(COMMANDS.showRule, data({ ruleKey: 'unknown:X' }));
    assert.deepEqual(prompts.infos, ['No description for unknown:X.']);
    assert.deepEqual(prompts.opened, []);
  });

  it('marks an issue false positive with the comment', async () => {
    prompts.inputAnswers.push('  not reachable  ');
    await vscode.commands.executeCommand(COMMANDS.markFalsePositive, data());
    assert.deepEqual(last(records(), 'request', TRANSITION).params, {
      folderUri: workspaceFolder().uri.toString(),
      issueId: 'i1',
      status: 'false_positive',
      comment: 'not reachable',
    });
    assert.deepEqual(prompts.infos, ['Marked as false positive.']);
    const input = prompts.callsOf('inputBox')[0]?.[0] as {
      prompt: string;
      validate: (v: string) => string | null;
    };
    assert.equal(input.prompt, 'Why is this a false positive?');
    assert.equal(input.validate(' '), 'A comment is required.');
  });

  it("marks an issue won't fix with the comment", async () => {
    prompts.inputAnswers.push('later');
    await vscode.commands.executeCommand(COMMANDS.markWontFix, data());
    assert.equal(
      (last(records(), 'request', TRANSITION).params as { status: string }).status,
      'wont_fix',
    );
    assert.deepEqual(prompts.infos, ["Marked as won't fix."]);
    assert.equal(
      (prompts.callsOf('inputBox')[0]?.[0] as { prompt: string }).prompt,
      'Why will this not be fixed?',
    );
  });

  it('sends nothing when the comment box is dismissed', async () => {
    prompts.inputAnswers.push(undefined);
    await vscode.commands.executeCommand(COMMANDS.markFalsePositive, data());
    assert.ok(!records().some((r) => r.method === TRANSITION));
    assert.deepEqual(prompts.infos, []);
  });

  it("shows the server's title when a transition fails", async () => {
    prompts.inputAnswers.push('because');
    await vscode.commands.executeCommand(COMMANDS.markFalsePositive, data({ issueId: 'i403' }));
    assert.deepEqual(prompts.errors, ['You may not change this issue.']);
    assert.deepEqual(prompts.infos, []);
  });

  it('says a local-only finding cannot be marked yet', async () => {
    await vscode.commands.executeCommand(
      COMMANDS.markFalsePositive,
      data({ issueId: undefined, origin: 'local' }),
    );
    assert.deepEqual(prompts.infos, [
      'This finding is not on the server yet. Mark it after the next analysis.',
    ]);
    assert.equal(prompts.callsOf('inputBox').length, 0);
    assert.ok(!records().some((r) => r.method === TRANSITION));
  });

  it('shows an explanation in a panel', async () => {
    await vscode.commands.executeCommand(COMMANDS.explain, data());
    assert.deepEqual(prompts.progressTitles, ['Asking the AI assistant about ruff:S101…']);
    const html = (await api()).lastPanelHtml('explain');
    assert.ok(html !== null && html.includes('<code>python -O</code>'));
    assert.deepEqual(prompts.errors, []);
    assert.deepEqual(last(records(), 'request', AI).params, {
      folderUri: workspaceFolder().uri.toString(),
      issueId: 'i1',
      feature: 'explain',
    });
  });

  it('cancels the request when the progress is cancelled', async () => {
    const cancelling = new CancelAfterSent();
    (await api()).setPrompts(cancelling);
    const before = (await api()).lastPanelHtml('explain');
    await vscode.commands.executeCommand(COMMANDS.explain, data());
    await waitFor(
      () => records().some((r) => r.kind === 'notification' && r.method === '$/cancelRequest'),
      10_000,
      '$/cancelRequest',
    );
    const request = last(records(), 'request', AI);
    assert.ok(request.id !== undefined);
    assert.deepEqual(last(records(), 'notification', '$/cancelRequest').params, {
      id: request.id,
    });
    await waitFor(() => records().some((r) => r.kind === 'cancelled'), 10_000, 'the stub cancel');
    assert.deepEqual(cancelling.errors, []);
    assert.equal((await api()).lastPanelHtml('explain'), before);
  });
});
