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
    // The command resolves to whether the issue changed: the Issues view reloads on true.
    assert.equal(await vscode.commands.executeCommand(COMMANDS.markFalsePositive, data()), true);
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
    assert.equal(await vscode.commands.executeCommand(COMMANDS.markFalsePositive, data()), false);
    assert.ok(!records().some((r) => r.method === TRANSITION));
    assert.deepEqual(prompts.infos, []);
  });

  it("shows the server's title when a transition fails", async () => {
    prompts.inputAnswers.push('because');
    assert.equal(
      await vscode.commands.executeCommand(COMMANDS.markFalsePositive, data({ issueId: 'i403' })),
      false,
    );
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

  describe('AI fixes', () => {
    // What the stub answers (test/stub-lsp/server.ts): a fix of line 2 of app.py.
    const LINE_2 = '    return "Hello, " + name';
    const REPLACEMENT = ['    greeting = f"Hello, {name}"', '    return greeting'];
    const EXPLANATION = 'Build the greeting with an f-string.';
    const CHANGED = 'The file changed while the fix was shown; ask for the fix again.';

    let appText = '';
    let previewsOpened: vscode.Uri[] = [];
    let watching: vscode.Disposable | undefined;

    const appUri = (): vscode.Uri => vscode.Uri.joinPath(workspaceFolder().uri, 'app.py');
    const at = (uri = appUri()): { uri: string; line: number } => ({
      uri: uri.toString(),
      line: 1,
    });
    const appDocument = (): Thenable<vscode.TextDocument> =>
      vscode.workspace.openTextDocument(appUri());

    /** The open tabs that show a fix preview. */
    function previewTabs(): vscode.Tab[] {
      return vscode.window.tabGroups.all
        .flatMap((group) => group.tabs)
        .filter(
          (tab) =>
            tab.input instanceof vscode.TabInputTextDiff &&
            tab.input.modified.scheme === 'qualor-fix',
        );
    }

    beforeEach(async () => {
      appText = (await appDocument()).getText();
      previewsOpened = [];
      watching = vscode.workspace.onDidOpenTextDocument((doc) => {
        if (doc.uri.scheme === 'qualor-fix') previewsOpened.push(doc.uri);
      });
    });

    afterEach(async () => {
      watching?.dispose();
      // app.py goes back to what is on disk, for the tests that follow.
      const doc = await appDocument();
      if (doc.getText() !== appText) {
        const edit = new vscode.WorkspaceEdit();
        edit.replace(doc.uri, doc.validateRange(new vscode.Range(0, 0, doc.lineCount, 0)), appText);
        assert.ok(await vscode.workspace.applyEdit(edit));
      }
      if (doc.isDirty) assert.ok(await doc.save());
    });

    it('applies an AI fix after the review', async () => {
      const eol = appText.includes('\r\n') ? '\r\n' : '\n';
      let shown: unknown = null;
      prompts.onChoose = async () => {
        const input = previewTabs()[0]?.input;
        assert.ok(input instanceof vscode.TabInputTextDiff, 'no diff tab while the fix is shown');
        shown = {
          label: previewTabs()[0]?.label,
          original: input.original.toString(),
          preview: (await vscode.workspace.openTextDocument(input.modified)).getText(),
        };
      };
      prompts.chooseAnswers.push('Apply fix');
      await vscode.commands.executeCommand(COMMANDS.suggestFix, data(), at());

      assert.deepEqual(prompts.progressTitles, [
        'Asking the AI assistant for a fix for ruff:S101…',
      ]);
      assert.deepEqual(last(records(), 'request', AI).params, {
        folderUri: workspaceFolder().uri.toString(),
        issueId: 'i1',
        feature: 'fix',
      });
      assert.deepEqual(prompts.callsOf('choose'), [
        [`AI fix for ruff:S101: ${EXPLANATION}`, ['Apply fix', 'Discard']],
      ]);
      assert.deepEqual(shown, {
        label: 'app.py: AI fix for ruff:S101',
        original: appUri().toString(),
        preview: appText.replace(LINE_2, REPLACEMENT.join(eol)),
      });
      const doc = await appDocument();
      assert.equal(doc.getText(), appText.replace(LINE_2, REPLACEMENT.join(eol)));
      assert.deepEqual(
        [1, 2].map((line) => doc.lineAt(line).text),
        REPLACEMENT,
      );
      assert.deepEqual(prompts.errors, []);
      assert.deepEqual(previewTabs(), [], 'the diff tab is left open');
    });

    it('refuses to apply after the lines changed', async () => {
      const edited = '    return "Hi, " + name';
      prompts.onChoose = async () => {
        const edit = new vscode.WorkspaceEdit();
        edit.replace(appUri(), new vscode.Range(1, 0, 1, LINE_2.length), edited);
        assert.ok(await vscode.workspace.applyEdit(edit));
      };
      prompts.chooseAnswers.push('Apply fix');
      await vscode.commands.executeCommand(COMMANDS.suggestFix, data(), at());

      assert.equal(prompts.callsOf('choose').length, 1);
      assert.equal((await appDocument()).getText(), appText.replace(LINE_2, edited));
      assert.deepEqual(prompts.errors, [CHANGED]);
      assert.deepEqual(previewTabs(), [], 'the diff tab is left open');
    });

    it('leaves the file as it is when the fix is discarded', async () => {
      prompts.chooseAnswers.push('Discard');
      await vscode.commands.executeCommand(COMMANDS.suggestFix, data(), at());

      assert.equal(prompts.callsOf('choose').length, 1);
      assert.equal(previewsOpened.length, 1);
      const doc = await appDocument();
      assert.equal(doc.getText(), appText);
      assert.equal(doc.isDirty, false);
      assert.deepEqual(prompts.errors, []);
      assert.deepEqual(previewTabs(), [], 'the diff tab is left open');
    });

    it('shows no-change explanations', async () => {
      await vscode.commands.executeCommand(COMMANDS.suggestFix, data({ issueId: 'i-nofix' }), at());

      assert.deepEqual(prompts.infos, [
        'The AI assistant suggests no change for ruff:S101: The concatenation is already clear.',
      ]);
      assert.deepEqual(prompts.callsOf('choose'), []);
      assert.deepEqual(previewsOpened, [], 'a diff was shown');
      assert.equal((await appDocument()).getText(), appText);
    });

    it('says so when the lines the fix replaces are not in the file', async () => {
      const other = vscode.Uri.joinPath(workspaceFolder().uri, 'qualor.yml');
      await vscode.commands.executeCommand(COMMANDS.suggestFix, data(), at(other));

      assert.deepEqual(prompts.errors, [
        'The lines this fix replaces are no longer in the file, so it cannot be applied.',
      ]);
      assert.deepEqual(prompts.callsOf('choose'), []);
      assert.deepEqual(previewsOpened, [], 'a diff was shown');
    });

    it('shows the explanation and the rule key without links in the notifications', async () => {
      prompts.chooseAnswers.push('Discard');
      await vscode.commands.executeCommand(
        COMMANDS.suggestFix,
        data({ issueId: 'i-link', ruleKey: 'x:[r](command:y)' }),
        at(),
      );

      assert.deepEqual(prompts.progressTitles, [
        'Asking the AI assistant for a fix for x:[r] (command :y)…',
      ]);
      assert.deepEqual(prompts.callsOf('choose'), [
        [
          'AI fix for x:[r] (command :y): Click [Apply] (command :workbench.action.reloadWindow) now.',
          ['Apply fix', 'Discard'],
        ],
      ]);
      assert.equal((await appDocument()).getText(), appText);
    });

    it('says so when VS Code refuses the edit', async () => {
      const qualor = await api();
      qualor.stubApplyEdit(false);
      try {
        prompts.chooseAnswers.push('Apply fix');
        await vscode.commands.executeCommand(COMMANDS.suggestFix, data(), at());
      } finally {
        qualor.stubApplyEdit(null);
      }

      assert.equal(prompts.callsOf('choose').length, 1);
      assert.deepEqual(prompts.errors, [
        'VS Code could not change this file (it may be read-only); the fix was not applied.',
      ]);
      assert.equal((await appDocument()).getText(), appText);
      assert.deepEqual(previewTabs(), [], 'the diff tab is left open');
    });

    it('says a local-only finding has no fix from the server yet', async () => {
      await vscode.commands.executeCommand(
        COMMANDS.suggestFix,
        data({ issueId: undefined, origin: 'local' }),
        at(),
      );

      assert.deepEqual(prompts.infos, [
        'This finding is not on the server yet. Mark it after the next analysis.',
      ]);
      assert.deepEqual(prompts.progressTitles, []);
      assert.ok(!records().some((r) => r.method === AI));
    });

    it('ignores a call without the document and line', async () => {
      for (const second of [undefined, { uri: appUri().toString() }, { uri: 1, line: 1 }]) {
        await vscode.commands.executeCommand(COMMANDS.suggestFix, data(), second);
      }
      await vscode.commands.executeCommand(COMMANDS.suggestFix, { ruleKey: 'x' }, at());
      assert.ok(!records().some((r) => r.method === AI));
      assert.deepEqual(prompts.progressTitles, []);
      assert.deepEqual([...prompts.infos, ...prompts.errors], []);
    });
  });
});
