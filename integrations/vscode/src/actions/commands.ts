import { randomUUID } from 'node:crypto';
import path from 'node:path';
import * as vscode from 'vscode';
import { COMMANDS } from '../constants';
import type { QualorClient } from '../lsp/client';
import {
  AI,
  RULE_DESCRIPTION,
  TRANSITION,
  type AiFix,
  type AiFixResult,
  type AiParams,
  type AiExplainResult,
  type FailureResult,
  type QualorDiagnosticData,
  type RuleDescriptionParams,
  type RuleDescriptionResult,
  type TransitionParams,
  type TransitionResult,
} from '../protocol';
import { plainNotice } from '../ui/plain-notice';
import type { Prompts } from '../ui/prompts';
import { safeHref } from '../webview/markdown';
import type { MarkdownPanels } from '../webview/panel';
import { commentProblem } from './comment';
import { failureMessage } from './failure';
import {
  applyLines,
  FIX_SCHEME,
  fixEdit,
  isCodeActionAt,
  locateFix,
  shortExplanation,
} from './fix';

const NOT_ON_SERVER = 'This finding is not on the server yet. Mark it after the next analysis.';
const FIX_NOT_FOUND =
  'The lines this fix replaces are no longer in the file, so it cannot be applied.';
const FIX_CHANGED = 'The file changed while the fix was shown; ask for the fix again.';
const FIX_REFUSED =
  'VS Code could not change this file (it may be read-only); the fix was not applied.';
const APPLY_FIX = 'Apply fix';
const DISCARD_FIX = 'Discard';

export interface ActionDeps {
  client: Pick<QualorClient, 'request' | 'state'>;
  prompts: () => Prompts;
  panels: Pick<MarkdownPanels, 'show'>;
  /** `vscode.workspace.applyEdit`; the integration tests make it refuse. */
  applyEdit: (edit: vscode.WorkspaceEdit) => Thenable<boolean>;
}

function isDiagnosticData(value: unknown): value is QualorDiagnosticData {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.ruleKey === 'string' && typeof v.folderUri === 'string';
}

/** The document's lines, without line breaks. */
function linesOf(document: vscode.TextDocument): string[] {
  return Array.from({ length: document.lineCount }, (_, i) => document.lineAt(i).text);
}

function eolOf(document: vscode.TextDocument): '\n' | '\r\n' {
  return document.eol === vscode.EndOfLine.CRLF ? '\r\n' : '\n';
}

/** Closes the diff tabs that show `preview` on the right. */
async function closeDiff(preview: vscode.Uri): Promise<void> {
  const key = preview.toString();
  const tabs = vscode.window.tabGroups.all
    .flatMap((group) => group.tabs)
    .filter(
      (tab) =>
        tab.input instanceof vscode.TabInputTextDiff && tab.input.modified.toString() === key,
    );
  if (tabs.length > 0) await vscode.window.tabGroups.close(tabs);
}

export function registerActions(deps: ActionDeps): vscode.Disposable {
  const { client, panels } = deps;
  /** The fixed texts the diffs show, by preview URI; each lives as long as its review. */
  const previews = new Map<string, string>();

  /**
   * Runs a command's body and resolves to its result (undefined when it did not run); a request
   * that failed is reported, never thrown at the caller.
   */
  const guarded =
    <T>(body: (data: QualorDiagnosticData, ...rest: unknown[]) => Promise<T>) =>
    async (data: unknown, ...rest: unknown[]): Promise<T | undefined> => {
      if (!isDiagnosticData(data)) return undefined;
      try {
        return await body(data, ...rest);
      } catch (error) {
        deps.prompts().error(failureMessage(client.state(), error));
        return undefined;
      }
    };

  /** Asks qualor/ai under a cancellable progress notification; cancelling sends $/cancelRequest. */
  const askAi = async <R>(
    prompts: Prompts,
    title: string,
    params: AiParams,
  ): Promise<R | FailureResult | 'cancelled'> => {
    const source = new vscode.CancellationTokenSource();
    try {
      return await prompts.progress(title, (signal) => {
        if (signal.aborted) source.cancel();
        else signal.addEventListener('abort', () => source.cancel(), { once: true });
        return client.request<R | FailureResult>(AI, params, source.token);
      });
    } finally {
      source.dispose();
    }
  };

  const showRule = guarded(async (data) => {
    const prompts = deps.prompts();
    const params: RuleDescriptionParams = { folderUri: data.folderUri, ruleKey: data.ruleKey };
    const rule = await client.request<RuleDescriptionResult>(RULE_DESCRIPTION, params);
    const helpUri = rule.helpUri === null ? null : safeHref(rule.helpUri);
    if (rule.markdown !== null) {
      panels.show('rule', rule.title, rule.markdown, helpUri);
    } else if (helpUri !== null) {
      await prompts.openExternal(helpUri);
    } else {
      prompts.info(`No description for ${data.ruleKey}.`);
    }
  });

  /** Resolves to whether the issue changed: false when cancelled or refused (the Issues view reloads on true). */
  const transition = (
    status: TransitionParams['status'],
    question: string,
    done: string,
  ): ((data: unknown) => Promise<boolean | undefined>) =>
    guarded(async (data) => {
      const prompts = deps.prompts();
      if (data.issueId === undefined) {
        prompts.info(NOT_ON_SERVER);
        return false;
      }
      const comment = await prompts.inputBox({ prompt: question, validate: commentProblem });
      if (comment === undefined) return false;
      const params: TransitionParams = {
        folderUri: data.folderUri,
        issueId: data.issueId,
        status,
        comment: comment.trim(),
      };
      const result = await client.request<TransitionResult>(TRANSITION, params);
      if (result.ok) prompts.info(done);
      else prompts.error(result.title);
      return result.ok;
    });

  const explain = guarded(async (data) => {
    const prompts = deps.prompts();
    if (data.issueId === undefined) {
      prompts.info(NOT_ON_SERVER);
      return;
    }
    const result = await askAi<AiExplainResult>(
      prompts,
      `Asking the AI assistant about ${data.ruleKey}…`,
      { folderUri: data.folderUri, issueId: data.issueId, feature: 'explain' },
    );
    if (result === 'cancelled') return;
    if (result.ok) panels.show('explain', `Explanation: ${data.ruleKey}`, result.markdown, null);
    else prompts.error(result.title);
  });

  /**
   * Replaces the fix's lines when they are still where the diff found them; otherwise refuses.
   * The edit is unsaved, with the editor's own undo.
   */
  const applyFix = async (
    prompts: Prompts,
    uri: vscode.Uri,
    start: number,
    fix: AiFix,
  ): Promise<void> => {
    const document = await vscode.workspace.openTextDocument(uri);
    const lines = linesOf(document);
    if (locateFix(lines, fix.original, start) !== start) {
      prompts.error(FIX_CHANGED);
      return;
    }
    const edit = fixEdit(lines, start, fix.original.length, fix.replacement, eolOf(document));
    const workspaceEdit = new vscode.WorkspaceEdit();
    workspaceEdit.replace(
      document.uri,
      new vscode.Range(edit.start.line, edit.start.character, edit.end.line, edit.end.character),
      edit.text,
    );
    // A read-only file, or an edit made for an older version of the document.
    if (!(await deps.applyEdit(workspaceEdit))) prompts.error(FIX_REFUSED);
  };

  const suggestFix = guarded(async (data, second) => {
    if (!isCodeActionAt(second)) return;
    const prompts = deps.prompts();
    if (data.issueId === undefined) {
      prompts.info(NOT_ON_SERVER);
      return;
    }
    let uri: vscode.Uri;
    try {
      uri = vscode.Uri.parse(second.uri, true);
    } catch {
      return;
    }
    // The rule key and the explanation reach notifications, which render links.
    const rule = plainNotice(data.ruleKey);
    const document = await vscode.workspace.openTextDocument(uri);
    const result = await askAi<AiFixResult>(
      prompts,
      `Asking the AI assistant for a fix for ${rule}…`,
      { folderUri: data.folderUri, issueId: data.issueId, feature: 'fix' },
    );
    if (result === 'cancelled') return;
    if (!result.ok) {
      prompts.error(plainNotice(result.title));
      return;
    }
    const fix = result.fix;
    if (fix === null) {
      prompts.info(
        `The AI assistant suggests no change for ${rule}: ${plainNotice(result.explanation)}`,
      );
      return;
    }
    const start = locateFix(linesOf(document), fix.original, second.line);
    if (start === null) {
      prompts.error(FIX_NOT_FOUND);
      return;
    }
    const fileName = path.posix.basename(document.uri.path);
    const preview = vscode.Uri.from({
      scheme: FIX_SCHEME,
      path: `/${fileName}`,
      query: randomUUID(),
    });
    previews.set(
      preview.toString(),
      applyLines(document.getText(), start, fix.original.length, fix.replacement, eolOf(document)),
    );
    try {
      await vscode.commands.executeCommand(
        'vscode.diff',
        document.uri,
        preview,
        `${fileName}: AI fix for ${rule}`,
      );
      const answer = await prompts.choose(
        `AI fix for ${rule}: ${shortExplanation(plainNotice(result.explanation))}`,
        [APPLY_FIX, DISCARD_FIX],
      );
      if (answer === APPLY_FIX) await applyFix(prompts, document.uri, start, fix);
    } finally {
      try {
        await closeDiff(preview);
      } finally {
        previews.delete(preview.toString());
      }
    }
  });

  return vscode.Disposable.from(
    vscode.workspace.registerTextDocumentContentProvider(FIX_SCHEME, {
      provideTextDocumentContent: (uri) => previews.get(uri.toString()) ?? '',
    }),
    vscode.commands.registerCommand(COMMANDS.showRule, showRule),
    vscode.commands.registerCommand(
      COMMANDS.markFalsePositive,
      transition('false_positive', 'Why is this a false positive?', 'Marked as false positive.'),
    ),
    vscode.commands.registerCommand(
      COMMANDS.markWontFix,
      transition('wont_fix', 'Why will this not be fixed?', "Marked as won't fix."),
    ),
    vscode.commands.registerCommand(COMMANDS.explain, explain),
    vscode.commands.registerCommand(COMMANDS.suggestFix, suggestFix),
  );
}
