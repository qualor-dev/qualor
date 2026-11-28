import * as vscode from 'vscode';
import { COMMANDS } from '../constants';
import type { QualorClient } from '../lsp/client';
import {
  AI,
  RULE_DESCRIPTION,
  TRANSITION,
  type AiParams,
  type AiExplainResult,
  type FailureResult,
  type QualorDiagnosticData,
  type RuleDescriptionParams,
  type RuleDescriptionResult,
  type TransitionParams,
  type TransitionResult,
} from '../protocol';
import type { Prompts } from '../ui/prompts';
import { safeHref } from '../webview/markdown';
import type { MarkdownPanels } from '../webview/panel';
import { commentProblem } from './comment';
import { failureMessage } from './failure';

const NOT_ON_SERVER = 'This finding is not on the server yet. Mark it after the next analysis.';

export interface ActionDeps {
  client: Pick<QualorClient, 'request' | 'state'>;
  prompts: () => Prompts;
  panels: Pick<MarkdownPanels, 'show'>;
}

function isDiagnosticData(value: unknown): value is QualorDiagnosticData {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.ruleKey === 'string' && typeof v.folderUri === 'string';
}

export function registerActions(deps: ActionDeps): vscode.Disposable {
  const { client, panels } = deps;

  /** Runs a command's body; a request that failed is reported, never thrown at the caller. */
  const guarded =
    (body: (data: QualorDiagnosticData) => Promise<void>) =>
    async (data: unknown): Promise<void> => {
      if (!isDiagnosticData(data)) return;
      try {
        await body(data);
      } catch (error) {
        deps.prompts().error(failureMessage(client.state(), error));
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

  const transition = (
    status: TransitionParams['status'],
    question: string,
    done: string,
  ): ((data: unknown) => Promise<void>) =>
    guarded(async (data) => {
      const prompts = deps.prompts();
      if (data.issueId === undefined) {
        prompts.info(NOT_ON_SERVER);
        return;
      }
      const comment = await prompts.inputBox({ prompt: question, validate: commentProblem });
      if (comment === undefined) return;
      const params: TransitionParams = {
        folderUri: data.folderUri,
        issueId: data.issueId,
        status,
        comment: comment.trim(),
      };
      const result = await client.request<TransitionResult>(TRANSITION, params);
      if (result.ok) prompts.info(done);
      else prompts.error(result.title);
    });

  const explain = guarded(async (data) => {
    const prompts = deps.prompts();
    if (data.issueId === undefined) {
      prompts.info(NOT_ON_SERVER);
      return;
    }
    const params: AiParams = {
      folderUri: data.folderUri,
      issueId: data.issueId,
      feature: 'explain',
    };
    const source = new vscode.CancellationTokenSource();
    try {
      const result = await prompts.progress(
        `Asking the AI assistant about ${data.ruleKey}…`,
        (signal) => {
          if (signal.aborted) source.cancel();
          else signal.addEventListener('abort', () => source.cancel(), { once: true });
          return client.request<AiExplainResult | FailureResult>(AI, params, source.token);
        },
      );
      if (result === 'cancelled') return;
      if (result.ok) panels.show('explain', `Explanation: ${data.ruleKey}`, result.markdown, null);
      else prompts.error(result.title);
    } finally {
      source.dispose();
    }
  });

  return vscode.Disposable.from(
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
  );
}
