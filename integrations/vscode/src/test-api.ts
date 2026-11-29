import type * as vscode from 'vscode';
import type { AccountSession } from './auth/accounts';
import type { SessionStore } from './auth/session-store';
import { STATE_KEYS } from './constants';
import type { QualorClient } from './lsp/client';
import type { RedactingChannel } from './lsp/output';
import type { Prompts } from './ui/prompts';
import type { Row } from './views/rows';
import type { StatusView } from './ui/status';

/** What `activate` returns in ExtensionMode.Test, for the integration tests only. */
export interface QualorTestApi {
  setPrompts(p: Prompts): void;
  /** Sessions, confirmations and project memory removed; the LSP running with a fresh restart budget. */
  reset(): Promise<void>;
  /** Drives the stub LSP: stub/crash, stub/binding, stub/selectProject, stub/tokenExpired. */
  notifyLsp(method: string, params?: unknown): void;
  clientState(): ReturnType<QualorClient['state']>;
  traceText(): string;
  /** Plays the browser's callback: the URI handler gets `uri`, parsed as VS Code parses it. */
  handleUri(uri: string): void;
  /** What the Accounts menu lists, as the auth provider reports it; tokens left out. */
  accounts(): Promise<Array<{ id: string; label: string; scopes: readonly string[] }>>;
  /** The Accounts menu's "Sign in" (the auth provider's createSession): the new entry's id. */
  createSession(): Promise<string>;
  /** What the status bar item shows now. */
  status(): StatusView;
  /** The rows and welcome texts of the views. */
  views(): ViewsState;
  /** The Issues view's badge (the number of open issues), or undefined. */
  issuesBadge(): { value: number; tooltip: string } | undefined;
  /** Loads the issues of a group of the Issues view, as expanding it does. */
  expandIssues(group: string): Promise<void>;
  /** Reads the Issues view's toggles from the workspace state again, as a new window does. */
  reloadIssues(): void;
  /** The last value the extension gave a context key it owns. */
  contextKey(key: string): unknown;
  /** The last URL the extension opened in the browser (opening is stubbed in test mode). */
  lastExternal(): string | null;
  /** The last search the extension put into the settings editor. */
  lastSettingsQuery(): string | null;
  /** The HTML last set in the rule or explanation panel, or null. */
  lastPanelHtml(kind: 'rule' | 'explain'): string | null;
  /** Makes the AI fix's workspace.applyEdit answer `answer` without editing; null restores VS Code's. */
  stubApplyEdit(answer: boolean | null): void;
}

export interface ViewsState {
  connection: Row[];
  localChecks: Row[];
  issues: Row[];
  welcome: { connection: string | null; issues: string | null };
}

type StateStore = Pick<vscode.Memento, 'keys' | 'update'>;

export interface TestApiDeps {
  client: Pick<QualorClient, 'state' | 'restart' | 'resetRestartBudget' | 'notify'>;
  output: Pick<RedactingChannel, 'text'>;
  /** Server confirmations live here. */
  globalState: StateStore;
  /** Project choices live here, per folder (E7). */
  workspaceState: StateStore;
  sessions: SessionStore;
  setPrompts: (p: Prompts) => void;
  handleUri: (uri: string) => void;
  /** The auth provider's getSessions(). */
  accounts: () => Promise<readonly AccountSession[]>;
  /** The auth provider's createSession(). */
  createSession: () => Promise<AccountSession>;
  /** The status bar's current view. */
  status: () => StatusView;
  views: () => ViewsState;
  issuesBadge: () => { value: number; tooltip: string } | undefined;
  expandIssues: (group: string) => Promise<void>;
  reloadIssues: () => void;
  contextKey: (key: string) => unknown;
  lastExternal: () => string | null;
  lastSettingsQuery: () => string | null;
  /** The HTML last set per panel kind. */
  lastPanelHtml: (kind: 'rule' | 'explain') => string | null;
  /** Replaces the AI fix's applyEdit with one that answers `answer`; null restores VS Code's. */
  stubApplyEdit: (answer: boolean | null) => void;
  /** Drops what the picker and the status bar keep in memory (candidates, bindings). */
  resetUi: () => void;
}

export function createTestApi(deps: TestApiDeps): QualorTestApi {
  return {
    setPrompts: (p) => {
      deps.setPrompts(p);
    },
    reset: async () => {
      for (const session of await deps.sessions.list()) {
        await deps.sessions.remove(session.serverUrl);
      }
      await deps.globalState.update(STATE_KEYS.confirmedServers, undefined);
      const projectPrefix = STATE_KEYS.project('');
      const dismissedPrefix = STATE_KEYS.dismissed('');
      for (const key of deps.workspaceState.keys()) {
        if (key.startsWith(projectPrefix) || key.startsWith(dismissedPrefix))
          await deps.workspaceState.update(key, undefined);
      }
      deps.resetUi();
      deps.client.resetRestartBudget();
      if (deps.client.state() === 'stopped') await deps.client.restart();
    },
    notifyLsp: (method, params) => {
      deps.client.notify(method, params ?? {});
    },
    clientState: () => deps.client.state(),
    traceText: () => deps.output.text(),
    handleUri: (uri) => {
      deps.handleUri(uri);
    },
    status: () => deps.status(),
    views: () => deps.views(),
    issuesBadge: () => deps.issuesBadge(),
    expandIssues: (group) => deps.expandIssues(group),
    reloadIssues: () => {
      deps.reloadIssues();
    },
    contextKey: (key) => deps.contextKey(key),
    lastExternal: () => deps.lastExternal(),
    lastSettingsQuery: () => deps.lastSettingsQuery(),
    lastPanelHtml: (kind) => deps.lastPanelHtml(kind),
    stubApplyEdit: (answer) => {
      deps.stubApplyEdit(answer);
    },
    accounts: async () =>
      (await deps.accounts()).map((s) => ({ id: s.id, label: s.account.label, scopes: s.scopes })),
    createSession: async () => (await deps.createSession()).id,
  };
}
