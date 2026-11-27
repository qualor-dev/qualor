import type * as vscode from 'vscode';
import type { SessionStore } from './auth/session-store';
import { STATE_KEYS } from './constants';
import type { QualorClient } from './lsp/client';
import type { RedactingChannel } from './lsp/output';
import type { Prompts } from './ui/prompts';

/** What `activate` returns in ExtensionMode.Test, for the integration tests only. */
export interface QualorTestApi {
  setPrompts(p: Prompts): void;
  /** Sessions, confirmations and project memory removed; the LSP running with a fresh restart budget. */
  reset(): Promise<void>;
  /** Drives the stub LSP: stub/crash, stub/binding, stub/selectProject, stub/tokenExpired. */
  notifyLsp(method: string, params?: unknown): void;
  clientState(): ReturnType<QualorClient['state']>;
  traceText(): string;
}

export interface TestApiDeps {
  client: QualorClient;
  output: RedactingChannel;
  globalState: vscode.Memento;
  sessions: SessionStore;
  setPrompts: (p: Prompts) => void;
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
      for (const key of deps.globalState.keys()) {
        if (key.startsWith(projectPrefix)) await deps.globalState.update(key, undefined);
      }
      deps.client.resetRestartBudget();
      if (deps.client.state() === 'stopped') await deps.client.restart();
    },
    notifyLsp: (method, params) => {
      deps.client.notify(method, params ?? {});
    },
    clientState: () => deps.client.state(),
    traceText: () => deps.output.text(),
  };
}
