import * as vscode from 'vscode';
import { Throttle } from './throttle';

export const FOCUS_GAP_MS = 30_000;
export const INTERVAL_MS = 600_000;

/** The part of the built-in vscode.git extension's API (version 1) that the branch trigger uses. */
interface GitRepository {
  state: { HEAD?: { name?: string }; onDidChange: vscode.Event<void> };
}
interface GitApi {
  repositories: GitRepository[];
  onDidOpenRepository: vscode.Event<GitRepository>;
}
interface GitExtension {
  getAPI(version: 1): GitApi;
}

/** E9: window focus (at most every 30 s), a local branch change, and every 10 minutes. */
export function refreshTriggers(
  onRefresh: () => void,
  log: (message: string, error: unknown) => void = () => undefined,
  onInterval: () => void = () => undefined,
): vscode.Disposable {
  const subscriptions: vscode.Disposable[] = [];
  let disposed = false;
  const throttle = new Throttle(Date.now, FOCUS_GAP_MS);

  subscriptions.push(
    vscode.window.onDidChangeWindowState((state) => {
      if (state.focused && throttle.allow()) onRefresh();
    }),
  );
  const timer = setInterval(() => {
    onRefresh();
    onInterval();
  }, INTERVAL_MS);
  subscriptions.push({ dispose: () => clearInterval(timer) });

  const watch = (repo: GitRepository): void => {
    let head = repo.state.HEAD?.name;
    subscriptions.push(
      repo.state.onDidChange(() => {
        const next = repo.state.HEAD?.name;
        if (next === head) return;
        head = next;
        onRefresh();
      }),
    );
  };
  const attach = async (): Promise<void> => {
    const git = vscode.extensions.getExtension<GitExtension>('vscode.git');
    if (git === undefined) return;
    const exports = await git.activate();
    if (disposed) return;
    const api = exports.getAPI(1);
    api.repositories.forEach(watch);
    subscriptions.push(api.onDidOpenRepository(watch));
  };
  // No git extension: no branch trigger, no error. A git extension that fails to attach is logged.
  attach().catch((error: unknown) => {
    log('The branch-change trigger could not attach to the git extension.', error);
  });

  return {
    dispose: () => {
      disposed = true;
      for (const s of subscriptions.splice(0)) s.dispose();
    },
  };
}
