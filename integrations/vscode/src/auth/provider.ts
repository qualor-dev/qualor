import * as vscode from 'vscode';
import { accountSession, hasScopes, sessionChange, type AccountSession } from './accounts';
import type { SessionStore, StoredSession } from './session-store';

export interface AuthProviderDeps {
  sessions: SessionStore;
  /**
   * qualor.signIn's flow, which chooses the server and confirms one the workspace names: no caller
   * can hand it a server. Null when the user cancelled or it failed (already reported).
   */
  signIn: () => Promise<StoredSession | null>;
  signOut: (serverUrl: string) => Promise<void>;
}

/**
 * The Accounts menu entries: one session per signed-in server. The sessions live in
 * SessionStore; this only reports them, and `fire` tells VS Code when one changes.
 *
 * No session it returns carries a token (AccountSession's accessToken is ''): VS Code passes a
 * provider's sessions to any extension the user lets use the account, and in 0.18 the token goes
 * to the LSP alone, through qualor/setToken.
 */
export class QualorAuthProvider implements vscode.AuthenticationProvider, vscode.Disposable {
  private readonly emitter =
    new vscode.EventEmitter<vscode.AuthenticationProviderAuthenticationSessionsChangeEvent>();
  readonly onDidChangeSessions = this.emitter.event;
  /** What VS Code was last told of, per server. */
  private readonly known = new Map<string, AccountSession>();
  /** fire() runs one at a time, so two changes of one server are reported in order. */
  private firing: Promise<void> = Promise.resolve();

  constructor(private readonly deps: AuthProviderDeps) {}

  async getSessions(scopes?: readonly string[]): Promise<AccountSession[]> {
    const all = (await this.deps.sessions.list()).map(accountSession);
    for (const session of all) this.known.set(session.id, session);
    return all.filter((session) => hasScopes(session, scopes));
  }

  /** The Accounts menu's "Sign in", or an extension's request: qualor.signIn picks the server. */
  async createSession(): Promise<AccountSession> {
    const stored = await this.deps.signIn();
    if (stored === null) throw new Error('Sign-in did not finish.');
    return accountSession(stored);
  }

  async removeSession(sessionId: string): Promise<void> {
    await this.deps.signOut(sessionId);
  }

  /** Called on SessionStore.onDidChange: reports the server's session as added, removed or changed. */
  fire(serverUrl: string): Promise<void> {
    const run = this.firing.then(async () => {
      const stored = await this.deps.sessions.read(serverUrl);
      const after = stored === null ? undefined : accountSession(stored);
      const change = sessionChange(this.known.get(serverUrl), after);
      if (after === undefined) this.known.delete(serverUrl);
      else this.known.set(serverUrl, after);
      if (change !== null) this.emitter.fire(change);
    });
    this.firing = run.catch(() => undefined);
    return run;
  }

  dispose(): void {
    this.emitter.dispose();
  }
}
