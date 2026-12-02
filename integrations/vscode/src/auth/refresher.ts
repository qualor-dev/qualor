import type { SessionStore, StoredSession } from './session-store';
import type { TokenResult } from './token-endpoint';

export const REFRESH_MARGIN_MS = 300_000;

export interface RefresherDeps {
  sessions: SessionStore;
  now: () => number;
  /** `refreshTokens` bound to the server's HttpFn. */
  refresh: (s: StoredSession) => Promise<TokenResult>;
  onSignedOut: (serverUrl: string, message: string) => void;
  log: (line: string) => void;
}

export interface CurrentOptions {
  /** The access token the server just answered 401 to. */
  rejected?: string;
  /** Refresh when less than this is left (default REFRESH_MARGIN_MS); the pusher's timer widens it. */
  margin?: number;
}

/**
 * Keeps one access token fresh. Single-flight per server within this window. Windows share the
 * store but no lock: a refreshed pair is written only while the store still holds the token it
 * refreshed from, and the server's refresh grace keeps the other window's pair valid.
 */
export class TokenRefresher {
  private readonly inFlight = new Map<string, Promise<StoredSession | null>>();

  constructor(private readonly deps: RefresherDeps) {}

  current(serverUrl: string, opts: CurrentOptions = {}): Promise<StoredSession | null> {
    return this.join(serverUrl, opts, true);
  }

  private join(
    serverUrl: string,
    opts: CurrentOptions,
    mayRerun: boolean,
  ): Promise<StoredSession | null> {
    const running = this.inFlight.get(serverUrl);
    if (running) {
      if (opts.rejected === undefined || !mayRerun) return running;
      // The flight began before this caller's 401: if it handed back the rejected token, run once more.
      return running.then((r) =>
        r !== null && r.accessToken === opts.rejected ? this.join(serverUrl, opts, false) : r,
      );
    }
    const p = this.resolve(serverUrl, opts).finally(() => this.inFlight.delete(serverUrl));
    this.inFlight.set(serverUrl, p);
    return p;
  }

  private async resolve(serverUrl: string, opts: CurrentOptions): Promise<StoredSession | null> {
    const s = await this.deps.sessions.read(serverUrl);
    if (s === null) return null;
    const host = new URL(serverUrl).host;

    if (s.kind === 'pat') {
      if (opts.rejected === s.accessToken) {
        await this.signOut(
          serverUrl,
          `The server refused your personal access token for ${host}. Sign in again.`,
        );
        return null;
      }
      return s;
    }

    if (!this.dueForRefresh(s, opts)) return s;

    let result: TokenResult;
    try {
      result = await this.deps.refresh(s);
    } catch (err) {
      // Never a token: the message of a transport error holds a host at most.
      this.deps.log(
        `Could not refresh the session for ${host}: ${err instanceof Error ? err.message : 'error'}`,
      );
      return s;
    }
    return this.settle(serverUrl, host, s, result);
  }

  /** Whether an OAuth session is refreshed now: rejected by the server, or close to its expiry. */
  private dueForRefresh(s: StoredSession, opts: CurrentOptions): boolean {
    if (opts.rejected !== undefined && opts.rejected !== s.accessToken) return false;
    if (opts.rejected === undefined) {
      // A session without an expiry or a refresh token cannot be refreshed here.
      if (s.expiresAt === null) return false;
      if (s.expiresAt - this.deps.now() > (opts.margin ?? REFRESH_MARGIN_MS)) return false;
    }
    return s.refreshToken !== null;
  }

  /** What the refresh answered: the new pair stored, or the session another window or an end. */
  private async settle(
    serverUrl: string,
    host: string,
    s: StoredSession,
    result: TokenResult,
  ): Promise<StoredSession | null> {
    const { sessions } = this.deps;
    if (result.ok) {
      const next: StoredSession = {
        ...s,
        accessToken: result.tokens.accessToken,
        refreshToken: result.tokens.refreshToken,
        expiresAt: result.tokens.expiresAt,
      };
      const t = await sessions.read(serverUrl);
      if (t?.refreshToken === s.refreshToken) {
        await sessions.write(next);
        return next;
      }
      // The store holds another window's pair (adopt it) or nothing (that window signed out: the
      // sign-out wins). Nothing is written either way.
      return t;
    }

    // invalid_client is not transient (client deleted, CIMD/DCR off): same as a revoked grant.
    if (result.error === 'invalid_grant' || result.error === 'invalid_client') {
      const t = await sessions.read(serverUrl);
      if (t && t.refreshToken !== s.refreshToken) return t;
      await this.signOut(serverUrl, `Your Qualor session for ${host} ended. Sign in again.`);
      return null;
    }

    this.deps.log(`Could not refresh the session for ${host}: ${result.message}`);
    return s;
  }

  private async signOut(serverUrl: string, message: string): Promise<void> {
    await this.deps.sessions.remove(serverUrl);
    this.deps.onSignedOut(serverUrl, message);
  }
}
