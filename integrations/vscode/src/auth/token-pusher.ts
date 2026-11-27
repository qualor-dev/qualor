import type { SetTokenParams } from '../protocol';
import { REFRESH_MARGIN_MS, type TokenRefresher } from './refresher';
import type { SessionStore } from './session-store';

const JITTER_MS = 120_000;
/**
 * After a timer-driven refresh that left the token as it was (HttpError or an answer the refresher
 * kept the session on), the first retry comes soon, inside the server's 30 s refresh grace even if
 * the server rotated just before the 15 s HTTP timeout. A second failure past the grace can still
 * revoke the grant, so later retries wait RETRY_FLOOR_MS (no busy loop either).
 */
export const RETRY_AFTER_FAILURE_MS = 10_000;
export const RETRY_FLOOR_MS = 60_000;
/** setTimeout's largest delay: a longer one fires at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;

export interface PusherDeps {
  sessions: SessionStore;
  refresher: TokenRefresher;
  /** The LSP's serverUrls after the trust and confirmation gates. */
  servers: () => ReadonlySet<string>;
  send: (p: SetTokenParams) => void;
  now: () => number;
  setTimer: (fn: () => void, ms: number) => { dispose(): void };
  random: () => number;
  /** Never gets a token. */
  log: (line: string) => void;
}

interface Sent {
  token: string | null;
  kind: 'oauth' | 'pat';
}

/** Sends tokens to the LSP: only for used servers, and again only when one changes. */
export class TokenPusher {
  private readonly lastSent = new Map<string, Sent>();
  private readonly timers = new Map<string, { dispose(): void }>();
  private readonly failedOnce = new Set<string>();
  private disposed = false;

  constructor(private readonly deps: PusherDeps) {}

  async pushAll(): Promise<void> {
    const used = this.deps.servers();
    for (const url of used) {
      if (this.disposed) return;
      await this.refreshAndSend(url, undefined);
    }
    if (this.disposed) return;
    for (const [url, sent] of [...this.lastSent]) {
      if (used.has(url)) continue;
      this.clearTimer(url);
      this.sendIfChanged(url, null, sent.kind);
    }
  }

  async onTokenExpired(serverUrl: string): Promise<void> {
    if (this.disposed || !this.deps.servers().has(serverUrl)) return;
    const rejected = this.lastSent.get(serverUrl)?.token ?? undefined;
    await this.refreshAndSend(serverUrl, rejected === undefined ? undefined : { rejected });
  }

  /** The LSP restarted: it holds no token, so everything is sent again, and the timers start over. */
  forget(): void {
    this.lastSent.clear();
    this.dispose(false);
  }

  dispose(final = true): void {
    if (final) this.disposed = true;
    for (const timer of this.timers.values()) timer.dispose();
    this.timers.clear();
    this.failedOnce.clear();
  }

  private async refreshAndSend(
    url: string,
    opts: { rejected?: string; margin?: number } | undefined,
  ): Promise<void> {
    const s = await this.deps.refresher.current(url, opts);
    if (this.disposed || !this.deps.servers().has(url)) return; // the folders changed meanwhile
    if (s === null) {
      this.clearTimer(url);
      const last = this.lastSent.get(url);
      if (last) this.sendIfChanged(url, null, last.kind);
      return;
    }
    this.sendIfChanged(url, s.accessToken, s.kind);
    if (s.kind === 'oauth') this.schedule(url, s.expiresAt, s.accessToken);
    else this.clearTimer(url);
  }

  private sendIfChanged(url: string, token: string | null, kind: 'oauth' | 'pat'): void {
    const last = this.lastSent.get(url);
    if (last && last.token === token && last.kind === kind) return;
    this.lastSent.set(url, { token, kind });
    this.deps.send({ serverUrl: url, accessToken: token, kind });
  }

  private schedule(url: string, expiresAt: number | null, armedFor: string): void {
    this.failedOnce.delete(url);
    if (expiresAt === null) {
      this.clearTimer(url);
      return;
    }
    const { now, random } = this.deps;
    const delay = expiresAt - now() - REFRESH_MARGIN_MS - random() * JITTER_MS;
    this.arm(url, Math.min(MAX_TIMER_MS, Math.max(0, delay)), armedFor);
  }

  private arm(url: string, ms: number, armedFor: string): void {
    this.clearTimer(url);
    this.timers.set(
      url,
      this.deps.setTimer(() => void this.onTimer(url, armedFor), ms),
    );
  }

  private retry(url: string, armedFor: string): void {
    this.arm(url, this.failedOnce.has(url) ? RETRY_FLOOR_MS : RETRY_AFTER_FAILURE_MS, armedFor);
    this.failedOnce.add(url);
  }

  private async onTimer(url: string, armedFor: string): Promise<void> {
    if (this.disposed) return;
    if (!this.deps.servers().has(url)) {
      this.clearTimer(url);
      return;
    }
    try {
      // The timer fires 5 to 7 minutes before expiry: widen the margin to the latest it can fire.
      const s = await this.deps.refresher.current(url, { margin: REFRESH_MARGIN_MS + JITTER_MS });
      if (this.disposed || !this.deps.servers().has(url)) return;
      if (s === null) {
        this.clearTimer(url);
        const last = this.lastSent.get(url);
        if (last) this.sendIfChanged(url, null, last.kind);
        return;
      }
      this.sendIfChanged(url, s.accessToken, s.kind);
      if (s.kind !== 'oauth') {
        this.clearTimer(url);
      } else if (s.accessToken === armedFor) {
        this.retry(url, armedFor); // the refresh did not happen or failed
      } else {
        this.schedule(url, s.expiresAt, s.accessToken);
      }
    } catch (err) {
      if (this.disposed) return;
      this.deps.log(
        `Scheduled refresh for ${new URL(url).host} failed: ${err instanceof Error ? err.message : 'error'}`,
      );
      this.retry(url, armedFor);
    }
  }

  private clearTimer(url: string): void {
    this.timers.get(url)?.dispose();
    this.timers.delete(url);
  }
}
