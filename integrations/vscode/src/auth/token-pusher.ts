import type { SetTokenParams } from '../protocol';
import { REFRESH_MARGIN_MS, type TokenRefresher } from './refresher';
import type { SessionStore } from './session-store';

const JITTER_MS = 120_000;
/** After a timer-driven attempt that left the token near expiry (server unreachable): no busy loop. */
const RETRY_FLOOR_MS = 60_000;

export interface PusherDeps {
  sessions: SessionStore;
  refresher: TokenRefresher;
  /** The LSP's serverUrls after the trust and confirmation gates. */
  servers: () => ReadonlySet<string>;
  send: (p: SetTokenParams) => void;
  now: () => number;
  setTimer: (fn: () => void, ms: number) => { dispose(): void };
  random: () => number;
}

interface Sent {
  token: string | null;
  kind: 'oauth' | 'pat';
}

/** Sends tokens to the LSP: only for used servers, and again only when one changes. */
export class TokenPusher {
  private readonly lastSent = new Map<string, Sent>();
  private readonly timers = new Map<string, { dispose(): void }>();

  constructor(private readonly deps: PusherDeps) {}

  async pushAll(): Promise<void> {
    const used = this.deps.servers();
    for (const url of used) {
      await this.refreshAndSend(url, undefined);
    }
    for (const [url, sent] of [...this.lastSent]) {
      if (used.has(url)) continue;
      this.clearTimer(url);
      this.sendIfChanged(url, null, sent.kind);
    }
  }

  async onTokenExpired(serverUrl: string): Promise<void> {
    if (!this.deps.servers().has(serverUrl)) return;
    const rejected = this.lastSent.get(serverUrl)?.token ?? undefined;
    await this.refreshAndSend(serverUrl, rejected === undefined ? undefined : { rejected });
  }

  /** The LSP restarted: it holds no token, so everything is sent again. */
  forget(): void {
    this.lastSent.clear();
  }

  dispose(): void {
    for (const timer of this.timers.values()) timer.dispose();
    this.timers.clear();
  }

  private async refreshAndSend(
    url: string,
    opts: { rejected?: string; margin?: number } | undefined,
    fromTimer = false,
  ): Promise<void> {
    const s = await this.deps.refresher.current(url, opts);
    if (!this.deps.servers().has(url)) return; // the folders changed while we waited
    if (s === null) {
      this.clearTimer(url);
      const last = this.lastSent.get(url);
      if (last) this.sendIfChanged(url, null, last.kind);
      return;
    }
    this.sendIfChanged(url, s.accessToken, s.kind);
    this.schedule(url, s.kind === 'oauth' ? s.expiresAt : null, fromTimer ? RETRY_FLOOR_MS : 0);
  }

  private sendIfChanged(url: string, token: string | null, kind: 'oauth' | 'pat'): void {
    const last = this.lastSent.get(url);
    if (last && last.token === token && last.kind === kind) return;
    this.lastSent.set(url, { token, kind });
    this.deps.send({ serverUrl: url, accessToken: token, kind });
  }

  private schedule(url: string, expiresAt: number | null, floorMs: number): void {
    this.clearTimer(url);
    if (expiresAt === null) return;
    const { now, random, setTimer } = this.deps;
    const delay = Math.max(floorMs, expiresAt - now() - REFRESH_MARGIN_MS - random() * JITTER_MS);
    this.timers.set(
      url,
      setTimer(() => {
        // The timer fires 5 to 7 minutes before expiry: widen the margin to the latest it can fire.
        void this.refreshAndSend(url, { margin: REFRESH_MARGIN_MS + JITTER_MS }, true).catch(
          () => undefined,
        );
      }, delay),
    );
  }

  private clearTimer(url: string): void {
    this.timers.get(url)?.dispose();
    this.timers.delete(url);
  }
}
