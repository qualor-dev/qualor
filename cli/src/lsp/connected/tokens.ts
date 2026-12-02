import type { SetTokenParams } from './protocol';
import { trimEndChars } from '@qualor/shared';

/** `https://Q.test:443/x/` gives `https://q.test/x`; null unless http(s) without user info, query or fragment. */
export function normalizeServerUrl(raw: string): string | null {
  const text = raw.trim();
  if (text === '' || text.includes('#') || text.includes('?')) return null;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.username !== '' || url.password !== '' || url.hostname === '') return null;
  if (url.search !== '' || url.hash !== '') return null;
  return `${url.origin}${trimEndChars(url.pathname, '/')}`;
}

interface Entry {
  /** The `serverUrl` exactly as `qualor/setToken` sent it. */
  serverUrl: string;
  token: string;
  kind: 'oauth' | 'pat';
  /** The token last reported expired. */
  expiredToken: string | null;
}

interface Waiter {
  key: string;
  old: string;
  settle: (token: string | null) => void;
}

/**
 * The access tokens the extension pushes, in memory only and never logged, each under the
 * normalized URL it was set for: a token is only ever handed out for that same URL.
 */
export class TokenStore {
  private readonly entries = new Map<string, Entry>();
  private readonly waiters = new Set<Waiter>();
  private readonly listeners = new Set<(serverUrl: string) => void>();
  private disposed = false;

  /** Ignores a URL `normalizeServerUrl` refuses. */
  set(p: SetTokenParams): void {
    if (this.disposed) return;
    const key = normalizeServerUrl(p.serverUrl);
    if (key === null) return;
    if (p.accessToken === null || p.accessToken === '') {
      this.entries.delete(key);
      this.wake(key, null);
    } else {
      this.entries.set(key, {
        serverUrl: p.serverUrl,
        token: p.accessToken,
        kind: p.kind,
        expiredToken: null,
      });
      this.wake(key, p.accessToken);
    }
    for (const l of [...this.listeners]) l(key);
  }

  /** Exact normalized match only; `serverUrl` is the extension's own string for it. */
  get(serverUrl: string): { token: string; kind: 'oauth' | 'pat'; serverUrl: string } | null {
    const key = normalizeServerUrl(serverUrl);
    const e = key === null ? undefined : this.entries.get(key);
    return e === undefined ? null : { token: e.token, kind: e.kind, serverUrl: e.serverUrl };
  }

  /** True the first time `token` is reported expired for this server (one `qualor/tokenExpired` per token). */
  expired(serverUrl: string, token: string): boolean {
    const key = normalizeServerUrl(serverUrl);
    const e = key === null ? undefined : this.entries.get(key);
    if (e?.token !== token || e.expiredToken === token) return false;
    e.expiredToken = token;
    return true;
  }

  /**
   * The token set for this server that differs from `old`: at once when one is set already, null
   * at once when none is set (cleared), else the next set or clear; null after `ms` or on dispose.
   */
  next(serverUrl: string, old: string, ms: number): Promise<string | null> {
    const key = normalizeServerUrl(serverUrl);
    if (key === null || this.disposed) return Promise.resolve(null);
    const current = this.entries.get(key)?.token ?? null;
    if (current !== null && current !== old) return Promise.resolve(current);
    if (current === null) return Promise.resolve(null);
    return new Promise<string | null>((resolve) => {
      const waiter: Waiter = {
        key,
        old,
        settle: (token) => {
          clearTimeout(timer);
          this.waiters.delete(waiter);
          resolve(token);
        },
      };
      const timer = setTimeout(() => waiter.settle(null), ms);
      this.waiters.add(waiter);
    });
  }

  onChange(listener: (serverUrl: string) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Forgets every token and ends every pending `next()` (null), so no timer outlives the store. */
  dispose(): void {
    this.disposed = true;
    this.entries.clear();
    this.listeners.clear();
    for (const w of [...this.waiters]) w.settle(null);
  }

  private wake(key: string, token: string | null): void {
    for (const w of [...this.waiters]) if (w.key === key && token !== w.old) w.settle(token);
  }
}
