import { SECRET_KEYS } from '../constants';
import type { SecretStore } from './secret-store';

export interface StoredSession {
  serverUrl: string;
  kind: 'oauth' | 'pat';
  accessToken: string;
  refreshToken: string | null;
  expiresAt: number | null;
  clientId: string | null;
  issuer: string | null;
  tokenEndpoint: string | null;
  revocationEndpoint: string | null;
  account: { id: string; label: string };
  createdAt: number;
}

const SESSION_PREFIX = SECRET_KEYS.session('');

const isString = (v: unknown): v is string => typeof v === 'string';
const isNullableString = (v: unknown): v is string | null => v === null || typeof v === 'string';
const isNumber = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

/** Every field is checked: anything else is not a session. */
function parseSession(raw: string, serverUrl: string): StoredSession | null {
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const account = o.account;
  if (
    o.serverUrl !== serverUrl ||
    (o.kind !== 'oauth' && o.kind !== 'pat') ||
    !isString(o.accessToken) ||
    !isNullableString(o.refreshToken) ||
    !(o.expiresAt === null || isNumber(o.expiresAt)) ||
    !isNullableString(o.clientId) ||
    !isNullableString(o.issuer) ||
    !isNullableString(o.tokenEndpoint) ||
    !isNullableString(o.revocationEndpoint) ||
    typeof account !== 'object' ||
    account === null ||
    !isString((account as Record<string, unknown>).id) ||
    !isString((account as Record<string, unknown>).label) ||
    !isNumber(o.createdAt)
  ) {
    return null;
  }
  return {
    serverUrl,
    kind: o.kind,
    accessToken: o.accessToken,
    refreshToken: o.refreshToken,
    expiresAt: o.expiresAt,
    clientId: o.clientId,
    issuer: o.issuer,
    tokenEndpoint: o.tokenEndpoint,
    revocationEndpoint: o.revocationEndpoint,
    account: {
      id: (account as { id: string }).id,
      label: (account as { label: string }).label,
    },
    createdAt: o.createdAt,
  };
}

/**
 * How long this window answers its own write of a key instead of asking SecretStorage. Right after
 * a write, VS Code's SecretStorage can answer the value before it for a moment: the window takes
 * back the main process's change event for an earlier write of the same key (a sign-out, then a
 * sign-in about 0.2 s later). Another window's change of that key shows once this time is over.
 */
export const OWN_WRITE_MS = 2_000;

/**
 * Sessions in SecretStorage: one entry per server, plus an index of the server URLs. The index
 * read-modify-write is not atomic across windows; a lost entry heals on that session's next write.
 * In one window the operations run one at a time: VS Code lists the sessions again after every
 * change, so a list() runs while a sign-out and the next sign-in do, and a listing that found the
 * old session gone must not drop the new one from the index. For OWN_WRITE_MS after this window
 * writes or deletes a key, it reads that key as it left it.
 */
export class SessionStore {
  private queue: Promise<unknown> = Promise.resolve();
  /** This window's writes of the last OWN_WRITE_MS, per key; `undefined` for a delete. */
  private readonly own = new Map<string, { value: string | undefined; until: number }>();

  constructor(
    private readonly store: SecretStore,
    private readonly now: () => number = Date.now,
  ) {}

  read(serverUrl: string): Promise<StoredSession | null> {
    return this.exclusive(() => this.readNow(serverUrl));
  }

  write(session: StoredSession): Promise<void> {
    return this.exclusive(async () => {
      await this.set(SECRET_KEYS.session(session.serverUrl), JSON.stringify(session));
      const index = await this.readIndex();
      if (!index.includes(session.serverUrl)) {
        await this.writeIndex([...index, session.serverUrl]);
      }
    });
  }

  remove(serverUrl: string): Promise<void> {
    return this.exclusive(async () => {
      await this.set(SECRET_KEYS.session(serverUrl), undefined);
      await this.dropFromIndex([serverUrl]);
    });
  }

  list(): Promise<StoredSession[]> {
    return this.exclusive(async () => {
      const out: StoredSession[] = [];
      const missing: string[] = [];
      for (const url of await this.readIndex()) {
        const session = await this.readNow(url);
        if (session) out.push(session);
        else missing.push(url);
      }
      if (missing.length > 0) await this.dropFromIndex(missing);
      return out;
    });
  }

  onDidChange(listener: (serverUrl: string) => void): { dispose(): void } {
    return this.store.onDidChange((key) => {
      if (key.startsWith(SESSION_PREFIX)) listener(key.slice(SESSION_PREFIX.length));
    });
  }

  /** Runs op after every earlier operation of this store has settled. */
  private exclusive<T>(op: () => Promise<T>): Promise<T> {
    const run = this.queue.then(op);
    this.queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /** The key's value: this window's own write of the last OWN_WRITE_MS, else SecretStorage's. */
  private async get(key: string): Promise<string | undefined> {
    const own = this.own.get(key);
    if (own !== undefined) {
      if (this.now() < own.until) return own.value;
      this.own.delete(key);
    }
    return this.store.get(key);
  }

  /** Stores the value, or deletes the key for `undefined`, and remembers it for OWN_WRITE_MS. */
  private async set(key: string, value: string | undefined): Promise<void> {
    if (value === undefined) await this.store.delete(key);
    else await this.store.store(key, value);
    this.own.set(key, { value, until: this.now() + OWN_WRITE_MS });
  }

  private async readNow(serverUrl: string): Promise<StoredSession | null> {
    const key = SECRET_KEYS.session(serverUrl);
    const raw = await this.get(key);
    if (raw === undefined) return null;
    const session = parseSession(raw, serverUrl);
    if (session === null) await this.set(key, undefined);
    return session;
  }

  private async readIndex(): Promise<string[]> {
    const raw = await this.get(SECRET_KEYS.sessionIndex);
    if (raw === undefined) return [];
    try {
      const v: unknown = JSON.parse(raw);
      if (Array.isArray(v)) return [...new Set(v.filter(isString))];
    } catch {
      // a corrupt index is rebuilt by the next write
    }
    return [];
  }

  private writeIndex(urls: string[]): Promise<void> {
    return this.set(SECRET_KEYS.sessionIndex, JSON.stringify(urls));
  }

  private async dropFromIndex(urls: string[]): Promise<void> {
    const index = await this.readIndex();
    const kept = index.filter((u) => !urls.includes(u));
    if (kept.length !== index.length) await this.writeIndex(kept);
  }
}
