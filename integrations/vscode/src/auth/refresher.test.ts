import { describe, expect, it } from 'vitest';
import { FakeClock, FakeGrant } from '../../test/helpers/fake-grant';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import { HttpError } from '../http';
import { REFRESH_MARGIN_MS, TokenRefresher } from './refresher';
import type { SecretStore } from './secret-store';
import { SessionStore, type StoredSession } from './session-store';
import type { TokenResult, TokenSet } from './token-endpoint';

const URL_ = 'https://q.example.com';
const CLIENT = 'cid';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup() {
  const clock = new FakeClock();
  const grant = new FakeGrant(clock, CLIENT);
  const backing = new FakeSecretStore();
  const tokens = grant.issue();
  const initial: StoredSession = {
    serverUrl: URL_,
    kind: 'oauth',
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    expiresAt: tokens.expiresAt,
    clientId: CLIENT,
    issuer: URL_,
    tokenEndpoint: `${URL_}/oauth/token`,
    revocationEndpoint: `${URL_}/oauth/revoke`,
    account: { id: 'u1', label: 'Ann' },
    createdAt: clock.now(),
  };
  const signedOut: Array<[string, string]> = [];
  const logs: string[] = [];
  function refresherOn(
    store: SecretStore,
    opts: {
      delayMs?: number;
      refresh?: (s: StoredSession) => Promise<TokenResult>;
    } = {},
  ) {
    const sessions = new SessionStore(store);
    const refresher = new TokenRefresher({
      sessions,
      now: clock.now,
      refresh: async (s) => {
        if (opts.delayMs) await sleep(opts.delayMs);
        if (opts.refresh) return opts.refresh(s);
        return grant.refresh(s.refreshToken!, s.clientId!, clock.now());
      },
      onSignedOut: (url, message) => signedOut.push([url, message]),
      log: (line) => logs.push(line),
    });
    return { sessions, refresher };
  }
  return { clock, grant, backing, initial, signedOut, logs, refresherOn };
}

describe('TokenRefresher', () => {
  it('returns the stored session while the access token has more than five minutes left', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing);
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - REFRESH_MARGIN_MS - 1);
    expect(await refresher.current(URL_)).toEqual(t.initial);
    expect(t.grant.requests).toBe(0);
  });

  it('refreshes once for concurrent callers in one window', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing, { delayMs: 5 });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    const [a, b, c] = await Promise.all([
      refresher.current(URL_),
      refresher.current(URL_),
      refresher.current(URL_),
    ]);
    expect(t.grant.requests).toBe(1);
    expect(a!.accessToken).not.toBe(t.initial.accessToken);
    expect(b).toEqual(a);
    expect(c).toEqual(a);
    expect((await sessions.read(URL_))!.accessToken).toBe(a!.accessToken);
  });

  it('uses the token another window stored instead of refreshing', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing);
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    const newer = t.grant.issue();
    await sessions.write({ ...t.initial, ...newer });
    const s = await refresher.current(URL_);
    expect(s!.accessToken).toBe(newer.accessToken);
    expect(t.grant.requests).toBe(0);
  });

  it('after a 401, uses the stored token when it differs from the rejected one', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing);
    const newer = t.grant.issue();
    await sessions.write({ ...t.initial, ...newer });
    const s = await refresher.current(URL_, { rejected: t.initial.accessToken });
    expect(s!.accessToken).toBe(newer.accessToken);
    expect(t.grant.requests).toBe(0);
  });

  it('after a 401, refreshes a token that still looks valid', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing);
    await sessions.write(t.initial);
    const s = await refresher.current(URL_, { rejected: t.initial.accessToken });
    expect(t.grant.requests).toBe(1);
    expect(s!.accessToken).not.toBe(t.initial.accessToken);
  });

  it('refreshes inside a wider margin when asked', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing);
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - REFRESH_MARGIN_MS - 60_000);
    await refresher.current(URL_);
    expect(t.grant.requests).toBe(0);
    await refresher.current(URL_, { margin: REFRESH_MARGIN_MS + 120_000 });
    expect(t.grant.requests).toBe(1);
  });

  it('two windows refreshing at once, one remote, keep the grant', async () => {
    const t = setup();
    const local = t.refresherOn(t.backing.view(0), { delayMs: 100 });
    const remote = t.refresherOn(t.backing.view(40), { delayMs: 100 });
    await local.sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    const [a, b] = await Promise.all([
      local.refresher.current(URL_),
      remote.refresher.current(URL_),
    ]);
    expect(t.grant.requests).toBe(2); // the interleaving really happened
    expect(t.grant.revoked).toBe(false);
    expect(t.grant.accessValid(a!.accessToken, t.clock.now())).toBe(true);
    expect(t.grant.accessValid(b!.accessToken, t.clock.now())).toBe(true);
    expect(b!.accessToken).toBe(a!.accessToken); // the first writer's pair won in both windows
    expect((await local.sessions.read(URL_))!.accessToken).toBe(a!.accessToken);
    t.clock.advance(3_600_000); // both expire again, long after the grace window
    const [c, d] = await Promise.all([
      remote.refresher.current(URL_),
      local.refresher.current(URL_),
    ]);
    expect(t.grant.revoked).toBe(false);
    expect(t.grant.accessValid(c!.accessToken, t.clock.now())).toBe(true);
    expect(t.grant.accessValid(d!.accessToken, t.clock.now())).toBe(true);
    expect(t.signedOut).toEqual([]);
  });

  it('writes a refreshed pair only while the store still holds the token it refreshed from', async () => {
    const t = setup();
    let other: TokenSet | undefined;
    const { sessions, refresher } = t.refresherOn(t.backing, {
      refresh: async (s) => {
        // another window stores its own pair while this refresh is in flight
        other = t.grant.issue();
        await sessions.write({ ...s, ...other });
        return t.grant.refresh(s.refreshToken!, s.clientId!, t.clock.now());
      },
    });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    const stored = await refresher.current(URL_);
    const inStore = await sessions.read(URL_);
    expect(inStore!.accessToken).toBe(other!.accessToken);
    expect(stored!.accessToken).toBe(other!.accessToken); // the other window's pair won
  });

  it('adopts the newer stored token when the server answers invalid_grant', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing, {
      refresh: async (s) => {
        const other = t.grant.issue();
        await sessions.write({ ...s, ...other });
        return { ok: false, error: 'invalid_grant', message: 'gone' };
      },
    });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    const s = await refresher.current(URL_);
    expect(s).toEqual(await sessions.read(URL_));
    expect(s!.accessToken).not.toBe(t.initial.accessToken);
    expect(t.signedOut).toEqual([]);
  });

  it('signs out when the server revoked the grant', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing);
    await sessions.write(t.initial);
    t.grant.revoked = true;
    t.clock.set(t.initial.expiresAt! - 1_000);
    expect(await refresher.current(URL_)).toBeNull();
    expect(t.signedOut).toEqual([
      [URL_, 'Your Qualor session for q.example.com ended. Sign in again.'],
    ]);
    expect(await sessions.read(URL_)).toBeNull();
    expect(t.backing.data.has(`qualor.session.${URL_}`)).toBe(false);
  });

  it('keeps the session when the server cannot be reached', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing, {
      refresh: () =>
        Promise.reject(new HttpError('unreachable', 'Cannot reach q.example.com (ECONNREFUSED)')),
    });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    expect(await refresher.current(URL_)).toEqual(t.initial);
    expect(await sessions.read(URL_)).toEqual(t.initial);
    expect(t.signedOut).toEqual([]);
    expect(t.logs).toHaveLength(1);
    expect(t.logs[0]).toContain('Cannot reach q.example.com');
    expect(t.logs.join('\n')).not.toContain(t.initial.refreshToken!);
    expect(t.logs.join('\n')).not.toContain(t.initial.accessToken);
  });

  it('keeps the session on an answer that is not invalid_grant', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing, {
      refresh: () =>
        Promise.resolve({ ok: false, error: 'other', message: 'The server refused (HTTP 500).' }),
    });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    expect(await refresher.current(URL_)).toEqual(t.initial);
    expect(t.signedOut).toEqual([]);
    expect(t.logs).toEqual([
      'Could not refresh the session for q.example.com: The server refused (HTTP 500).',
    ]);
  });

  it('signs out when the server no longer knows the client', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing, {
      refresh: () =>
        Promise.resolve({ ok: false, error: 'invalid_client', message: 'unknown editor' }),
    });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    expect(await refresher.current(URL_)).toBeNull();
    expect(t.signedOut).toEqual([
      [URL_, 'Your Qualor session for q.example.com ended. Sign in again.'],
    ]);
    expect(await sessions.read(URL_)).toBeNull();
  });

  it('adopts the newer stored token when the server answers invalid_client', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing, {
      refresh: async (s) => {
        await sessions.write({ ...s, ...t.grant.issue() });
        return { ok: false, error: 'invalid_client', message: 'unknown editor' };
      },
    });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    const s = await refresher.current(URL_);
    expect(s).toEqual(await sessions.read(URL_));
    expect(t.signedOut).toEqual([]);
  });

  it('signs out a personal token the server refused', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing);
    const pat: StoredSession = {
      ...t.initial,
      kind: 'pat',
      accessToken: 'qlr_pat_secret',
      refreshToken: null,
      expiresAt: null,
      clientId: null,
      issuer: null,
      tokenEndpoint: null,
      revocationEndpoint: null,
    };
    await sessions.write(pat);
    expect(await refresher.current(URL_)).toEqual(pat);
    expect(await refresher.current(URL_, { rejected: 'other' })).toEqual(pat);
    expect(await refresher.current(URL_, { rejected: pat.accessToken })).toBeNull();
    expect(t.signedOut).toEqual([
      [URL_, 'The server refused your personal access token for q.example.com. Sign in again.'],
    ]);
    expect(await sessions.read(URL_)).toBeNull();
  });

  it('lets a sign-out in another window win over a refresh that finished', async () => {
    const t = setup();
    const { sessions, refresher } = t.refresherOn(t.backing, {
      refresh: async (s) => {
        await sessions.remove(URL_);
        return t.grant.refresh(s.refreshToken!, s.clientId!, t.clock.now());
      },
    });
    await sessions.write(t.initial);
    t.clock.set(t.initial.expiresAt! - 1_000);
    expect(await refresher.current(URL_)).toBeNull();
    expect(await sessions.read(URL_)).toBeNull();
    expect(t.signedOut).toEqual([]);
  });

  it('runs once more for a caller whose 401 token the joined flight handed back', async () => {
    const t = setup();
    let calls = 0;
    const { sessions, refresher } = t.refresherOn(t.backing, {
      delayMs: 5,
      refresh: (s) => {
        calls += 1;
        return Promise.resolve(t.grant.refresh(s.refreshToken!, s.clientId!, t.clock.now()));
      },
    });
    await sessions.write(t.initial);
    // flight 1: no 401, token still valid: returns the stored token unchanged
    const first = refresher.current(URL_);
    const second = refresher.current(URL_, { rejected: t.initial.accessToken });
    expect((await first)!.accessToken).toBe(t.initial.accessToken);
    const r = await second;
    expect(calls).toBe(1);
    expect(r!.accessToken).not.toBe(t.initial.accessToken);
  });

  it('returns null without a session', async () => {
    const t = setup();
    const { refresher } = t.refresherOn(t.backing);
    expect(await refresher.current(URL_)).toBeNull();
  });
});
