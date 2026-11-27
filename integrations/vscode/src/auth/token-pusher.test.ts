import { describe, expect, it } from 'vitest';
import { FakeClock } from '../../test/helpers/fake-grant';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import type { SetTokenParams } from '../protocol';
import { TokenRefresher } from './refresher';
import { SessionStore, type StoredSession } from './session-store';
import { TokenPusher } from './token-pusher';

const A = 'https://a.example.com';
const B = 'https://b.example.com';

const session = (
  serverUrl: string,
  n: string,
  extra: Partial<StoredSession> = {},
): StoredSession => ({
  serverUrl,
  kind: 'oauth',
  accessToken: `qlr_oat_${n.repeat(32)}`,
  refreshToken: `qlr_ort_${n.repeat(32)}`,
  expiresAt: 1_800_000_000_000 + 3_600_000,
  clientId: 'cid',
  issuer: serverUrl,
  tokenEndpoint: `${serverUrl}/oauth/token`,
  revocationEndpoint: `${serverUrl}/oauth/revoke`,
  account: { id: 'u', label: 'U' },
  createdAt: 1_800_000_000_000,
  ...extra,
});

type CurrentOpts = { rejected?: string; margin?: number } | undefined;

function setup(used: string[] = [A]) {
  const clock = new FakeClock();
  const sessions = new SessionStore(new FakeSecretStore());
  const servers = new Set(used);
  const sent: SetTokenParams[] = [];
  const timers: Array<{ fn: () => void; ms: number; disposed: boolean }> = [];
  const refreshCalls: Array<{ url: string; opts: CurrentOpts }> = [];
  let refreshed: StoredSession | null = null;
  const refresher = new TokenRefresher({
    sessions,
    now: clock.now,
    refresh: () => Promise.reject(new Error('unused')),
    onSignedOut: () => undefined,
    log: () => undefined,
  });
  const original = refresher.current.bind(refresher);
  refresher.current = async (url, opts) => {
    refreshCalls.push({ url, opts });
    if (refreshed && opts?.rejected !== undefined) return refreshed;
    return original(url, opts);
  };
  let randomValue = 0.5;
  const pusher = new TokenPusher({
    sessions,
    refresher,
    servers: () => servers,
    send: (p) => sent.push(p),
    now: clock.now,
    setTimer: (fn, ms) => {
      const t = { fn, ms, disposed: false };
      timers.push(t);
      return { dispose: () => void (t.disposed = true) };
    },
    random: () => randomValue,
  });
  return {
    clock,
    sessions,
    servers,
    sent,
    timers,
    refreshCalls,
    pusher,
    setRefreshed: (s: StoredSession) => (refreshed = s),
    setRandom: (r: number) => (randomValue = r),
  };
}

describe('TokenPusher', () => {
  it("sends each used server's token once, and again only when it changes", async () => {
    const t = setup([A, B]);
    await t.sessions.write(session(A, 'a'));
    await t.sessions.write(session(B, 'b', { kind: 'pat', refreshToken: null, expiresAt: null }));
    await t.pusher.pushAll();
    await t.pusher.pushAll();
    expect(t.sent).toEqual([
      { serverUrl: A, accessToken: session(A, 'a').accessToken, kind: 'oauth' },
      { serverUrl: B, accessToken: session(B, 'b').accessToken, kind: 'pat' },
    ]);
    await t.sessions.write(session(A, 'c'));
    await t.pusher.pushAll();
    expect(t.sent).toHaveLength(3);
    expect(t.sent[2]).toEqual({
      serverUrl: A,
      accessToken: session(A, 'c').accessToken,
      kind: 'oauth',
    });
  });

  it('never sends a token for a server no folder uses', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a'));
    await t.sessions.write(session(B, 'b'));
    await t.pusher.pushAll();
    expect(t.sent.map((p) => p.serverUrl)).toEqual([A]);
    expect(t.refreshCalls.map((c) => c.url)).toEqual([A]);
  });

  it('sends null when a session disappears or its server is no longer used', async () => {
    const t = setup([A, B]);
    await t.sessions.write(session(A, 'a'));
    await t.sessions.write(session(B, 'b'));
    await t.pusher.pushAll();
    t.sent.length = 0;
    await t.sessions.remove(A);
    t.servers.delete(B);
    await t.pusher.pushAll();
    expect(t.sent).toEqual([
      { serverUrl: A, accessToken: null, kind: 'oauth' },
      { serverUrl: B, accessToken: null, kind: 'oauth' },
    ]);
    await t.pusher.pushAll();
    expect(t.sent).toHaveLength(2);
    expect(t.timers.every((x) => x.disposed)).toBe(true);
  });

  it('keeps the last kind when it clears a personal token', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a', { kind: 'pat', refreshToken: null, expiresAt: null }));
    await t.pusher.pushAll();
    await t.sessions.remove(A);
    await t.pusher.pushAll();
    expect(t.sent[1]).toEqual({ serverUrl: A, accessToken: null, kind: 'pat' });
  });

  it('sends nothing for a server without a session', async () => {
    const t = setup([A]);
    await t.pusher.pushAll();
    expect(t.sent).toEqual([]);
  });

  it('ignores tokenExpired for a server no folder uses', async () => {
    const t = setup([A]);
    await t.sessions.write(session(B, 'b'));
    await t.pusher.onTokenExpired(B);
    expect(t.sent).toEqual([]);
    expect(t.refreshCalls).toEqual([]);
  });

  it('answers tokenExpired with a refreshed token', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a'));
    await t.pusher.pushAll();
    t.setRefreshed(session(A, 'z'));
    await t.pusher.onTokenExpired(A);
    expect(t.refreshCalls.at(-1)).toEqual({
      url: A,
      opts: { rejected: session(A, 'a').accessToken },
    });
    expect(t.sent.at(-1)).toEqual({
      serverUrl: A,
      accessToken: session(A, 'z').accessToken,
      kind: 'oauth',
    });
  });

  it('does not resend a token the server just rejected when nothing newer exists', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a'));
    await t.pusher.pushAll();
    t.setRefreshed(session(A, 'a'));
    await t.pusher.onTokenExpired(A);
    expect(t.sent).toHaveLength(1);
  });

  it('after the LSP restarts, sends every token again', async () => {
    const t = setup([A, B]);
    await t.sessions.write(session(A, 'a'));
    await t.sessions.write(session(B, 'b'));
    await t.pusher.pushAll();
    t.sent.length = 0;
    t.pusher.forget();
    await t.pusher.pushAll();
    expect(t.sent.map((p) => p.serverUrl).sort()).toEqual([A, B]);
  });

  it('schedules the next refresh five to seven minutes before expiry', async () => {
    const t = setup([A]);
    const s = session(A, 'a');
    await t.sessions.write(s);
    t.setRandom(0.5);
    await t.pusher.pushAll();
    expect(t.timers).toHaveLength(1);
    expect(t.timers[0]!.ms).toBe(s.expiresAt! - t.clock.now() - 300_000 - 60_000);
    // a new token replaces the timer
    await t.sessions.write(session(A, 'c'));
    await t.pusher.pushAll();
    expect(t.timers[0]!.disposed).toBe(true);
    expect(t.timers).toHaveLength(2);
  });

  it('never schedules a negative delay and sets no timer for a personal token', async () => {
    const t = setup([A, B]);
    await t.sessions.write(session(A, 'a', { expiresAt: t.clock.now() + 10_000 }));
    await t.sessions.write(session(B, 'b', { kind: 'pat', refreshToken: null, expiresAt: null }));
    await t.pusher.pushAll();
    expect(t.timers).toHaveLength(1);
    expect(t.timers[0]!.ms).toBe(0);
  });

  it('refreshes and pushes when the timer fires', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a'));
    await t.pusher.pushAll();
    t.sent.length = 0;
    await t.sessions.write(session(A, 'n'));
    t.timers[0]!.fn();
    await new Promise((r) => setTimeout(r, 0));
    expect(t.refreshCalls.at(-1)).toEqual({ url: A, opts: { margin: 420_000 } });
    expect(t.sent).toEqual([
      { serverUrl: A, accessToken: session(A, 'n').accessToken, kind: 'oauth' },
    ]);
    expect(t.timers).toHaveLength(2);
  });

  it('dispose disposes every timer', async () => {
    const t = setup([A, B]);
    await t.sessions.write(session(A, 'a'));
    await t.sessions.write(session(B, 'b'));
    await t.pusher.pushAll();
    t.pusher.dispose();
    expect(t.timers.every((x) => x.disposed)).toBe(true);
  });
});
