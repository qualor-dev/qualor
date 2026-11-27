import { describe, expect, it } from 'vitest';
import { FakeClock } from '../../test/helpers/fake-grant';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import type { SetTokenParams } from '../protocol';
import type { TokenResult } from './token-endpoint';
import { TokenRefresher } from './refresher';
import { SessionStore, type StoredSession } from './session-store';
import { RETRY_AFTER_FAILURE_MS, RETRY_FLOOR_MS, TokenPusher } from './token-pusher';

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

function setup(used: string[] = [A], refresh?: (s: StoredSession) => Promise<TokenResult>) {
  const clock = new FakeClock();
  const sessions = new SessionStore(new FakeSecretStore());
  const servers = new Set(used);
  const sent: SetTokenParams[] = [];
  const timers: Array<{ fn: () => void; ms: number; disposed: boolean }> = [];
  const refreshCalls: Array<{ url: string; opts: CurrentOpts }> = [];
  const logs: string[] = [];
  let refreshed: StoredSession | null = null;
  const refresher = new TokenRefresher({
    sessions,
    now: clock.now,
    refresh:
      refresh ?? (() => Promise.reject(new Error('Cannot reach a.example.com (ECONNREFUSED)'))),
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
    log: (line) => logs.push(line),
  });
  return {
    clock,
    sessions,
    servers,
    sent,
    timers,
    refreshCalls,
    logs,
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

  it('retries a failed timer refresh after 10 s, then every 60 s', async () => {
    const t = setup([A]);
    const s = session(A, 'a');
    await t.sessions.write(s);
    await t.pusher.pushAll();
    t.clock.set(s.expiresAt! - 330_000); // the timer fires with 5.5 minutes left; the refresh fails
    t.timers[0]!.fn();
    await new Promise((r) => setTimeout(r, 0));
    expect(t.timers.map((x) => x.ms).slice(1)).toEqual([RETRY_AFTER_FAILURE_MS]);
    expect(t.timers[0]!.disposed).toBe(true);
    t.timers[1]!.fn();
    await new Promise((r) => setTimeout(r, 0));
    t.timers[2]!.fn();
    await new Promise((r) => setTimeout(r, 0));
    expect(t.timers.map((x) => x.ms).slice(1)).toEqual([
      RETRY_AFTER_FAILURE_MS,
      RETRY_FLOOR_MS,
      RETRY_FLOOR_MS,
    ]);
    expect(t.sent).toHaveLength(1);
  });

  it('refreshes for real when the timer fires and pushes the new token', async () => {
    const fresh = session(A, 'f', { expiresAt: 1_800_000_000_000 + 7_200_000 });
    const t = setup([A], () =>
      Promise.resolve({
        ok: true,
        tokens: {
          accessToken: fresh.accessToken,
          refreshToken: fresh.refreshToken!,
          expiresAt: fresh.expiresAt!,
          scopes: ['api:read'],
        },
      }),
    );
    const s = session(A, 'a');
    await t.sessions.write(s);
    await t.pusher.pushAll();
    t.clock.set(s.expiresAt! - 330_000);
    t.timers[0]!.fn();
    await new Promise((r) => setTimeout(r, 0));
    expect(t.sent.at(-1)).toEqual({ serverUrl: A, accessToken: fresh.accessToken, kind: 'oauth' });
    expect(t.timers.at(-1)!.ms).toBe(fresh.expiresAt! - t.clock.now() - 300_000 - 60_000);
  });

  it('logs a failed timer run without a token and re-arms', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a'));
    await t.pusher.pushAll();
    const original = t.sessions.read.bind(t.sessions);
    t.sessions.read = () => Promise.reject(new Error('store unavailable'));
    t.timers[0]!.fn();
    await new Promise((r) => setTimeout(r, 0));
    t.sessions.read = original;
    expect(t.logs).toEqual(['Scheduled refresh for a.example.com failed: store unavailable']);
    expect(t.timers.at(-1)!.ms).toBe(RETRY_AFTER_FAILURE_MS);
  });

  it('clamps the timer delay to the largest setTimeout value', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a', { expiresAt: t.clock.now() + 90 * 86_400_000 }));
    await t.pusher.pushAll();
    expect(t.timers[0]!.ms).toBe(2 ** 31 - 1);
  });

  it('forget disposes the timers, and a timer for an unused server does nothing', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a'));
    await t.pusher.pushAll();
    const timer = t.timers[0]!;
    t.servers.delete(A);
    timer.fn();
    await new Promise((r) => setTimeout(r, 0));
    expect(t.refreshCalls).toHaveLength(1); // only pushAll's call
    t.servers.add(A);
    await t.pusher.pushAll();
    t.pusher.forget();
    expect(t.timers.at(-1)!.disposed).toBe(true);
  });

  it('after dispose, an in-flight pushAll neither sends nor re-arms', async () => {
    const t = setup([A]);
    await t.sessions.write(session(A, 'a'));
    const pending = t.pusher.pushAll();
    t.pusher.dispose();
    await pending;
    expect(t.sent).toEqual([]);
    expect(t.timers).toEqual([]);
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
