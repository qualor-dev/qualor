import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  authorizeUrl,
  callbackQuery,
  PENDING_TTL_MS,
  PendingSignIns,
  redirectUriOf,
  type PendingSignIn,
} from './authorize';
import type { AuthServerMetadata } from './metadata';

const ISS = 'https://q.example.com';
const metadata: AuthServerMetadata = {
  issuer: ISS,
  authorizationEndpoint: `${ISS}/oauth/authorize`,
  tokenEndpoint: `${ISS}/oauth/token`,
  revocationEndpoint: `${ISS}/oauth/revoke`,
  registrationEndpoint: `${ISS}/oauth/register`,
  cimdSupported: true,
};
const CIMD = 'https://qualor.dev/clients/vscode/abcdefghijklmnopqrstuvwx.json';
const S = 'state-1';
const C = 'challenge-1';
const REDIRECT = 'vscode://qualor.qualor-vscode/auth';

const pending = (over: Partial<PendingSignIn> = {}): PendingSignIn => ({
  serverUrl: ISS,
  issuer: ISS,
  state: S,
  verifier: 'v',
  clientId: CIMD,
  redirectUri: REDIRECT,
  ...over,
});

describe('authorizeUrl', () => {
  const raw = authorizeUrl({
    metadata,
    clientId: CIMD,
    redirectUri: REDIRECT,
    state: S,
    challenge: C,
  });
  it('builds the authorization URL', () => {
    const u = new URL(raw);
    expect(u.origin + u.pathname).toBe(`${ISS}/oauth/authorize`);
    expect(Object.fromEntries(u.searchParams)).toEqual({
      response_type: 'code',
      client_id: CIMD,
      redirect_uri: REDIRECT,
      scope: 'api:read api:write',
      state: S,
      code_challenge: C,
      code_challenge_method: 'S256',
      resource: 'https://q.example.com/api',
    });
  });
  it('encodes spaces as %20, never +', () => {
    expect(raw).toContain('scope=api%3Aread%20api%3Awrite');
    expect(raw).not.toContain('+');
  });
});

describe('PendingSignIns', () => {
  afterEach(() => vi.useRealTimers());
  const q = (o: Record<string, string>) => new URLSearchParams(o).toString();
  const make = (now = () => 1000) => ({
    pend: new PendingSignIns(now),
    ctl: new AbortController(),
  });

  it('hands the code to the sign-in whose state matches, once', async () => {
    const { pend, ctl } = make();
    const p = pend.start(pending(), ctl.signal);
    expect(pend.deliver(`?${q({ state: S, iss: ISS, code: 'abc' })}`)).toEqual({
      result: 'delivered',
    });
    await expect(p).resolves.toEqual({ code: 'abc' });
    expect(pend.deliver(q({ state: S, iss: ISS, code: 'abc' }))).toEqual({
      result: 'ignored',
      reason: 'unknown-state',
    });
  });

  it('ignores a callback with an unknown state and keeps the sign-in waiting', async () => {
    const { pend, ctl } = make();
    const p = pend.start(pending(), ctl.signal);
    expect(pend.deliver(q({ state: 'other', iss: ISS, code: 'x' }))).toEqual({
      result: 'ignored',
      reason: 'unknown-state',
    });
    expect(pend.deliver(q({ code: 'x' }))).toEqual({ result: 'ignored', reason: 'no-state' });
    pend.deliver(q({ state: S, iss: ISS, code: 'good' }));
    await expect(p).resolves.toEqual({ code: 'good' });
  });

  it('never throws, whatever the input', () => {
    const { pend } = make();
    expect(() => pend.deliver('%E0%A4%A&&=&state')).not.toThrow();
    expect(pend.deliver('')).toEqual({ result: 'ignored', reason: 'no-state' });
  });

  it('ignores a callback after ten minutes', async () => {
    let t = 1000;
    const { pend, ctl } = make(() => t);
    const p = pend.start(pending(), ctl.signal);
    const caught = p.catch((e: unknown) => e);
    t += PENDING_TTL_MS + 1;
    expect(pend.deliver(q({ state: S, iss: ISS, code: 'late' }))).toEqual({
      result: 'ignored',
      reason: 'expired',
    });
    expect(String(await caught)).toContain('timed out');
    expect(pend.deliver(q({ state: S, iss: ISS, code: 'late' }))).toEqual({
      result: 'ignored',
      reason: 'unknown-state',
    });
  });

  it('times out by its own timer and forgets the state', async () => {
    vi.useFakeTimers();
    const { pend, ctl } = make();
    const p = pend.start(pending(), ctl.signal);
    const caught = p.catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(PENDING_TTL_MS);
    expect(String(await caught)).toContain('timed out');
    expect(pend.deliver(q({ state: S, iss: ISS, code: 'x' }))).toEqual({
      result: 'ignored',
      reason: 'unknown-state',
    });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('rejects with AbortError on abort and clears the timer', async () => {
    vi.useFakeTimers();
    const { pend, ctl } = make();
    const p = pend.start(pending(), ctl.signal);
    const caught = p.catch((e: unknown) => e);
    ctl.abort();
    expect(await caught).toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
    expect(pend.deliver(q({ state: S, iss: ISS, code: 'x' }))).toMatchObject({ result: 'ignored' });
  });

  it('fails the sign-in when iss names another issuer or is missing', async () => {
    for (const extra of [{ iss: 'https://evil.example.com' }, {}] as Record<string, string>[]) {
      const { pend, ctl } = make();
      const p = pend.start(pending(), ctl.signal);
      pend.deliver(q({ state: S, code: 'c', ...extra }));
      await expect(p).resolves.toEqual({ error: 'The answer came from another server.' });
    }
  });

  it('fails an error answer without iss or from another issuer as from another server, not with its text', async () => {
    for (const extra of [{ iss: 'https://evil.example.com' }, {}] as Record<string, string>[]) {
      const { pend, ctl } = make();
      const p = pend.start(pending(), ctl.signal);
      pend.deliver(
        q({
          state: S,
          error: 'access_denied',
          error_description: 'Sign in again at evil.example.com',
          ...extra,
        }),
      );
      await expect(p).resolves.toEqual({ error: 'The answer came from another server.' });
    }
  });

  it("fails the sign-in with the server's error description", async () => {
    const { pend, ctl } = make();
    const p = pend.start(pending(), ctl.signal);
    pend.deliver(
      q({
        state: S,
        iss: ISS,
        error: 'access_denied',
        error_description: `no\u0000\u001b${'x'.repeat(400)}`,
      }),
    );
    const answer = (await p) as { error: string };
    expect(answer.error).toBe(`no${'x'.repeat(298)}`);

    const second = pend.start(pending({ state: 'S2' }), ctl.signal);
    pend.deliver(q({ state: 'S2', iss: ISS, error: 'access_denied' }));
    await expect(second).resolves.toEqual({
      error: 'The server refused the sign-in (access_denied).',
    });
  });

  it('a new sign-in to the same server replaces the waiting one', async () => {
    const { pend, ctl } = make();
    const first = pend.start(pending(), ctl.signal);
    const firstCaught = first.catch((e: unknown) => e);
    const second = pend.start(pending({ state: 'S2' }), ctl.signal);
    expect(await firstCaught).toMatchObject({ name: 'AbortError' });
    expect(pend.deliver(q({ state: S, iss: ISS, code: 'old' }))).toMatchObject({
      reason: 'unknown-state',
    });
    pend.deliver(q({ state: 'S2', iss: ISS, code: 'new' }));
    await expect(second).resolves.toEqual({ code: 'new' });
  });
});

/** What VS Code's Uri.query holds: every run of %XX escapes decoded, '+' left as it is. */
function vscodeQuery(query: string): string {
  return query.replace(/(%[0-9A-Za-z][0-9A-Za-z])+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

/** The query of a callback the server built with URLSearchParams, as the server does. */
function serverQuery(params: Record<string, string>): string {
  return new URLSearchParams(params).toString();
}

describe('callbackQuery', () => {
  it('gives back the values the server wrote, after VS Code decoded the query', () => {
    const params = {
      error: 'access_denied',
      error_description: 'Denied: a & b = c, 100% sure (%41 stays)',
      state: 'Zm9v-bar_baz',
      iss: 'https://q.example.com/qualor',
    };
    const decoded = vscodeQuery(serverQuery(params));
    // The decoded form loses the description and turns %41 into A.
    expect(new URLSearchParams(decoded).get('error_description')).not.toBe(
      params.error_description,
    );
    expect(Object.fromEntries(new URLSearchParams(callbackQuery(decoded)))).toEqual(params);
  });

  it('reads a value escaped with %20 as well as one with +', () => {
    const decoded = vscodeQuery('code=c1&state=s1&error_description=a%20b+c');
    expect(Object.fromEntries(new URLSearchParams(callbackQuery(decoded)))).toEqual({
      code: 'c1',
      state: 's1',
      error_description: 'a b c',
    });
  });

  it('keeps a parameter the server added after the known ones', () => {
    const decoded = vscodeQuery(serverQuery({ code: 'c1', state: 's1', iss: ISS, extra: 'x' }));
    expect(Object.fromEntries(new URLSearchParams(callbackQuery(decoded)))).toEqual({
      code: 'c1',
      state: 's1',
      iss: ISS,
      extra: 'x',
    });
  });

  it('lets deliver find the sign-in and the description', async () => {
    const pend = new PendingSignIns(() => 0);
    const answer = pend.start(pending(), new AbortController().signal);
    const decoded = vscodeQuery(
      serverQuery({ error: 'access_denied', error_description: 'x & y = 5%', state: S, iss: ISS }),
    );
    expect(pend.deliver(callbackQuery(decoded))).toEqual({ result: 'delivered' });
    await expect(answer).resolves.toEqual({ error: 'x & y = 5%' });
  });

  it('never throws: a query it cannot escape again gives an empty one', () => {
    expect(callbackQuery('state=\uD800')).toBe('');
    expect(callbackQuery('')).toBe('');
  });
});

describe('redirectUriOf', () => {
  it('drops the windowId query desktop VS Code adds to its own scheme', () => {
    expect(redirectUriOf(REDIRECT, `${REDIRECT}?windowId=1`)).toBe(REDIRECT);
    expect(redirectUriOf(REDIRECT, `${REDIRECT}?windowId=12`)).toBe(REDIRECT);
    expect(redirectUriOf(REDIRECT, REDIRECT)).toBe(REDIRECT);
    // A fork's own scheme too: its URI is then not one of C3's, and DCR registers it as it is.
    const fork = 'trae://qualor.qualor-vscode/auth';
    expect(redirectUriOf(fork, `${fork}?windowId=3`)).toBe(fork);
  });

  it('leaves every other URI as asExternalUri gave it', () => {
    const forwarded = 'https://example-1234.app.github.dev/callback?windowId=1';
    expect(redirectUriOf(REDIRECT, forwarded)).toBe(forwarded);
    const otherExtension = 'vscode://other.extension/auth?windowId=1';
    expect(redirectUriOf(REDIRECT, otherExtension)).toBe(otherExtension);
    for (const query of ['windowId=1&x=2', 'x=2&windowId=1', 'other=1', 'windowid=1', 'windowId']) {
      expect(redirectUriOf(REDIRECT, `${REDIRECT}?${query}`)).toBe(`${REDIRECT}?${query}`);
    }
    expect(redirectUriOf(REDIRECT, `${REDIRECT}/more?windowId=1`)).toBe(
      `${REDIRECT}/more?windowId=1`,
    );
  });
});
