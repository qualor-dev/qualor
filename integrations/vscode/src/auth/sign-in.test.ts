import { afterEach, describe, expect, it } from 'vitest';
import {
  startFakeQualor,
  type FakeQualor,
  type FakeQualorOptions,
} from '../../test/helpers/fake-qualor';
import { FakePrompts } from '../../test/helpers/fake-prompts';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import { HttpError, serverHttp, type HttpFn, type HttpRequest } from '../http';
import { PendingSignIns } from './authorize';
import { readStoredDcr } from './client-choice';
import { cimdClientId, installId } from './install-id';
import { SessionStore } from './session-store';
import { SignIn } from './sign-in';

const REDIRECT = 'vscode://qualor.qualor-vscode/auth';
const PAT = `qlr_pat_${'a'.repeat(32)}`;
const REGISTER = 'Register this editor with the server';
const USE_PAT = 'Use a personal access token';

let fake: FakeQualor | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

interface RigOptions {
  fake?: FakeQualorOptions;
  redirectUri?: string;
  webUi?: boolean;
  timeoutMs?: number;
  /** Wraps the http function: may throw to simulate a transport failure. */
  intercept?: (
    req: HttpRequest,
    next: HttpFn,
  ) => Promise<ReturnType<HttpFn> extends Promise<infer R> ? R : never>;
}

async function rig(o: RigOptions = {}) {
  const server = await startFakeQualor(o.fake);
  fake = server;
  const secrets = new FakeSecretStore();
  const sessions = new SessionStore(secrets);
  const pending = new PendingSignIns(Date.now);
  const prompts = new FakePrompts();
  const seen: string[] = [];
  const real = serverHttp(server.url, { caFile: null, userAgent: 'test' });
  const http: HttpFn = (req) => {
    seen.push(req.url);
    return o.intercept ? o.intercept(req, real) : real(req);
  };
  const signIn = new SignIn({
    secrets,
    sessions,
    pending,
    prompts,
    http: () => http,
    redirectUri: () => Promise.resolve(o.redirectUri ?? REDIRECT),
    webUi: o.webUi ?? false,
    appName: 'Visual Studio Code',
    now: Date.now,
    ...(o.timeoutMs !== undefined ? { timeoutMs: o.timeoutMs } : {}),
  });
  /** Plays the browser: the user approves and the callback URI reaches the extension. */
  const approve = (url: string, code = 'CODE'): void => {
    const q = new URL(url).searchParams;
    server.expectCode(code, {
      challenge: q.get('code_challenge') ?? '',
      clientId: q.get('client_id') ?? '',
      redirectUri: q.get('redirect_uri') ?? '',
    });
    pending.deliver(
      `code=${code}&state=${q.get('state') ?? ''}&iss=${encodeURIComponent(server.url)}`,
    );
  };
  return { server, secrets, sessions, pending, prompts, seen, signIn, approve };
}

const stateOf = (url: string): string => new URL(url).searchParams.get('state') ?? '';

describe('SignIn', () => {
  it('signs in through the browser with the per-install client id', async () => {
    const r = await rig();
    r.prompts.onOpen = (u) => r.approve(u);
    const session = await r.signIn.run(r.server.url);
    const id = await installId(r.secrets);
    expect(session).toMatchObject({
      kind: 'oauth',
      serverUrl: r.server.url,
      clientId: cimdClientId(id),
      account: { id: 'u-oauth', label: 'Ada' },
      issuer: r.server.url,
      tokenEndpoint: `${r.server.url}/oauth/token`,
      revocationEndpoint: `${r.server.url}/oauth/revoke`,
    });
    expect(new URL(r.prompts.opened[0] ?? '').searchParams.get('client_id')).toBe(cimdClientId(id));
    expect(await r.sessions.read(r.server.url)).toEqual(session);
    expect(r.prompts.infos).toContain(`Signed in to ${new URL(r.server.url).host} as Ada.`);
    expect(r.prompts.progressTitles).toEqual([
      `Signing in to ${new URL(r.server.url).host} in your browser…`,
    ]);
    expect(r.server.grant.accessValid(session?.accessToken ?? '', Date.now())).toBe(true);
  });

  it('signs in through the browser to a server under a path prefix', async () => {
    const r = await rig({ fake: { basePath: '/qualor' } });
    r.prompts.onOpen = (u) => r.approve(u);
    const session = await r.signIn.run(r.server.url);
    expect(r.server.url).toMatch(/\/qualor$/);
    expect(session).toMatchObject({
      kind: 'oauth',
      serverUrl: r.server.url,
      issuer: r.server.url,
      tokenEndpoint: `${r.server.url}/oauth/token`,
      account: { id: 'u-oauth', label: 'Ada' },
    });
    expect(r.server.requests[0]?.path).toBe('/.well-known/oauth-authorization-server/qualor');
    expect(r.prompts.callsOf('inputBox')).toEqual([]);
    expect(r.prompts.infos).toEqual([`Signed in to ${new URL(r.server.url).host} as Ada.`]);
    expect(await r.sessions.read(r.server.url)).toEqual(session);
  });

  it('never sends a request to a host other than the server', async () => {
    const r = await rig({ fake: { dcr: true } });
    r.prompts.onOpen = (u) => r.approve(u);
    await r.signIn.run(r.server.url);
    expect(r.seen.length).toBeGreaterThan(0);
    expect(r.seen.every((u) => u.startsWith(r.server.url))).toBe(true);
    expect(r.prompts.opened.every((u) => u.startsWith(r.server.url))).toBe(true);
  });

  it('goes straight to a personal token when OAuth is off', async () => {
    const r = await rig({ fake: { oauth: 'off' } });
    r.server.addPersonalToken(PAT, { id: 'u1', username: 'grace', displayName: null });
    r.prompts.inputAnswers.push(PAT);
    const session = await r.signIn.run(r.server.url);
    const host = new URL(r.server.url).host;
    const [input] = r.prompts.callsOf('inputBox')[0] ?? [];
    expect(input).toMatchObject({
      prompt: `Personal access token for ${host}`,
      placeHolder: 'qlr_pat_…',
      password: true,
    });
    expect(session).toMatchObject({
      kind: 'pat',
      accessToken: PAT,
      refreshToken: null,
      expiresAt: null,
      clientId: null,
      account: { id: 'u1', label: 'grace' },
    });
    expect(r.prompts.infos[0]).toBe(`${host} does not offer browser sign-in.`);
    expect(r.prompts.infos).toContain(`Signed in to ${host} as grace.`);
    expect(r.prompts.opened).toEqual([]);
    expect(await r.sessions.read(r.server.url)).toEqual(session);
  });

  it('goes straight to a personal token on a server without OAuth for the API', async () => {
    const r = await rig({ fake: { oauth: 'mcp-only', version: '1.1.0' } });
    r.server.addPersonalToken(PAT, { id: 'u1', username: 'grace', displayName: 'Grace' });
    r.prompts.inputAnswers.push(PAT);
    const session = await r.signIn.run(r.server.url);
    expect(session?.kind).toBe('pat');
    expect(r.prompts.opened).toEqual([]);
  });

  it('uses a personal token in the browser-only editor without asking the server for OAuth', async () => {
    const r = await rig({ webUi: true });
    r.server.addPersonalToken(PAT, { id: 'u1', username: 'grace', displayName: 'Grace' });
    r.prompts.inputAnswers.push(PAT);
    const session = await r.signIn.run(r.server.url);
    expect(session?.kind).toBe('pat');
    expect(r.server.requests.some((q) => q.path.includes('.well-known'))).toBe(false);
  });

  it('checks the token format in the input box', async () => {
    const r = await rig({ fake: { oauth: 'off' } });
    r.prompts.inputAnswers.push(undefined);
    expect(await r.signIn.run(r.server.url)).toBeNull();
    const [input] = r.prompts.callsOf('inputBox')[0] ?? [];
    const validate = (input as { validate: (v: string) => string | null }).validate;
    expect(validate(PAT)).toBeNull();
    expect(validate('abc')).toBe('This is not a Qualor personal access token.');
    expect(await r.sessions.list()).toEqual([]);
  });

  it('accepts a pasted token with a trailing newline, and stores it trimmed', async () => {
    const r = await rig({ fake: { oauth: 'off' } });
    r.server.addPersonalToken(PAT, { id: 'u1', username: 'grace', displayName: null });
    r.prompts.inputAnswers.push(` ${PAT}\n`);
    const session = await r.signIn.run(r.server.url);
    const [input] = r.prompts.callsOf('inputBox')[0] ?? [];
    const validate = (input as { validate: (v: string) => string | null }).validate;
    expect(validate(`${PAT}\n`)).toBeNull();
    expect(validate(` ${PAT}\r\n`)).toBeNull();
    expect(session?.accessToken).toBe(PAT);
  });

  it('stores nothing when the server refuses the personal token', async () => {
    const r = await rig({ fake: { oauth: 'off' } });
    r.prompts.inputAnswers.push(PAT);
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(r.prompts.errors).toEqual(['The server refused this token.']);
    expect(await r.sessions.list()).toEqual([]);
  });

  it('offers registration and a token when the browser sign-in did not finish', async () => {
    const r = await rig({ fake: { dcr: true } });
    r.prompts.progressCancels.push(true);
    r.prompts.chooseAnswers.push(undefined);
    expect(await r.signIn.run(r.server.url)).toBeNull();
    const host = new URL(r.server.url).host;
    expect(r.prompts.callsOf('choose')).toEqual([
      [`Sign-in to ${host} did not finish.`, [REGISTER, USE_PAT]],
    ]);
    expect(await r.sessions.list()).toEqual([]);
    // The wait was aborted: a late callback finds no entry.
    expect(r.pending.deliver(`code=X&state=${stateOf(r.prompts.opened[0] ?? '')}`)).toEqual({
      result: 'ignored',
      reason: 'unknown-state',
    });
  });

  it('does not offer registration when the server has no registration endpoint', async () => {
    const r = await rig({ fake: { dcr: false } });
    r.prompts.progressCancels.push(true);
    r.prompts.chooseAnswers.push(undefined);
    await r.signIn.run(r.server.url);
    expect(r.prompts.callsOf('choose')[0]?.[1]).toEqual([USE_PAT]);
  });

  it('registers by DCR when the user picks it, and keeps the registration', async () => {
    const r = await rig({ fake: { dcr: true } });
    r.prompts.progressCancels.push(true, false);
    r.prompts.chooseAnswers.push(REGISTER);
    r.prompts.onOpen = (u) => {
      if (r.prompts.opened.length === 2) r.approve(u);
    };
    const session = await r.signIn.run(r.server.url);
    const register = r.server.requests.find((q) => q.path === '/oauth/register');
    expect(register?.json).toMatchObject({ redirect_uris: [REDIRECT] });
    expect(session).toMatchObject({ kind: 'oauth', clientId: 'dcr-client-1' });
    expect(new URL(r.prompts.opened[1] ?? '').searchParams.get('client_id')).toBe('dcr-client-1');
    expect(await readStoredDcr(r.secrets, r.server.url)).toEqual({
      clientId: 'dcr-client-1',
      redirectUri: REDIRECT,
    });
    expect(r.secrets.data.has(`qualor.dcr.${r.server.url}`)).toBe(true);
  });

  it('uses a personal token after the browser sign-in when the user picks it', async () => {
    const r = await rig({ fake: { dcr: true } });
    r.server.addPersonalToken(PAT, { id: 'u1', username: 'grace', displayName: null });
    r.prompts.progressCancels.push(true);
    r.prompts.chooseAnswers.push(USE_PAT);
    r.prompts.inputAnswers.push(PAT);
    const session = await r.signIn.run(r.server.url);
    expect(session?.kind).toBe('pat');
  });

  it('registers by DCR right away for an editor with another uriScheme', async () => {
    const trae = 'trae://qualor.qualor-vscode/auth';
    const r = await rig({ fake: { dcr: true }, redirectUri: trae });
    r.prompts.onOpen = (u) => r.approve(u);
    const session = await r.signIn.run(r.server.url);
    expect(session).toMatchObject({ kind: 'oauth', clientId: 'dcr-client-1' });
    expect(r.prompts.opened.some((u) => u.includes('qualor.dev'))).toBe(false);
    expect(r.server.requests.find((q) => q.path === '/oauth/register')?.json).toMatchObject({
      redirect_uris: [trae],
    });
    expect(r.prompts.callsOf('choose')).toEqual([]);
  });

  it('uses a personal token for another uriScheme when the server has no registration', async () => {
    const r = await rig({ fake: { dcr: false }, redirectUri: 'trae://qualor.qualor-vscode/auth' });
    r.server.addPersonalToken(PAT, { id: 'u1', username: 'grace', displayName: null });
    r.prompts.inputAnswers.push(PAT);
    const session = await r.signIn.run(r.server.url);
    expect(session?.kind).toBe('pat');
    expect(r.prompts.infos[0]).toBe(
      'Visual Studio Code cannot use browser sign-in with this server.',
    );
    expect(r.prompts.opened).toEqual([]);
  });

  it('times out after the configured wait and leaves nothing behind', async () => {
    const r = await rig({ fake: { dcr: true }, timeoutMs: 30 });
    r.prompts.chooseAnswers.push(undefined);
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(r.prompts.callsOf('choose')[0]?.[1]).toEqual([REGISTER, USE_PAT]);
    expect(r.pending.deliver(`code=X&state=${stateOf(r.prompts.opened[0] ?? '')}`)).toMatchObject({
      result: 'ignored',
      reason: 'unknown-state',
    });
  });

  it('shows the text of an error answer, then offers the choice', async () => {
    const r = await rig({ fake: { dcr: true } });
    r.prompts.chooseAnswers.push(undefined);
    r.prompts.onOpen = (u) => {
      r.pending.deliver(
        `error=access_denied&error_description=Nope&state=${stateOf(u)}&iss=${encodeURIComponent(r.server.url)}`,
      );
    };
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(r.prompts.errors).toEqual(['Nope']);
    expect(r.prompts.callsOf('choose')).toHaveLength(1);
    expect(await r.sessions.list()).toEqual([]);
  });

  it('treats a browser that cannot be opened like an unfinished sign-in', async () => {
    const r = await rig();
    r.prompts.openResult = false;
    r.prompts.chooseAnswers.push(undefined);
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(r.prompts.errors).toEqual(['The browser could not be opened.']);
    expect(r.prompts.callsOf('choose')).toHaveLength(1);
  });

  it('stores nothing when the token exchange fails', async () => {
    const r = await rig();
    // A code the server never issued: the exchange answers invalid_grant.
    r.prompts.onOpen = (u) => {
      r.pending.deliver(`code=FORGED&state=${stateOf(u)}&iss=${encodeURIComponent(r.server.url)}`);
    };
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(r.prompts.errors).toEqual(['The sign-in is no longer valid.']);
    expect(await r.sessions.list()).toEqual([]);
    expect([...r.secrets.data.keys()].some((k) => k.startsWith('qualor.session'))).toBe(false);
  });

  it('checks PKCE: a wrong verifier gets no tokens', async () => {
    const r = await rig();
    r.prompts.onOpen = (u) => {
      r.server.expectCode('CODE', {
        challenge: 'not-the-challenge',
        clientId: new URL(u).searchParams.get('client_id') ?? '',
        redirectUri: REDIRECT,
      });
      r.pending.deliver(`code=CODE&state=${stateOf(u)}&iss=${encodeURIComponent(r.server.url)}`);
    };
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(await r.sessions.list()).toEqual([]);
  });

  it('falls back to a personal token with the message when the metadata cannot be read', async () => {
    const r = await rig({
      intercept: (req, next) =>
        req.url.includes('.well-known')
          ? Promise.reject(new HttpError('unreachable', 'Cannot reach 127.0.0.1 (ECONNRESET)'))
          : next(req),
    });
    r.server.addPersonalToken(PAT, { id: 'u1', username: 'grace', displayName: null });
    r.prompts.inputAnswers.push(PAT);
    const session = await r.signIn.run(r.server.url);
    expect(session?.kind).toBe('pat');
    expect(r.prompts.infos[0]).toBe('Cannot reach 127.0.0.1 (ECONNRESET)');
  });

  it('ends with the message when a later request fails in transport', async () => {
    const r = await rig({
      intercept: (req, next) =>
        req.url.endsWith('/oauth/token')
          ? Promise.reject(new HttpError('timeout', '127.0.0.1 did not answer in time'))
          : next(req),
    });
    r.prompts.onOpen = (u) => r.approve(u);
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(r.prompts.errors).toEqual(['127.0.0.1 did not answer in time']);
    expect(await r.sessions.list()).toEqual([]);
    expect(r.prompts.callsOf('choose')).toEqual([]);
  });

  it('ends with the message when the registration cannot be reached', async () => {
    const r = await rig({
      fake: { dcr: true },
      redirectUri: 'trae://qualor.qualor-vscode/auth',
      intercept: (req, next) =>
        req.url.endsWith('/oauth/register')
          ? Promise.reject(new HttpError('unreachable', 'Cannot reach 127.0.0.1 (ECONNRESET)'))
          : next(req),
    });
    expect(await r.signIn.run(r.server.url)).toBeNull();
    expect(r.prompts.errors).toEqual(['Cannot reach 127.0.0.1 (ECONNRESET)']);
  });

  it('never puts a token, code or verifier in a message', async () => {
    const r = await rig();
    r.prompts.onOpen = (u) => r.approve(u);
    const session = await r.signIn.run(r.server.url);
    const shown = [...r.prompts.infos, ...r.prompts.errors, ...r.prompts.progressTitles].join('\n');
    expect(shown).not.toContain(session?.accessToken ?? 'x');
    expect(shown).not.toContain(session?.refreshToken ?? 'x');
    expect(shown).not.toContain('CODE');
  });
});
