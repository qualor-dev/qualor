import { describe, expect, it, vi } from 'vitest';
import type { AuthenticationProvider } from 'vscode';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import { QualorAuthProvider, type AuthProviderDeps } from './provider';
import { SessionStore, type StoredSession } from './session-store';

/** The one part of `vscode` the provider uses. */
vi.mock('vscode', () => ({
  EventEmitter: class<T> {
    private readonly listeners = new Set<(e: T) => void>();
    event = (listener: (e: T) => void) => {
      this.listeners.add(listener);
      return { dispose: () => this.listeners.delete(listener) };
    };
    fire(e: T): void {
      for (const listener of this.listeners) listener(e);
    }
    dispose(): void {
      this.listeners.clear();
    }
  },
}));

const OAUTH: StoredSession = {
  serverUrl: 'https://q.example.com',
  kind: 'oauth',
  accessToken: `qlr_oat_${'1'.repeat(32)}`,
  refreshToken: `qlr_ort_${'1'.repeat(32)}`,
  expiresAt: 1,
  clientId: 'cid',
  issuer: 'https://q.example.com',
  tokenEndpoint: 'https://q.example.com/oauth/token',
  revocationEndpoint: 'https://q.example.com/oauth/revoke',
  account: { id: 'u1', label: 'Ada' },
  createdAt: 1,
};
const PAT: StoredSession = {
  ...OAUTH,
  serverUrl: 'http://127.0.0.1:9000',
  kind: 'pat',
  accessToken: `qlr_pat_${'2'.repeat(32)}`,
  refreshToken: null,
  clientId: null,
  issuer: null,
  tokenEndpoint: null,
  revocationEndpoint: null,
};

function setup(signedIn: StoredSession | null = PAT) {
  const sessions = new SessionStore(new FakeSecretStore());
  const signedOut: string[] = [];
  const provider = new QualorAuthProvider({
    sessions,
    signIn: async () => {
      if (signedIn !== null) await sessions.write(signedIn);
      return signedIn;
    },
    signOut: async (serverUrl) => {
      signedOut.push(serverUrl);
      await sessions.remove(serverUrl);
    },
  });
  /** What VS Code sees: it calls createSession with the requested scopes. */
  const asVsCode: AuthenticationProvider = provider;
  return { sessions, provider, asVsCode, signedOut };
}

/** No token of either session anywhere in what the provider gave VS Code. */
function expectNoToken(value: unknown): void {
  const text = JSON.stringify(value);
  for (const token of [OAUTH.accessToken, OAUTH.refreshToken ?? '', PAT.accessToken]) {
    expect(text).not.toContain(token);
  }
  expect(text).not.toMatch(/qlr_/);
}

describe('QualorAuthProvider', () => {
  it('lists every signed-in server for the Accounts menu, without a token', async () => {
    const { sessions, provider } = setup();
    await sessions.write(OAUTH);
    await sessions.write(PAT);
    const listed = await provider.getSessions();
    expect(listed.map((s) => [s.id, s.account.label, s.accessToken])).toEqual([
      ['https://q.example.com', 'Ada (q.example.com)', ''],
      ['http://127.0.0.1:9000', 'Ada (127.0.0.1:9000)', ''],
    ]);
    expectNoToken(listed);
    expect(await provider.getSessions(['api:read'])).toHaveLength(1);
  });

  it('signs in for createSession and returns the entry without a token', async () => {
    const { asVsCode } = setup(PAT);
    const created = await asVsCode.createSession(['api:read']);
    expect(created).toMatchObject({ id: PAT.serverUrl, accessToken: '', scopes: [] });
    expectNoToken(created);
  });

  it('asks the sign-in flow for a session without naming a server', async () => {
    const calls: unknown[][] = [];
    const deps: AuthProviderDeps = {
      sessions: new SessionStore(new FakeSecretStore()),
      signIn: (...args: unknown[]) => {
        calls.push(args);
        return Promise.resolve(PAT);
      },
      signOut: () => Promise.resolve(),
    };
    await new QualorAuthProvider(deps).createSession();
    expect(calls).toEqual([[]]);
    // No caller can hand the flow a server: that would skip the choice and the confirmation.
    const withServer = (): unknown =>
      // @ts-expect-error signIn takes no server
      deps.signIn(PAT.serverUrl);
    expect(withServer).toBeTypeOf('function');
  });

  it('fails createSession when the sign-in did not finish', async () => {
    const { asVsCode } = setup(null);
    await expect(asVsCode.createSession([])).rejects.toThrow('Sign-in did not finish.');
  });

  it('signs out for removeSession', async () => {
    const { sessions, provider, signedOut } = setup();
    await sessions.write(PAT);
    await provider.removeSession(PAT.serverUrl);
    expect(signedOut).toEqual([PAT.serverUrl]);
  });

  it('reports added, then removed, with no token in the events', async () => {
    const { sessions, provider } = setup();
    const events: unknown[] = [];
    provider.onDidChangeSessions((e) => events.push(e));
    await sessions.write(OAUTH);
    await provider.fire(OAUTH.serverUrl);
    await sessions.write({ ...OAUTH, accessToken: `qlr_oat_${'9'.repeat(32)}` });
    await provider.fire(OAUTH.serverUrl); // a refresh shows nothing new
    await sessions.remove(OAUTH.serverUrl);
    await provider.fire(OAUTH.serverUrl);
    expect(events).toEqual([
      { added: [expect.objectContaining({ id: OAUTH.serverUrl })], removed: [], changed: [] },
      { added: [], removed: [expect.objectContaining({ id: OAUTH.serverUrl })], changed: [] },
    ]);
    expectNoToken(events);
  });
});
