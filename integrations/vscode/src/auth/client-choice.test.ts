import { describe, expect, it } from 'vitest';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import { SECRET_KEYS } from '../constants';
import { chooseClient, readStoredDcr, writeStoredDcr } from './client-choice';
import type { AuthServerMetadata } from './metadata';

const ID = 'abcdefghijklmnopqrstuvwx';
const VSCODE = 'vscode://qualor.qualor-vscode/auth';
const TRAE = 'trae://qualor.qualor-vscode/auth';

const metadata = (over: Partial<AuthServerMetadata> = {}): AuthServerMetadata => ({
  issuer: 'https://q.example.com',
  authorizationEndpoint: 'https://q.example.com/oauth/authorize',
  tokenEndpoint: 'https://q.example.com/oauth/token',
  revocationEndpoint: 'https://q.example.com/oauth/revoke',
  registrationEndpoint: 'https://q.example.com/oauth/register',
  cimdSupported: true,
  ...over,
});

const base = {
  redirectUri: VSCODE,
  installId: ID,
  storedDcr: null,
  preferDcr: false,
  appName: 'Cursor',
};

describe('chooseClient', () => {
  it('uses the per-install CIMD id when the server accepts CIMD and the redirect URI is in the document', () =>
    expect(chooseClient({ ...base, metadata: metadata() })).toEqual({
      kind: 'cimd',
      clientId: `https://qualor.dev/clients/vscode/${ID}.json`,
    }));

  it("registers when the editor's redirect URI is not in the document", () =>
    expect(chooseClient({ ...base, redirectUri: TRAE, metadata: metadata() })).toEqual({
      kind: 'register',
    }));

  it('registers when the server does not accept CIMD', () =>
    expect(chooseClient({ ...base, metadata: metadata({ cimdSupported: false }) })).toEqual({
      kind: 'register',
    }));

  it('uses a personal token when neither CIMD nor DCR can serve this editor', () => {
    const none = metadata({ cimdSupported: false, registrationEndpoint: null });
    expect(chooseClient({ ...base, metadata: none })).toEqual({
      kind: 'token',
      reason: 'Cursor cannot use browser sign-in with this server.',
    });
    expect(
      chooseClient({
        ...base,
        redirectUri: TRAE,
        metadata: metadata({ registrationEndpoint: null }),
      }),
    ).toMatchObject({ kind: 'token' });
  });

  it('reuses a stored registration with the same redirect URI and registers again for another one', () => {
    const stored = { clientId: 'dcr-1', redirectUri: TRAE };
    expect(
      chooseClient({ ...base, redirectUri: TRAE, storedDcr: stored, metadata: metadata() }),
    ).toEqual({ kind: 'dcr', clientId: 'dcr-1' });
    expect(chooseClient({ ...base, storedDcr: stored, metadata: metadata() })).toMatchObject({
      kind: 'cimd',
    });
    expect(
      chooseClient({
        ...base,
        redirectUri: 'cursor://qualor.qualor-vscode/auth',
        storedDcr: stored,
        metadata: metadata({ cimdSupported: false }),
      }),
    ).toEqual({ kind: 'register' });
  });

  it('uses the stored registration when preferDcr is set and the redirect URI matches', () =>
    expect(
      chooseClient({
        ...base,
        preferDcr: true,
        storedDcr: { clientId: 'dcr-9', redirectUri: VSCODE },
        metadata: metadata(),
      }),
    ).toEqual({ kind: 'dcr', clientId: 'dcr-9' }));

  it('prefers a stored or new registration once the user asked for it', () => {
    const stored = { clientId: 'dcr-1', redirectUri: VSCODE };
    expect(
      chooseClient({ ...base, preferDcr: true, storedDcr: stored, metadata: metadata() }),
    ).toEqual({ kind: 'dcr', clientId: 'dcr-1' });
    expect(chooseClient({ ...base, preferDcr: true, metadata: metadata() })).toEqual({
      kind: 'register',
    });
    expect(
      chooseClient({
        ...base,
        preferDcr: true,
        metadata: metadata({ registrationEndpoint: null }),
      }),
    ).toMatchObject({ kind: 'cimd' });
  });
});

describe('stored DCR client', () => {
  const server = 'https://q.example.com/qualor';

  it('is stored under the server origin', async () => {
    const store = new FakeSecretStore();
    expect(await readStoredDcr(store, server)).toBeNull();
    await writeStoredDcr(store, server, { clientId: 'c1', redirectUri: VSCODE });
    expect(store.data.has(SECRET_KEYS.dcr('https://q.example.com'))).toBe(true);
    expect(await readStoredDcr(store, 'https://q.example.com')).toEqual({
      clientId: 'c1',
      redirectUri: VSCODE,
    });
  });

  it('reads a value of the wrong shape as null', async () => {
    const store = new FakeSecretStore();
    const key = SECRET_KEYS.dcr('https://q.example.com');
    const bad = ['not json', '[]', 'null', '{"clientId":1,"redirectUri":"x"}', '{"clientId":"a"}'];
    for (const value of bad) {
      await store.store(key, value);
      expect(await readStoredDcr(store, server)).toBeNull();
    }
  });
});
