import { afterEach, describe, expect, it } from 'vitest';
import { startFakeQualor, type FakeQualor } from '../../test/helpers/fake-qualor';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import { HttpError, serverHttp, type HttpFn } from '../http';
import { writeStoredDcr } from './client-choice';
import { installId } from './install-id';
import { SessionStore, type StoredSession } from './session-store';
import { signOut } from './sign-out';

let fake: FakeQualor | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

const oauthSession = (serverUrl: string, refreshToken: string): StoredSession => ({
  serverUrl,
  kind: 'oauth',
  accessToken: `qlr_oat_${'a'.repeat(32)}`,
  refreshToken,
  expiresAt: Date.now() + 3_600_000,
  clientId: 'cid',
  issuer: serverUrl,
  tokenEndpoint: `${serverUrl}/oauth/token`,
  revocationEndpoint: `${serverUrl}/oauth/revoke`,
  account: { id: 'u1', label: 'Ada' },
  createdAt: Date.now(),
});

describe('signOut', () => {
  it('revokes the refresh token and deletes the session', async () => {
    fake = await startFakeQualor();
    const url = fake.url;
    const issued = fake.grant.issue();
    const sessions = new SessionStore(new FakeSecretStore());
    await sessions.write(oauthSession(url, issued.refreshToken));
    const http = serverHttp(url, { caFile: null, userAgent: 'test' });
    const outcome = await signOut(url, { sessions, http: () => http });
    expect(outcome).toEqual({ removed: true, revoked: true, kind: 'oauth' });
    expect(await sessions.read(url)).toBeNull();
    expect(fake.grant.revoked).toBe(true);
    const revoke = fake.requests.find((r) => r.path === '/oauth/revoke');
    expect(revoke).toMatchObject({
      method: 'POST',
      form: { token: '[redacted]', token_type_hint: 'refresh_token', client_id: 'cid' },
    });
  });

  it('deletes the session when the server cannot be reached', async () => {
    const sessions = new SessionStore(new FakeSecretStore());
    const url = 'http://127.0.0.1:9';
    await sessions.write(oauthSession(url, `qlr_ort_${'b'.repeat(32)}`));
    const http: HttpFn = () => Promise.reject(new HttpError('unreachable', 'Cannot reach'));
    const outcome = await signOut(url, { sessions, http: () => http });
    expect(outcome).toEqual({ removed: true, revoked: false, kind: 'oauth' });
    expect(await sessions.read(url)).toBeNull();
  });

  it('deletes a personal token session without calling the server', async () => {
    const sessions = new SessionStore(new FakeSecretStore());
    const url = 'https://q.example.com';
    await sessions.write({
      ...oauthSession(url, 'x'),
      kind: 'pat',
      accessToken: `qlr_pat_${'a'.repeat(32)}`,
      refreshToken: null,
      expiresAt: null,
      clientId: null,
      issuer: null,
      tokenEndpoint: null,
      revocationEndpoint: null,
    });
    let calls = 0;
    const http: HttpFn = () => {
      calls += 1;
      return Promise.reject(new Error('unexpected'));
    };
    const outcome = await signOut(url, { sessions, http: () => http });
    expect(outcome).toEqual({ removed: true, revoked: false, kind: 'pat' });
    expect(calls).toBe(0);
    expect(await sessions.read(url)).toBeNull();
  });

  it('answers removed false when there is no session', async () => {
    const sessions = new SessionStore(new FakeSecretStore());
    const outcome = await signOut('https://q.example.com', {
      sessions,
      http: () => () => Promise.reject(new Error('unexpected')),
    });
    expect(outcome).toEqual({ removed: false, revoked: false, kind: null });
  });

  it('keeps the install id and the registration', async () => {
    const secrets = new FakeSecretStore();
    const sessions = new SessionStore(secrets);
    const url = 'https://q.example.com';
    const id = await installId(secrets);
    await writeStoredDcr(secrets, url, { clientId: 'dcr-1', redirectUri: 'vscode://x/auth' });
    await sessions.write(oauthSession(url, `qlr_ort_${'b'.repeat(32)}`));
    await signOut(url, { sessions, http: () => () => Promise.reject(new Error('down')) });
    expect(await installId(secrets)).toBe(id);
    expect(secrets.data.get('qualor.dcr.https://q.example.com')).toContain('dcr-1');
  });
});
