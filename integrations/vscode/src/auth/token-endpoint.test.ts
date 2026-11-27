import { describe, expect, it } from 'vitest';
import { HttpError, type HttpFn, type HttpRequest } from '../http';
import type { AuthServerMetadata } from './metadata';
import { exchangeCode, refreshTokens, revokeRefreshToken } from './token-endpoint';

const ISS = 'https://q.example.com';
const metadata: AuthServerMetadata = {
  issuer: ISS,
  authorizationEndpoint: `${ISS}/oauth/authorize`,
  tokenEndpoint: `${ISS}/oauth/token`,
  revocationEndpoint: `${ISS}/oauth/revoke`,
  registrationEndpoint: null,
  cimdSupported: true,
};
const AT = `qlr_oat_${'a'.repeat(32)}`;
const RT = `qlr_ort_${'b'.repeat(32)}`;
const good = { access_token: AT, refresh_token: RT, expires_in: 3600, scope: 'api:read api:write' };

function fake(status: number, body: unknown): { http: HttpFn; seen: HttpRequest[] } {
  const seen: HttpRequest[] = [];
  return {
    seen,
    http: (req) => {
      seen.push(req);
      return Promise.resolve({
        status,
        headers: {},
        body: typeof body === 'string' ? body : JSON.stringify(body),
      });
    },
  };
}

const p = {
  metadata,
  clientId: 'cid',
  code: 'CODE',
  verifier: 'VER',
  redirectUri: 'vscode://x/auth',
};

describe('token endpoint', () => {
  it('exchanges a code with the verifier, redirect URI and resource', async () => {
    const { http, seen } = fake(200, good);
    const res = await exchangeCode(p, http, () => 1000);
    expect(seen[0]).toMatchObject({ method: 'POST', url: `${ISS}/oauth/token` });
    expect(seen[0]?.form).toEqual({
      grant_type: 'authorization_code',
      code: 'CODE',
      code_verifier: 'VER',
      client_id: 'cid',
      redirect_uri: 'vscode://x/auth',
      resource: `${ISS}/api`,
    });
    expect(res).toEqual({
      ok: true,
      tokens: {
        accessToken: AT,
        refreshToken: RT,
        expiresAt: 3_601_000,
        scopes: ['api:read', 'api:write'],
      },
    });
  });

  it('refreshes with the refresh token, client id and resource', async () => {
    const { http, seen } = fake(200, good);
    const res = await refreshTokens(
      { tokenEndpoint: `${ISS}/oauth/token`, issuer: ISS, clientId: 'cid', refreshToken: RT },
      http,
      () => 0,
    );
    expect(seen[0]?.form).toEqual({
      grant_type: 'refresh_token',
      refresh_token: RT,
      client_id: 'cid',
      resource: `${ISS}/api`,
    });
    expect(res.ok).toBe(true);
  });

  it('refuses tokens that are not Qualor OAuth tokens or lack api:read', async () => {
    const bodies: unknown[] = [
      { ...good, access_token: `qlr_pat_${'a'.repeat(32)}` },
      { ...good, refresh_token: 'nope' },
      { ...good, scope: 'api:write' },
      { ...good, scope: undefined },
      { ...good, expires_in: 'soon' },
      '<html>not json</html>',
    ];
    for (const body of bodies) {
      const res = await exchangeCode(p, fake(200, body).http, () => 0);
      expect(res).toMatchObject({ ok: false, error: 'other' });
      const text = JSON.stringify(res);
      expect(text).not.toContain(AT);
      expect(text).not.toContain(RT);
      expect(text).not.toContain('html');
    }
  });

  it('maps 400 invalid_grant and invalid_client', async () => {
    expect(
      await exchangeCode(p, fake(400, { error: 'invalid_grant' }).http, () => 0),
    ).toMatchObject({
      ok: false,
      error: 'invalid_grant',
    });
    expect(
      await exchangeCode(p, fake(401, { error: 'invalid_client' }).http, () => 0),
    ).toMatchObject({
      ok: false,
      error: 'invalid_client',
    });
    expect(await exchangeCode(p, fake(500, 'boom CODE').http, () => 0)).toMatchObject({
      ok: false,
      error: 'other',
      message: 'The server refused the token request (HTTP 500).',
    });
  });

  it('lets a transport failure propagate', async () => {
    const http: HttpFn = () =>
      Promise.reject(new HttpError('timeout', 'q.example.com did not answer in time'));
    await expect(exchangeCode(p, http, () => 0)).rejects.toBeInstanceOf(HttpError);
  });

  it('revokes the refresh token with its type hint', async () => {
    const { http, seen } = fake(200, {});
    const args = { revocationEndpoint: `${ISS}/oauth/revoke`, clientId: 'cid', refreshToken: RT };
    expect(await revokeRefreshToken(args, http)).toBe(true);
    expect(seen[0]?.form).toEqual({
      token: RT,
      token_type_hint: 'refresh_token',
      client_id: 'cid',
    });
    const fail: HttpFn = () => Promise.reject(new HttpError('unreachable', 'x'));
    expect(await revokeRefreshToken(args, fail)).toBe(false);
    expect(await revokeRefreshToken(args, fake(400, {}).http)).toBe(false);
  });
});
