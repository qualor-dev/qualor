import type { HttpFn, HttpResponse } from '../http';
import { apiResource, type AuthServerMetadata } from './metadata';

export interface TokenSet {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  scopes: string[];
}

export type TokenResult =
  | { ok: true; tokens: TokenSet }
  | { ok: false; error: 'invalid_grant' | 'invalid_client' | 'other'; message: string };

const ACCESS = /^qlr_oat_[0-9A-Za-z]{32}$/;
const REFRESH = /^qlr_ort_[0-9A-Za-z]{32}$/;

const other = (message: string): TokenResult => ({ ok: false, error: 'other', message });

/** Messages here never hold a token, a code or a body. */
function parse(res: HttpResponse, now: () => number): TokenResult {
  let body: unknown;
  try {
    body = JSON.parse(res.body);
  } catch {
    body = null;
  }
  const obj = typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : {};
  if (res.status !== 200) {
    if (obj.error === 'invalid_grant') {
      return { ok: false, error: 'invalid_grant', message: 'The sign-in is no longer valid.' };
    }
    if (obj.error === 'invalid_client') {
      return {
        ok: false,
        error: 'invalid_client',
        message: 'The server does not know this editor.',
      };
    }
    return other(`The server refused the token request (HTTP ${res.status}).`);
  }
  const { access_token: access, refresh_token: refresh, expires_in: expiresIn, scope } = obj;
  if (
    typeof access !== 'string' ||
    !ACCESS.test(access) ||
    typeof refresh !== 'string' ||
    !REFRESH.test(refresh) ||
    typeof expiresIn !== 'number' ||
    !Number.isFinite(expiresIn) ||
    expiresIn <= 0 ||
    typeof scope !== 'string'
  ) {
    return other('The server answered with tokens Qualor cannot use.');
  }
  const scopes = scope.split(' ').filter((s) => s !== '');
  if (!scopes.includes('api:read')) return other('The server did not grant read access.');
  return {
    ok: true,
    tokens: {
      accessToken: access,
      refreshToken: refresh,
      expiresAt: now() + expiresIn * 1000,
      scopes,
    },
  };
}

export async function exchangeCode(
  p: {
    metadata: AuthServerMetadata;
    clientId: string;
    code: string;
    verifier: string;
    redirectUri: string;
  },
  http: HttpFn,
  now: () => number,
): Promise<TokenResult> {
  const res = await http({
    method: 'POST',
    url: p.metadata.tokenEndpoint,
    form: {
      grant_type: 'authorization_code',
      code: p.code,
      code_verifier: p.verifier,
      client_id: p.clientId,
      redirect_uri: p.redirectUri,
      resource: apiResource(p.metadata.issuer),
    },
  });
  return parse(res, now);
}

export async function refreshTokens(
  p: { tokenEndpoint: string; issuer: string; clientId: string; refreshToken: string },
  http: HttpFn,
  now: () => number,
): Promise<TokenResult> {
  const res = await http({
    method: 'POST',
    url: p.tokenEndpoint,
    form: {
      grant_type: 'refresh_token',
      refresh_token: p.refreshToken,
      client_id: p.clientId,
      resource: apiResource(p.issuer),
    },
  });
  return parse(res, now);
}

/** True when the server answered 200; a transport failure is false. */
export async function revokeRefreshToken(
  p: { revocationEndpoint: string; clientId: string; refreshToken: string },
  http: HttpFn,
): Promise<boolean> {
  try {
    const res = await http({
      method: 'POST',
      url: p.revocationEndpoint,
      form: { token: p.refreshToken, token_type_hint: 'refresh_token', client_id: p.clientId },
    });
    return res.status === 200;
  } catch {
    return false;
  }
}
