import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { FakeGrant } from './fake-grant';

export interface FakeQualorOptions {
  version?: string;
  /** 'on': the REST scopes; 'mcp-only': a 0.16/0.17 server; 'off': no metadata (404). */
  oauth?: 'off' | 'mcp-only' | 'on';
  cimd?: boolean;
  dcr?: boolean;
  issuer?: string;
  /** Serves the server under this path ('/qualor'): `url` ends with it, the metadata is at RFC 8414's address. */
  basePath?: string;
}

export interface FakeUser {
  id: string;
  username: string;
  displayName: string | null;
}

export interface RecordedRequest {
  method: string;
  path: string;
  form?: Record<string, string>;
  json?: unknown;
  authorized: boolean;
}

export interface CodeExpectation {
  challenge: string;
  clientId: string;
  redirectUri: string;
}

export interface FakeQualor {
  url: string;
  grant: FakeGrant;
  requests: RecordedRequest[];
  addPersonalToken(token: string, user: FakeUser): void;
  expectCode(code: string, expectation: CodeExpectation): void;
  close(): Promise<void>;
}

const SECRET_FIELDS = new Set(['code', 'code_verifier', 'refresh_token', 'token']);
const OAUTH_USER: FakeUser = { id: 'u-oauth', username: 'ada', displayName: 'Ada' };

const readBody = (req: IncomingMessage): Promise<string> =>
  new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });

function send(res: ServerResponse, status: number, body?: unknown): void {
  const text = body === undefined ? '' : JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(text),
  });
  res.end(text);
}

/**
 * A stand-in for a Qualor server on 127.0.0.1: the AS metadata, the version and `auth/me` routes,
 * the token, revocation and registration endpoints. Requests are recorded with secret values
 * replaced by '[redacted]' and `authorized` telling only whether a bearer header came along.
 */
export async function startFakeQualor(o: FakeQualorOptions = {}): Promise<FakeQualor> {
  const oauth = o.oauth ?? 'on';
  const grant = new FakeGrant({ now: () => Date.now() });
  const requests: RecordedRequest[] = [];
  const personal = new Map<string, FakeUser>();
  const codes = new Map<string, CodeExpectation>();
  let registrations = 0;
  let url = '';

  const bearerToken = (req: IncomingMessage): string | null => {
    const h = req.headers.authorization;
    return typeof h === 'string' && h.startsWith('Bearer ') ? h.slice(7) : null;
  };
  const caller = (req: IncomingMessage): FakeUser | null => {
    const token = bearerToken(req);
    if (token === null) return null;
    const pat = personal.get(token);
    if (pat) return pat;
    return grant.accessValid(token, Date.now()) ? OAUTH_USER : null;
  };
  const tokenError = (res: ServerResponse, error: string): void => send(res, 400, { error });
  const tokenBody = (t: { accessToken: string; refreshToken: string }) => ({
    access_token: t.accessToken,
    refresh_token: t.refreshToken,
    token_type: 'Bearer',
    expires_in: 3600,
    scope: 'api:read api:write',
  });

  const base = o.basePath ?? '';
  const metadataPath = `/.well-known/oauth-authorization-server${base}`;

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const fullPath = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    const method = req.method ?? 'GET';
    const raw = method === 'POST' ? await readBody(req) : '';
    const type = req.headers['content-type'] ?? '';
    const record: RecordedRequest = {
      method,
      path: fullPath,
      authorized: bearerToken(req) !== null,
    };
    let form: Record<string, string> | undefined;
    if (raw !== '' && type.startsWith('application/x-www-form-urlencoded')) {
      form = Object.fromEntries(new URLSearchParams(raw));
      record.form = Object.fromEntries(
        Object.entries(form).map(([k, v]) => [k, SECRET_FIELDS.has(k) ? '[redacted]' : v]),
      );
    } else if (raw !== '') {
      try {
        record.json = JSON.parse(raw);
      } catch {
        // not JSON
      }
    }
    requests.push(record);

    if (method === 'GET' && fullPath === metadataPath) {
      if (oauth === 'off') return send(res, 404);
      return send(res, 200, {
        issuer: o.issuer ?? url,
        authorization_endpoint: `${url}/oauth/authorize`,
        token_endpoint: `${url}/oauth/token`,
        revocation_endpoint: `${url}/oauth/revoke`,
        ...(o.dcr === true ? { registration_endpoint: `${url}/oauth/register` } : {}),
        scopes_supported:
          oauth === 'on' ? ['api:read', 'api:write', 'mcp:read'] : ['mcp:read', 'mcp:write'],
        client_id_metadata_document_supported: o.cimd !== false,
      });
    }
    // Every other route lives under the base path.
    if (base !== '' && !fullPath.startsWith(`${base}/`)) return send(res, 404);
    const path = fullPath.slice(base.length);
    if (method === 'GET' && path === '/api/v0/system/version') {
      if (caller(req) === null) return send(res, 401, { error: 'unauthorized' });
      return send(res, 200, { version: o.version ?? '1.2.0' });
    }
    if (method === 'GET' && path === '/api/v0/auth/me') {
      const user = caller(req);
      if (user === null) return send(res, 401, { error: 'unauthorized' });
      return send(res, 200, { user });
    }
    if (method === 'POST' && path === '/oauth/token' && form) {
      if (form.grant_type === 'authorization_code') {
        const expected = codes.get(form.code ?? '');
        codes.delete(form.code ?? '');
        if (!expected) return tokenError(res, 'invalid_grant');
        const challenge = createHash('sha256')
          .update(form.code_verifier ?? '', 'ascii')
          .digest('base64url');
        if (
          challenge !== expected.challenge ||
          form.client_id !== expected.clientId ||
          form.redirect_uri !== expected.redirectUri
        ) {
          return tokenError(res, 'invalid_grant');
        }
        const t = grant.issue();
        return send(res, 200, tokenBody(t));
      }
      if (form.grant_type === 'refresh_token') {
        const r = grant.refresh(form.refresh_token ?? '', form.client_id ?? '', Date.now());
        if (!r.ok) return tokenError(res, 'invalid_grant');
        return send(res, 200, tokenBody(r.tokens));
      }
      return tokenError(res, 'unsupported_grant_type');
    }
    if (method === 'POST' && path === '/oauth/revoke' && form) {
      if ((form.token ?? '').startsWith('qlr_ort_')) grant.revoked = true;
      return send(res, 200, {});
    }
    if (method === 'POST' && path === '/oauth/register' && o.dcr === true) {
      registrations += 1;
      return send(res, 201, { client_id: `dcr-client-${registrations}` });
    }
    return send(res, 404);
  };

  const server: Server = createServer((req, res) => {
    handle(req, res).catch(() => send(res, 500));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}${base}`;

  return {
    url,
    grant,
    requests,
    addPersonalToken: (token, user) => void personal.set(token, user),
    expectCode: (code, expectation) => void codes.set(code, expectation),
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
