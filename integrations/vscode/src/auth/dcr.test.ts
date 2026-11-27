import { describe, expect, it } from 'vitest';
import type { HttpFn, HttpRequest } from '../http';
import { registerClient, registrationBody } from './dcr';
import type { AuthServerMetadata } from './metadata';

const ISS = 'https://q.example.com';
const metadata: AuthServerMetadata = {
  issuer: ISS,
  authorizationEndpoint: `${ISS}/oauth/authorize`,
  tokenEndpoint: `${ISS}/oauth/token`,
  revocationEndpoint: `${ISS}/oauth/revoke`,
  registrationEndpoint: `${ISS}/oauth/register`,
  cimdSupported: false,
};
const URI = 'trae://qualor.qualor-vscode/auth';

function fake(status: number, body: unknown): { http: HttpFn; seen: HttpRequest[] } {
  const seen: HttpRequest[] = [];
  return {
    seen,
    http: (req) => {
      seen.push(req);
      return Promise.resolve({ status, headers: {}, body: JSON.stringify(body) });
    },
  };
}

describe('dynamic client registration', () => {
  it("registers with the client document minus client_id and only this editor's redirect URI", () => {
    expect(registrationBody(URI)).toEqual({
      client_name: 'Qualor for VS Code',
      client_uri: 'https://qualor.dev/docs/vscode',
      redirect_uris: [URI],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: 'api:read api:write',
    });
  });

  it('returns the client id of a 201 and explains 403 and 429', async () => {
    const ok = fake(201, { client_id: 'dcr-1' });
    expect(await registerClient(metadata, URI, ok.http)).toEqual({
      ok: true,
      client: { clientId: 'dcr-1', redirectUri: URI },
    });
    expect(ok.seen[0]).toMatchObject({
      method: 'POST',
      url: `${ISS}/oauth/register`,
      json: registrationBody(URI),
    });
    expect(await registerClient(metadata, URI, fake(403, {}).http)).toEqual({
      ok: false,
      message: 'This server does not allow editors to register.',
    });
    expect(await registerClient(metadata, URI, fake(429, {}).http)).toEqual({
      ok: false,
      message: 'The server limits registrations. Try again in an hour.',
    });
  });

  it('explains other answers without echoing the body', async () => {
    const bad = await registerClient(
      metadata,
      URI,
      fake(400, { error: 'invalid_redirect_uri', secret: 'S3' }).http,
    );
    expect(bad.ok).toBe(false);
    expect(JSON.stringify(bad)).not.toContain('S3');
    expect((await registerClient(metadata, URI, fake(201, {}).http)).ok).toBe(false);
    const off = { ...metadata, registrationEndpoint: null };
    expect((await registerClient(off, URI, fake(201, {}).http)).ok).toBe(false);
  });
});
