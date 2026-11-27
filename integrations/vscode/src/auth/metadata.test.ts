import { describe, expect, it } from 'vitest';
import { startFakeQualor } from '../../test/helpers/fake-qualor';
import { serverHttp, type HttpFn, type HttpRequest, type HttpResponse } from '../http';
import { apiResource, fetchMetadata, metadataUrl } from './metadata';

const SERVER = 'https://q.example.com';

function meta(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    issuer: SERVER,
    authorization_endpoint: `${SERVER}/oauth/authorize`,
    token_endpoint: `${SERVER}/oauth/token`,
    revocation_endpoint: `${SERVER}/oauth/revoke`,
    registration_endpoint: `${SERVER}/oauth/register`,
    scopes_supported: ['mcp:read', 'mcp:write', 'api:read', 'api:write'],
    client_id_metadata_document_supported: true,
    ...over,
  };
}

const answer =
  (status: number, body: unknown): HttpFn =>
  () =>
    Promise.resolve<HttpResponse>({
      status,
      headers: {},
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });

describe('metadata', () => {
  it('reads the metadata of a server at the root and under a path', () => {
    expect(metadataUrl('https://q.example.com')).toBe(
      'https://q.example.com/.well-known/oauth-authorization-server',
    );
    expect(metadataUrl('https://q.example.com/qualor')).toBe(
      'https://q.example.com/.well-known/oauth-authorization-server/qualor',
    );
  });

  it('fetches the metadata of a server under a path prefix through serverHttp, and no sibling', async () => {
    const fake = await startFakeQualor({ basePath: '/qualor' });
    try {
      const http = serverHttp(fake.url, { caFile: null, userAgent: 'test' });
      expect(await fetchMetadata(fake.url, http)).toMatchObject({
        ok: true,
        metadata: { issuer: fake.url, tokenEndpoint: `${fake.url}/oauth/token` },
      });
      const sibling = `${new URL(fake.url).origin}/other`;
      await expect(fetchMetadata(sibling, http)).rejects.toMatchObject({ kind: 'foreign-origin' });
      expect(fake.requests.map((q) => q.path)).toEqual([
        '/.well-known/oauth-authorization-server/qualor',
      ]);
    } finally {
      await fake.close();
    }
  });

  it('sends a GET asking for JSON', async () => {
    const seen: HttpRequest[] = [];
    const http: HttpFn = (req) => {
      seen.push(req);
      return answer(200, meta())(req);
    };
    await fetchMetadata(SERVER, http);
    expect(seen).toEqual([
      {
        method: 'GET',
        url: `${SERVER}/.well-known/oauth-authorization-server`,
        headers: { accept: 'application/json' },
      },
    ]);
  });

  it('accepts a good server', async () => {
    expect(await fetchMetadata(SERVER, answer(200, meta()))).toEqual({
      ok: true,
      metadata: {
        issuer: SERVER,
        authorizationEndpoint: `${SERVER}/oauth/authorize`,
        tokenEndpoint: `${SERVER}/oauth/token`,
        revocationEndpoint: `${SERVER}/oauth/revoke`,
        registrationEndpoint: `${SERVER}/oauth/register`,
        cimdSupported: true,
      },
    });
  });

  it('reports OAuth off on 404', async () => {
    expect(await fetchMetadata(SERVER, answer(404, 'nope'))).toMatchObject({
      ok: false,
      reason: 'oauth-off',
    });
  });

  it('treats another non-200 answer as invalid, naming the status but not the body', async () => {
    const result = await fetchMetadata(SERVER, answer(503, 'secret body'));
    expect(result).toEqual({
      ok: false,
      reason: 'invalid',
      message: 'q.example.com answered HTTP 503 for its sign-in metadata.',
    });
  });

  it('reports a server without the api scopes (Qualor 0.16-0.17)', async () => {
    const mcpOnly = meta({ scopes_supported: ['mcp:read', 'mcp:write'] });
    expect(await fetchMetadata(SERVER, answer(200, mcpOnly))).toMatchObject({
      ok: false,
      reason: 'no-api-scopes',
    });
    expect(
      await fetchMetadata(SERVER, answer(200, meta({ scopes_supported: ['api:read'] }))),
    ).toMatchObject({ ok: false, reason: 'no-api-scopes' });
  });

  it('refuses metadata whose issuer is not the server URL', async () => {
    const result = await fetchMetadata(
      SERVER,
      answer(200, meta({ issuer: 'https://other.example.org/x?secret=1' })),
    );
    expect(result).toMatchObject({ ok: false, reason: 'issuer-mismatch' });
    if (!result.ok) {
      expect(result.message).toContain('other.example.org');
      expect(result.message).not.toContain('secret');
      expect(result.message).not.toContain('/x');
    }
  });

  it('compares the issuer after normalising both sides', async () => {
    expect((await fetchMetadata(SERVER, answer(200, meta({ issuer: `${SERVER}/` })))).ok).toBe(
      true,
    );
  });

  it('treats a non-string issuer, a malformed body or a missing endpoint as invalid', async () => {
    const invalid = { ok: false, reason: 'invalid' };
    expect(await fetchMetadata(SERVER, answer(200, meta({ issuer: 5 })))).toMatchObject(invalid);
    const html = await fetchMetadata(SERVER, answer(200, '<html>secret body'));
    expect(html).toMatchObject(invalid);
    if (!html.ok) expect(html.message).not.toContain('secret');
    expect(await fetchMetadata(SERVER, answer(200, '[1]'))).toMatchObject(invalid);
    expect(
      await fetchMetadata(SERVER, answer(200, meta({ token_endpoint: undefined }))),
    ).toMatchObject(invalid);
    expect(
      await fetchMetadata(SERVER, answer(200, meta({ revocation_endpoint: undefined }))),
    ).toMatchObject(invalid);
  });

  it('refuses endpoints on another origin', async () => {
    const result = await fetchMetadata(
      SERVER,
      answer(200, meta({ token_endpoint: 'https://evil.example/token?x=1' })),
    );
    expect(result).toMatchObject({ ok: false, reason: 'foreign-endpoint' });
    if (!result.ok) {
      expect(result.message).toContain('evil.example');
      expect(result.message).not.toContain('/token');
    }
    expect(
      await fetchMetadata(
        SERVER,
        answer(200, meta({ registration_endpoint: 'https://evil.example/register' })),
      ),
    ).toMatchObject({ ok: false, reason: 'foreign-endpoint' });
  });

  it('reads DCR from registration_endpoint and CIMD from client_id_metadata_document_supported', async () => {
    const result = await fetchMetadata(
      SERVER,
      answer(
        200,
        meta({
          registration_endpoint: undefined,
          client_id_metadata_document_supported: undefined,
        }),
      ),
    );
    expect(result).toMatchObject({
      ok: true,
      metadata: { registrationEndpoint: null, cimdSupported: false },
    });
  });

  it('names the API resource as C1 writes it, under a path prefix too', () => {
    expect(apiResource('https://q.example.com')).toBe('https://q.example.com/api');
    expect(apiResource('https://q.example.com/')).toBe('https://q.example.com/api');
    expect(apiResource('https://q.example.com/qualor')).toBe('https://q.example.com/qualor/api');
    expect(apiResource('https://q.example.com/qualor//')).toBe('https://q.example.com/qualor/api');
  });
});
