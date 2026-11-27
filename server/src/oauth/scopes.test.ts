import { describe, expect, it } from 'vitest';
import { mcpUrls } from './urls';
import {
  authorizationScopes,
  normaliseScopes,
  parseScopes,
  resourceAllowed,
  resourceFor,
  scopeFamily,
} from './scopes';

const u = mcpUrls('https://q.example/qualor')!;

describe('oauth scopes', () => {
  it('parses scopes and brings read with write', () => {
    expect(parseScopes('api:write')).toEqual(['api:read', 'api:write']);
    expect(parseScopes('api:read')).toEqual(['api:read']);
    expect(parseScopes('mcp:write')).toEqual(['mcp:read', 'mcp:write']);
    expect(parseScopes('  mcp:read   api:write ')).toEqual(['mcp:read', 'api:read', 'api:write']);
  });

  it('asks for nothing with a blank list, and refuses unknown scopes', () => {
    expect(parseScopes(' ')).toEqual([]);
    expect(parseScopes('api:admin')).toBeNull();
    expect(parseScopes('mcp:read api:admin')).toBeNull();
    expect(parseScopes('read')).toBeNull();
  });

  it('unions grants in canonical order', () => {
    expect(normaliseScopes(['api:write', 'mcp:read'])).toEqual([
      'mcp:read',
      'api:read',
      'api:write',
    ]);
    expect(scopeFamily(['mcp:read', 'api:read'])).toBeNull();
    expect(scopeFamily([])).toBeNull();
    expect(scopeFamily(['api:read'])).toBe('api');
  });

  it('names the resource of each family', () => {
    expect(resourceFor('api', u)).toBe('https://q.example/qualor/api');
    expect(resourceFor('mcp', u)).toBe('https://q.example/qualor/mcp');
    expect(resourceAllowed(u.apiResource, ['mcp:read'], u)).toBe(false);
    expect(resourceAllowed(u.resource, ['api:read'], u)).toBe(false);
    expect(resourceAllowed(u.apiResource, ['mcp:read', 'api:read'], u)).toBe(true);
    expect(resourceAllowed('https://q.example/other', ['api:read'], u)).toBe(false);
  });
});

describe('authorizationScopes', () => {
  const all = 'mcp:read mcp:write api:read api:write';

  it('defaults a missing scope to the read scope of the resource', () => {
    expect(authorizationScopes(null, null, u)).toEqual({
      ok: true,
      scopes: ['mcp:read'],
      resource: u.resource,
    });
    expect(authorizationScopes(null, u.apiResource, u)).toEqual({
      ok: true,
      scopes: ['api:read'],
      resource: u.apiResource,
    });
    expect(authorizationScopes(' ', u.apiResource, u)).toMatchObject({ scopes: ['api:read'] });
  });

  it('defaults a missing resource to the family of a one-family scope', () => {
    expect(authorizationScopes('api:write', null, u)).toEqual({
      ok: true,
      scopes: ['api:read', 'api:write'],
      resource: u.apiResource,
    });
    expect(authorizationScopes('mcp:read', null, u)).toMatchObject({ resource: u.resource });
  });

  it('narrows both families to the family of the resource, /mcp by default (RFC 6749 §3.3)', () => {
    expect(authorizationScopes(all, null, u)).toEqual({
      ok: true,
      scopes: ['mcp:read', 'mcp:write'],
      resource: u.resource,
    });
    expect(authorizationScopes(all, u.resource, u)).toMatchObject({
      scopes: ['mcp:read', 'mcp:write'],
    });
    expect(authorizationScopes(all, u.apiResource, u)).toEqual({
      ok: true,
      scopes: ['api:read', 'api:write'],
      resource: u.apiResource,
    });
    expect(authorizationScopes('mcp:write api:read', u.apiResource, u)).toMatchObject({
      scopes: ['api:read'],
    });
  });

  it('refuses an unknown scope, another resource and scopes of only the other family', () => {
    expect(authorizationScopes('mcp:read admin', null, u)).toMatchObject({
      ok: false,
      error: 'invalid_scope',
    });
    expect(authorizationScopes('mcp:read', 'https://q.example/other', u)).toMatchObject({
      ok: false,
      error: 'invalid_target',
    });
    expect(authorizationScopes(null, 'https://q.example/other', u)).toMatchObject({
      ok: false,
      error: 'invalid_target',
    });
    expect(authorizationScopes('api:read', u.resource, u)).toMatchObject({
      ok: false,
      error: 'invalid_target',
    });
    expect(authorizationScopes('mcp:read mcp:write', u.apiResource, u)).toMatchObject({
      ok: false,
      error: 'invalid_target',
    });
  });
});
