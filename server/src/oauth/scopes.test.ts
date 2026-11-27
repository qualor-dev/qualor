import { describe, expect, it } from 'vitest';
import { mcpUrls } from './urls';
import { normaliseScopes, parseScopes, resourceAllowed, resourceFor, scopeFamily } from './scopes';

const u = mcpUrls('https://q.example/qualor')!;

describe('oauth scopes', () => {
  it('parses one family and brings read with write', () => {
    expect(parseScopes('api:write')).toEqual(['api:read', 'api:write']);
    expect(parseScopes(null)).toEqual(['mcp:read']);
    expect(parseScopes('api:read')).toEqual(['api:read']);
    expect(parseScopes('mcp:write')).toEqual(['mcp:read', 'mcp:write']);
  });

  it('refuses unknown scopes and mixed families', () => {
    expect(parseScopes('api:admin')).toBeNull();
    expect(parseScopes('mcp:read api:read')).toBeNull();
    expect(parseScopes('read')).toBeNull();
  });

  it('parses mixed families only when asked to (a refresh echoing its grant)', () => {
    expect(parseScopes('mcp:read api:write', { mixed: true })).toEqual([
      'mcp:read',
      'api:read',
      'api:write',
    ]);
    expect(parseScopes('mcp:read api:admin', { mixed: true })).toBeNull();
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
