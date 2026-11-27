import { describe, expect, it } from 'vitest';
import { ProblemError } from '../http/problem';
import type { ApiScope } from '../oauth/tokens';
import { API_WRITE_ROUTES, apiBearerScopes } from './oauth-api';
import { ROUTE_PERMISSIONS } from './route-permissions';

const READ: ApiScope[] = ['api:read'];
const WRITE: ApiScope[] = ['api:read', 'api:write'];
const TRANSITION = '/api/v0/issues/:id/transition';
const AI = '/api/v0/issues/:id/ai/:feature';

function refusal(
  scopes: readonly ApiScope[],
  method: string,
  url: string | undefined,
  params: unknown = {},
) {
  try {
    apiBearerScopes(scopes, { method, url, params });
  } catch (err) {
    if (!(err instanceof ProblemError)) throw err;
    return [err.status, err.code, err.message];
  }
  throw new Error(`${method} ${url} was allowed`);
}

describe('apiBearerScopes (contract C1)', () => {
  it('gives read to GET and HEAD under /api/v0', () => {
    for (const scopes of [READ, WRITE]) {
      for (const method of ['GET', 'HEAD']) {
        expect(apiBearerScopes(scopes, { method, url: '/api/v0/projects', params: {} })).toEqual([
          'read',
        ]);
        expect(
          apiBearerScopes(scopes, { method, url: '/api/v0/issues/:id', params: { id: 'x' } }),
        ).toEqual(['read']);
      }
    }
  });

  it('gives write to the transition and to AI explain and fix, with api:write only', () => {
    expect(
      apiBearerScopes(WRITE, { method: 'POST', url: TRANSITION, params: { id: 'x' } }),
    ).toEqual(['write']);
    for (const feature of ['explain', 'fix']) {
      expect(
        apiBearerScopes(WRITE, { method: 'POST', url: AI, params: { id: 'x', feature } }),
      ).toEqual(['write']);
    }
  });

  it('refuses AI triage, other changes and api:read changes with 403 INSUFFICIENT_SCOPE', () => {
    const narrow = 'This app may only change issue statuses and use the AI assistant';
    const readOnly = 'This app was allowed to read only';
    for (const [method, url, params] of [
      ['POST', AI, { id: 'x', feature: 'triage' }],
      ['POST', AI, { id: 'x' }],
      ['POST', AI, { id: 'x', feature: ['explain'] }],
      ['POST', AI, null],
      ['PUT', TRANSITION, { id: 'x' }],
      ['PATCH', '/api/v0/issues/:id', { id: 'x' }],
      ['POST', '/api/v0/issues/bulk-transition', {}],
      ['POST', '/api/v0/auth/logout', {}],
      ['DELETE', '/api/v0/tokens/:id', { id: 'x' }],
      ['OPTIONS', '/api/v0/projects', {}],
    ] as const) {
      expect([method, url, refusal(WRITE, method, url, params)]).toEqual([
        method,
        url,
        [403, 'INSUFFICIENT_SCOPE', narrow],
      ]);
    }
    for (const [url, params] of [
      [TRANSITION, { id: 'x' }],
      [AI, { id: 'x', feature: 'explain' }],
      ['/api/v0/projects', {}],
    ] as const) {
      expect([url, refusal(READ, 'POST', url, params)]).toEqual([
        url,
        [403, 'INSUFFICIENT_SCOPE', readOnly],
      ]);
    }
  });

  it('refuses any route outside /api/v0 with 401', () => {
    for (const scopes of [READ, WRITE]) {
      for (const [method, url] of [
        ['POST', '/mcp'],
        ['GET', '/mcp'],
        ['GET', '/scim/v2/Users'],
        ['GET', '/api/v0'],
        ['GET', '/api/v01/projects'],
        ['POST', '/issues/:id/transition'],
        ['GET', undefined],
      ] as const) {
        expect([method, url, refusal(scopes, method, url)]).toEqual([
          method,
          url,
          [401, 'UNAUTHENTICATED', 'Authentication required'],
        ]);
      }
    }
  });

  it('refuses a principal without api: scopes with 401', () => {
    expect(refusal([], 'GET', '/api/v0/projects')).toEqual([
      401,
      'UNAUTHENTICATED',
      'Authentication required',
    ]);
  });

  it('names only routes whose rule is issue.triage or ai.use', () => {
    expect(API_WRITE_ROUTES.map((r) => `${r.method} ${r.url}`)).toEqual([
      `POST ${TRANSITION}`,
      `POST ${AI}`,
    ]);
    for (const { method, url } of API_WRITE_ROUTES) {
      expect(url.startsWith('/api/v0/')).toBe(true);
      expect(['issue.triage', 'ai.use']).toContain(
        ROUTE_PERMISSIONS[`${method} ${url.slice('/api/v0'.length)}`],
      );
    }
  });
});
