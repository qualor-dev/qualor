import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { bearer, createTestContext, createUser, login, type TestContext } from '../../test/app';
import { oauthTokens as runOAuth } from '../../test/oauth';
import { openApiDocument } from '../http/openapi-doc';

type Operations = Record<string, Record<string, { security?: unknown[] }>>;

const MUTATING = ['post', 'put', 'patch', 'delete'];
const ALLOWED = new Set(['POST /api/v0/issues/{id}/transition']);
const NO_ID = '00000000-0000-7000-8000-000000000000';

/**
 * Review Focus 2: every authenticated change but the two API_WRITE_ROUTES. The AI route is taken
 * with `triage`, the feature it does not allow; its `explain` and `fix` are pinned elsewhere.
 */
describe('the narrow api:write (contract C1)', () => {
  let ctx: TestContext;
  let token: string;
  beforeAll(async () => {
    ctx = await createTestContext({ config: { publicUrl: 'https://q.example' } });
    const u = await createUser(ctx, { username: 'sweeper' });
    const session = await login(ctx, u.username, u.password);
    token = (await runOAuth(ctx, session, ['api:read', 'api:write'])).accessToken;
  });
  afterAll(async () => {
    await ctx.close();
  });

  it('refuses every authenticated change but the two allowed ones to an api:write token (OpenAPI sweep)', async () => {
    const doc = (await openApiDocument()) as { paths: Operations };
    const operations: [string, string][] = [];
    for (const [path, item] of Object.entries(doc.paths)) {
      for (const [method, operation] of Object.entries(item)) {
        if (!MUTATING.includes(method)) continue;
        if (Array.isArray(operation.security) && operation.security.length === 0) continue;
        if (ALLOWED.has(`${method.toUpperCase()} ${path}`)) continue;
        const filled = path.replaceAll(/\{([^}]+)\}/g, (_, name: string) =>
          name === 'feature' ? 'triage' : NO_ID,
        );
        operations.push([method.toUpperCase(), filled]);
      }
    }
    expect(operations.length).toBeGreaterThan(100);
    const answers: [string, string, number, unknown][] = [];
    for (const [method, url] of operations) {
      const res = await ctx.app.inject({
        method: method as 'POST',
        url,
        headers: { ...bearer(token), 'content-type': 'application/json' },
        payload: '{}',
      });
      const json = res.headers['content-type']?.toString().includes('json');
      answers.push([method, url, res.statusCode, json ? res.json().code : res.body]);
    }
    expect(answers).toEqual(
      operations.map(([method, url]) =>
        url.startsWith('/api/v0/')
          ? [method, url, 403, 'INSUFFICIENT_SCOPE']
          : [method, url, 401, 'UNAUTHENTICATED'],
      ),
    );
  });
});
