import { readFile } from 'node:fs/promises';
import { validate } from '@readme/openapi-parser';
import { beforeAll, describe, expect, it } from 'vitest';
import { OPENAPI_PATH, openApiDocument, serializeOpenApi } from './openapi-doc';

describe('OpenAPI document (api.md §6.1)', () => {
  it('is a valid OpenAPI 3.1 document', async () => {
    const doc = await openApiDocument();
    const result = await validate(structuredClone(doc) as Parameters<typeof validate>[0]);
    expect(result).toMatchObject({ valid: true });
  });

  describe('error responses (RFC 9457 problems)', () => {
    type Operation = {
      security?: unknown[];
      parameters?: { in: string; name: string; required?: boolean; schema?: unknown }[];
      requestBody?: { required?: boolean; content: Record<string, { schema: unknown }> };
      responses: Record<
        string,
        { description?: string; content?: Record<string, { schema: unknown }> }
      >;
    };
    type Doc = {
      components: {
        schemas: Record<string, { required?: string[] }>;
        securitySchemes?: Record<string, unknown>;
      };
      paths: Record<string, Record<string, Operation>>;
    };
    const problemRef = { $ref: '#/components/schemas/Problem' };
    let doc: Doc;
    const op = (path: string, method: string): Operation => doc.paths[path]![method]!;
    const statuses = (o: Operation) => Object.keys(o.responses).sort();

    beforeAll(async () => {
      doc = (await openApiDocument()) as Doc;
    });

    it('defines one shared Problem schema', () => {
      expect(doc.components.schemas.Problem!.required).toEqual(['type', 'title', 'status', 'code']);
    });

    it('declares 401 and 403 problems on every authenticated operation', () => {
      for (const [path, item] of Object.entries(doc.paths)) {
        for (const [method, operation] of Object.entries(item)) {
          if (operation.security?.length === 0) continue; // public
          for (const status of ['401', '403']) {
            expect(operation.responses[status]?.content, `${method} ${path} ${status}`).toEqual({
              'application/problem+json': { schema: problemRef },
            });
          }
        }
      }
    });

    it('declares the statuses each route can produce', () => {
      expect(statuses(op('/api/v0/auth/login', 'post'))).toEqual([
        '204',
        '401',
        '409',
        '422',
        '429',
      ]);
      expect(statuses(op('/api/v0/projects/{id}', 'patch'))).toEqual([
        '200',
        '401',
        '403',
        '404',
        '409',
        '422',
      ]);
      expect(statuses(op('/api/v0/branches/{id}', 'delete'))).toContain('409');
      expect(statuses(op('/api/v0/organizations', 'post'))).toContain('409');
      expect(statuses(op('/api/v0/projects/by-key', 'get'))).toContain('404');
      // A profile deleted while it is being assigned is a 409 CONFLICT.
      expect(statuses(op('/api/v0/projects/{id}/quality-profiles/{language}', 'put'))).toContain(
        '409',
      );
    });

    it('composes a route’s own 403 with the default, as the 409 path does (b1m6)', () => {
      const text = (path: string, method: string) =>
        op(path, method).responses['403']?.description ?? '';
      const standard =
        'Authenticated but not allowed (FORBIDDEN, INSUFFICIENT_SCOPE, TOKEN_NOT_ALLOWED, SESSION_REQUIRED, CSRF_FAILED, PASSWORD_CHANGE_REQUIRED)';
      const auto = text('/api/v0/projects/{id}/ai/auto-fix', 'put');
      expect(auto.startsWith(standard)).toBe(true);
      expect(auto).toContain('FEATURE_NOT_LICENSED');
      expect(auto).toContain('CSRF_FAILED');
      expect(text('/api/v0/organizations/{id}/ai/review', 'put')).toBe(standard);
      expect(text('/api/v0/oauth/requests/{id}/decision', 'post')).toContain('CLIENT_NOT_ALLOWED');
      const codes = [
        'FORBIDDEN',
        'INSUFFICIENT_SCOPE',
        'TOKEN_NOT_ALLOWED',
        'SESSION_REQUIRED',
        'CSRF_FAILED',
        'PASSWORD_CHANGE_REQUIRED',
      ];
      for (const [path, item] of Object.entries(doc.paths)) {
        for (const [method, operation] of Object.entries(item)) {
          const description = operation.responses['403']?.description ?? '';
          for (const code of codes) {
            expect(description.split(code).length - 1, `${method} ${path}: ${code}`).toBeLessThan(
              2,
            );
          }
        }
      }
    });

    it('documents 409 AUDIT_CHAIN_ANCHOR_MALFORMED on every audited core change, and on no other (rbac-audit.md §10.2)', () => {
      const text = (path: string, method: string) =>
        op(path, method).responses['409']?.description ?? '';
      for (const [path, method] of [
        ['/api/v0/auth/login', 'post'],
        ['/api/v0/quality-gates', 'post'],
        ['/api/v0/quality-gates/{id}/conditions/{condId}', 'patch'],
        ['/api/v0/organizations/{id}/members/{userId}', 'put'],
        ['/api/v0/projects/{id}/members/{userId}', 'put'],
        ['/api/v0/users/{id}', 'patch'],
        ['/api/v0/issues/bulk-transition', 'post'],
      ] as const) {
        expect(text(path, method), `${method} ${path}`).toContain('AUDIT_CHAIN_ANCHOR_MALFORMED');
      }
      // A route's own 409 keeps its text first.
      expect(text('/api/v0/organizations/{id}/members/{userId}', 'put')).toMatch(/^LAST_ADMIN/);
      expect(text('/api/v0/projects/{id}/members/{userId}', 'put')).toMatch(
        /^PROJECT_GRANT_LIMIT_REACHED/,
      );
      // sso-scim.md §10.3: a user change names both last-admin refusals.
      expect(text('/api/v0/users/{id}', 'patch')).toMatch(/^LAST_ADMIN .*LAST_BREAK_GLASS_ADMIN/);
      // §10.2.1: a route whose only event removes access is never refused for the anchor.
      expect(text('/api/v0/organizations/{id}/members/{userId}', 'delete')).toMatch(/^LAST_ADMIN/);
      // Removing a grant has no 409 at all (rbac-audit.md §16).
      expect(
        op('/api/v0/projects/{id}/members/{userId}', 'delete').responses['409'],
      ).toBeUndefined();
      for (const [path, method] of [
        ['/api/v0/analyses', 'post'],
        ['/api/v0/analyses/{id}/review-snapshot', 'post'],
        ['/api/v0/scm-connections/{id}/test', 'post'],
        ['/api/v0/system/llm/test', 'post'],
        ['/api/v0/projects/{id}', 'get'],
        ['/api/v0/auth/logout', 'post'],
        ['/api/v0/tokens/{id}', 'delete'],
        ['/api/v0/projects/{id}/tokens/{tokenId}', 'delete'],
        ['/api/v0/organizations/{id}/members/{userId}', 'delete'],
      ] as const) {
        expect(text(path, method), `${method} ${path}`).not.toContain('AUDIT_CHAIN');
      }
    });

    it('documents the email routes’ refusals (E1 spec)', () => {
      expect(statuses(op('/api/v0/system/mail/test', 'post'))).toEqual([
        '200',
        '401',
        '403',
        '409',
        '422',
        '429',
        '502',
      ]);
      expect(op('/api/v0/system/mail/test', 'post').responses['502']?.description).toContain(
        'MAIL_SEND_FAILED',
      );
      expect(op('/api/v0/system/mail', 'put').responses['409']?.description).toMatch(
        /^MAIL_SET_BY_ENVIRONMENT/,
      );
    });

    it('describes the report upload: gzip body, its content type, and every rejection', () => {
      const upload = op('/api/v0/analyses', 'post');
      expect(statuses(upload)).toEqual(['202', '401', '403', '404', '413', '415', '422', '503']);
      expect(upload.requestBody?.required).toBe(true);
      expect(Object.keys(upload.requestBody!.content)).toEqual([
        'application/vnd.qualor.report+json',
      ]);
      expect(upload.parameters).toContainEqual(
        expect.objectContaining({ in: 'header', name: 'Content-Encoding', required: true }),
      );
    });

    it('describes the target parameter of the vulnerability list', () => {
      const list = op('/api/v0/projects/{id}/vulnerabilities', 'get');
      const target = list.parameters?.find((p) => p.in === 'query' && p.name === 'target') as
        { description?: string } | undefined;
      expect(target?.description).toContain('A merge request is not a target');
      expect(list.responses['404']?.description).toContain('a merge request is not a target');
    });

    it('describes the inventory field of the dependency list', () => {
      const list = op('/api/v0/projects/{id}/dependencies', 'get');
      const schema = list.responses['200']?.content?.['application/json']?.schema as
        { properties?: Record<string, { description?: string }> } | undefined;
      expect(schema?.properties?.inventory?.description).toContain('merge request or version');
    });

    it('describes the review snapshot upload: gzip body, its content type, and every rejection (6I-2)', () => {
      const upload = op('/api/v0/analyses/{id}/review-snapshot', 'post');
      expect(statuses(upload)).toEqual([
        '202',
        '401',
        '403',
        '404',
        '409',
        '413',
        '415',
        '422',
        '503',
      ]);
      expect(Object.keys(upload.requestBody!.content)).toEqual([
        'application/vnd.qualor.review-snapshot+jsonl',
      ]);
      expect(upload.parameters).toContainEqual(
        expect.objectContaining({ in: 'header', name: 'Content-Encoding', required: true }),
      );
      for (const code of ['AI_REVIEW_OFF', 'SNAPSHOT_EXISTS']) {
        expect(upload.responses['409']?.description).toContain(code);
      }
      expect(upload.responses['413']?.description).toContain('SNAPSHOT_TOO_LARGE');
    });

    it('documents the Dependency-Track /api/v1/bom endpoints and apiKey security scheme', () => {
      expect(doc.components.securitySchemes?.apiKey).toEqual({
        type: 'apiKey',
        in: 'header',
        name: 'X-Api-Key',
        description:
          'Dependency-Track-compatible API key header (qlr_org_…, qlr_prj_… or qlr_pat_…); accepted on /api/v1/bom* only',
      });

      const postBom = op('/api/v1/bom', 'post');
      expect(statuses(postBom)).toEqual([
        '200',
        '401',
        '403',
        '404',
        '409',
        '413',
        '415',
        '422',
        '503',
      ]);
      expect(postBom.requestBody?.required).toBe(true);
      expect(Object.keys(postBom.requestBody!.content)).toEqual(['multipart/form-data']);
      expect(postBom.security).toEqual([{ apiKey: [] }, { bearer: [] }]);
      expect(postBom.responses['409']?.description).toContain('AUDIT_CHAIN_ANCHOR_MALFORMED');

      const clauses = (description: string | undefined): Record<string, string> =>
        Object.fromEntries(
          (description ?? '').split('; ').map((part) => {
            const sep = part.indexOf(': ');
            return [part.slice(0, sep), part.slice(sep + 2)];
          }),
        );

      const post422 = clauses(postBom.responses['422']?.description);
      expect(post422.VERSION_LABEL_INVALID).toContain(
        'absent/blank while the SBOM names no version',
      );
      expect(post422.VERSION_LABEL_INVALID).toContain('or its version is over 100 characters');
      expect(post422.SBOM_INVALID).not.toContain('base64');
      expect(post422.VALIDATION_FAILED).not.toContain('base64');

      const putBom = op('/api/v1/bom', 'put');
      expect(statuses(putBom)).toEqual([
        '200',
        '401',
        '403',
        '404',
        '409',
        '413',
        '415',
        '422',
        '503',
      ]);
      expect(putBom.requestBody?.required).toBe(true);
      expect(Object.keys(putBom.requestBody!.content)).toEqual(['application/json']);
      expect(putBom.security).toEqual([{ apiKey: [] }, { bearer: [] }]);
      expect(putBom.responses['409']?.description).toContain('AUDIT_CHAIN_ANCHOR_MALFORMED');

      const put422 = clauses(putBom.responses['422']?.description);
      expect(put422.VERSION_LABEL_INVALID).toContain(
        'absent/blank while the SBOM names no version',
      );
      expect(put422.VERSION_LABEL_INVALID).toContain('or its version is over 100 characters');
      expect(put422.SBOM_INVALID).toContain('invalid base64 bom');
      expect(put422.VALIDATION_FAILED).not.toContain('base64');

      const tokenStatus = op('/api/v1/bom/token/{uuid}', 'get');
      expect(statuses(tokenStatus)).toEqual(['200', '401', '403', '404', '422']);
      expect(tokenStatus.security).toEqual([{ apiKey: [] }, { bearer: [] }]);
    });
  });

  it('matches the committed server/openapi.json (run `pnpm openapi` to update it)', async () => {
    expect(await readFile(OPENAPI_PATH, 'utf8')).toBe(serializeOpenApi(await openApiDocument()));
  });
});
