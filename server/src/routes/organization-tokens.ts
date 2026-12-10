import { and, asc, eq, gt, isNull } from 'drizzle-orm';
import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteDeps } from '../app';
import { actorOf } from '../audit/recorder';
import { accessOf, requireOrganizationAccess, requireUser } from '../auth/access';
import { apiTokens, ORGANIZATION_TOKEN_SCOPES } from '../db/schema';
import { decodeCursor, pageQuery, pageSchema, toPage } from '../http/pagination';
import { notFound } from '../http/problem';
import {
  createdTokenSchema,
  expiresAtFrom,
  idParams,
  noContent,
  text,
  tokenDto,
  tokenSchema,
} from '../http/schemas';
import { createOrganizationToken, revokeOrganizationToken } from '../orgs/tokens';

const organizationTokenParams = z.strictObject({ id: z.uuid(), tokenId: z.uuid() });
const createOrganizationTokenBody = z.strictObject({
  name: text(100),
  scopes: z
    .array(z.enum(ORGANIZATION_TOKEN_SCOPES))
    .min(1)
    .max(ORGANIZATION_TOKEN_SCOPES.length)
    .refine((s) => new Set(s).size === s.length, { message: 'Scopes must be unique' }),
  expiresInDays: z.number().int().min(1).max(3_650).optional(),
});

export const organizationTokenRoutes: FastifyPluginAsyncZod<{ deps: RouteDeps }> = async (
  app,
  { deps },
) => {
  app.get(
    '/organizations/:id/tokens',
    {
      schema: {
        tags: ['organizations'],
        summary: 'Live access tokens of an organization',
        params: idParams,
        querystring: z.strictObject(pageQuery),
        response: { 200: pageSchema(tokenSchema) },
      },
    },
    async (request) => {
      // Ruling R10: requireUser blocks both project tokens and organization tokens (403 TOKEN_NOT_ALLOWED).
      const principal = requireUser(request, null);
      await requireOrganizationAccess(
        accessOf(deps),
        principal,
        request.params.id,
        'org.tokens.manage',
      );
      const after = decodeCursor(request.query.cursor);
      const rows = await deps.db
        .select()
        .from(apiTokens)
        .where(
          and(
            eq(apiTokens.kind, 'organization'),
            eq(apiTokens.organizationId, request.params.id),
            isNull(apiTokens.revokedAt),
            after ? gt(apiTokens.id, after) : undefined,
          ),
        )
        .orderBy(asc(apiTokens.id))
        .limit(request.query.limit + 1);
      const page = toPage(rows, request.query.limit);
      return { items: page.items.map(tokenDto), nextCursor: page.nextCursor };
    },
  );

  app.post(
    '/organizations/:id/tokens',
    {
      schema: {
        tags: ['organizations'],
        summary: 'Create an organization access token (returned once)',
        params: idParams,
        body: createOrganizationTokenBody,
        response: { 201: createdTokenSchema },
      },
    },
    async (request, reply) => {
      // Ruling R10: requireUser blocks both project tokens and organization tokens (403 TOKEN_NOT_ALLOWED).
      const principal = requireUser(request, null);
      const organizationId = request.params.id;
      await requireOrganizationAccess(
        accessOf(deps),
        principal,
        organizationId,
        'org.tokens.manage',
      );
      const { row, token } = await deps.db.transaction((tx) =>
        createOrganizationToken(tx, {
          organizationId,
          name: request.body.name,
          scopes: request.body.scopes,
          expiresAt: expiresAtFrom(request.body.expiresInDays),
          createdBy: { userId: principal.user.id, audit: deps.audit, actor: actorOf(request) },
        }),
      );
      return reply.code(201).send({ ...tokenDto(row), token });
    },
  );

  app.delete(
    '/organizations/:id/tokens/:tokenId',
    {
      schema: {
        tags: ['organizations'],
        summary: 'Revoke an organization access token',
        params: organizationTokenParams,
        response: { 204: noContent },
      },
    },
    async (request, reply) => {
      // Ruling R10: requireUser blocks both project tokens and organization tokens (403 TOKEN_NOT_ALLOWED).
      const principal = requireUser(request, null);
      const { id, tokenId } = request.params;
      await requireOrganizationAccess(accessOf(deps), principal, id, 'org.tokens.manage');
      const revoked = await deps.db.transaction((tx) =>
        revokeOrganizationToken(tx, {
          organizationId: id,
          tokenId,
          revokedBy: { audit: deps.audit, actor: actorOf(request) },
        }),
      );
      if (!revoked) throw notFound('Token');
      return reply.code(204).send();
    },
  );
};
