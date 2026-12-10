import { and, eq, isNull } from 'drizzle-orm';
import { organizationRef } from '../audit/refs';
import { generateToken } from '../auth/tokens';
import type { Executor } from '../db/client';
import { first } from '../db/rows';
import { apiTokens, type OrganizationTokenScope } from '../db/schema';
import type { AuditedActor } from '../projects/create';

export type ApiTokenRow = typeof apiTokens.$inferSelect;

/**
 * An organization access token and its `organization_token.created` event, in the caller's
 * transaction (`POST /organizations/:id/tokens`). The plaintext token is returned once, here: only
 * its hash is stored, and neither the event nor any log holds it.
 */
export async function createOrganizationToken(
  tx: Executor,
  input: {
    organizationId: string;
    name: string;
    scopes: OrganizationTokenScope[];
    expiresAt: Date | null;
    /** The user the token row names as its creator, and the actor of the event. */
    createdBy: AuditedActor & { userId: string | null };
  },
): Promise<{ row: ApiTokenRow; token: string }> {
  const generated = generateToken('organization');
  const row = first(
    await tx
      .insert(apiTokens)
      .values({
        kind: 'organization',
        organizationId: input.organizationId,
        name: input.name,
        prefix: generated.prefix,
        secretHash: generated.secretHash,
        scopes: input.scopes,
        expiresAt: input.expiresAt,
        createdBy: input.createdBy.userId,
      })
      .returning(),
  );
  const { audit, actor } = input.createdBy;
  if (audit.active()) {
    const organization = await organizationRef(tx, input.organizationId);
    await audit.record(tx, actor, [
      {
        action: 'organization_token.created',
        organization,
        target: { type: 'token', id: row.id, label: row.name },
        details: {
          name: row.name,
          prefix: row.prefix,
          scopes: [...input.scopes],
          expiresAt: row.expiresAt?.toISOString() ?? null,
        },
      },
    ]);
  }
  return { row, token: generated.token };
}

/**
 * Revokes a live organization token and records `organization_token.revoked` (a revocation is
 * never blocked by a malformed audit anchor, rbac-audit.md §10.2.1). Returns false when it was
 * not live or belonged to another organization or token kind.
 */
export async function revokeOrganizationToken(
  tx: Executor,
  input: { organizationId: string; tokenId: string; revokedBy: AuditedActor },
): Promise<boolean> {
  const rows = await tx
    .update(apiTokens)
    .set({ revokedAt: new Date() })
    .where(
      and(
        eq(apiTokens.id, input.tokenId),
        eq(apiTokens.kind, 'organization'),
        eq(apiTokens.organizationId, input.organizationId),
        isNull(apiTokens.revokedAt),
      ),
    )
    .returning({ id: apiTokens.id, name: apiTokens.name, prefix: apiTokens.prefix });
  const [token] = rows;
  if (!token) return false;
  const { audit, actor } = input.revokedBy;
  if (audit.active()) {
    const organization = await organizationRef(tx, input.organizationId);
    await audit.recordOrSkipWhenAnchorMalformed(tx, actor, [
      {
        action: 'organization_token.revoked',
        organization,
        target: { type: 'token', id: token.id, label: token.name },
        details: { name: token.name, prefix: token.prefix },
      },
    ]);
  }
  return true;
}
