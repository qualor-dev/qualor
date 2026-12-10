import { and, eq } from 'drizzle-orm';
import type { Executor } from '../db/client';
import {
  apiTokens,
  ORGANIZATION_TOKEN_SCOPES,
  users,
  type OrganizationTokenScope,
  type TokenScope,
} from '../db/schema';

export { ORGANIZATION_TOKEN_SCOPES, type OrganizationTokenScope };
import { resolveSession, type UserRow } from './sessions';
import { lookupAccessToken } from '../oauth/grants';
import type { ApiScope, McpScope } from '../oauth/tokens';
import { hashesEqual, hashToken, parseToken, TOUCH_INTERVAL_MS } from './tokens';

export type OrganizationPrincipal = {
  kind: 'organization';
  tokenId: string;
  tokenName: string;
  organizationId: string;
  scopes: OrganizationTokenScope[];
};

export type Principal =
  | { kind: 'session'; user: UserRow; sessionSecret: string }
  | { kind: 'personal'; user: UserRow; tokenId: string; scopes: TokenScope[] }
  | { kind: 'project'; tokenId: string; projectId: string }
  | OrganizationPrincipal
  | {
      kind: 'oauth';
      user: UserRow;
      grantId: string;
      clientId: string;
      clientName: string;
      /**
       * Contract C1: `mcp` for an MCP tool's internal call (its key carries it), `api` for a bearer
       * on /api/v0, whose `scopes` authenticate.ts sets from apiScopes for the route.
       */
      audience: 'mcp' | 'api';
      /** The grant's `mcp:` scopes (spec §4.3). */
      mcpScopes: McpScope[];
      /** The grant's `api:` scopes (contract C1). */
      apiScopes: ApiScope[];
      /** The REST scopes this request runs with: the tool's (an internal call), or the route's. */
      scopes: TokenScope[];
    };

export type OAuthPrincipal = Extract<Principal, { kind: 'oauth' }>;

/** What an OAuth access token stands for, before a request gives it an audience and REST scopes. */
export type OAuthGrantPrincipal = Omit<OAuthPrincipal, 'scopes' | 'audience'>;

export type UserPrincipal = Extract<Principal, { user: UserRow }>;

export type ApiPrincipal = UserPrincipal | OrganizationPrincipal;

/** An OAuth access token's prefix (oauth/tokens.ts); refresh tokens and codes are no bearer. */
const OAUTH_ACCESS_PREFIX = 'qlr_oat_';

declare module 'fastify' {
  interface FastifyRequest {
    principal: Principal | null;
  }
}

/**
 * The principal a token row stands for: a project token's project, an organization token's
 * organization, or a personal token's user while active; null for a project token without a
 * project, an organization token without an organization, or an orphaned or inactive user.
 */
function tokenPrincipal(
  row: typeof apiTokens.$inferSelect,
  user: UserRow | null,
): Principal | null {
  if (row.kind === 'project') {
    return row.projectId ? { kind: 'project', tokenId: row.id, projectId: row.projectId } : null;
  }
  if (row.kind === 'organization') {
    return row.organizationId
      ? {
          kind: 'organization',
          tokenId: row.id,
          tokenName: row.name,
          organizationId: row.organizationId,
          scopes: row.scopes as OrganizationTokenScope[],
        }
      : null;
  }
  return user?.active ? { kind: 'personal', user, tokenId: row.id, scopes: row.scopes } : null;
}

/**
 * Prefix lookup, then a constant-time SHA-256 comparison against every candidate row sharing that
 * prefix — including revoked ones — with no early exit, so a revoked or expired sibling token can
 * never be distinguished, by timing, from one that was never issued. `revoked_at` / `expires_at` /
 * the owning user's `active` flag are only inspected after a match is found.
 */
export async function resolveToken(db: Executor, token: string): Promise<Principal | null> {
  const parsed = parseToken(token);
  if (!parsed) return null;
  const candidates = await db
    .select({ token: apiTokens, user: users })
    .from(apiTokens)
    .leftJoin(users, eq(users.id, apiTokens.userId))
    .where(and(eq(apiTokens.prefix, parsed.prefix), eq(apiTokens.kind, parsed.kind)));
  const presented = hashToken(token);
  let match: (typeof candidates)[number] | undefined;
  for (const candidate of candidates) {
    if (hashesEqual(candidate.token.secretHash, presented)) match = candidate;
  }
  if (!match) return null;
  const { token: row, user } = match;
  if (row.revokedAt) return null;
  const now = Date.now();
  if (row.expiresAt && row.expiresAt.getTime() <= now) return null;
  // Every rejection (revoked, expired, orphaned project, inactive user) must be decided above
  // before we touch anything: `last_used_at` is evidence the token worked, so a rejected
  // presentation — including one that merely shares a prefix with a live token — must leave it
  // untouched.
  const principal = tokenPrincipal(row, user);
  if (!principal) return null;
  if (!row.lastUsedAt || now - row.lastUsedAt.getTime() >= TOUCH_INTERVAL_MS) {
    await db
      .update(apiTokens)
      .set({ lastUsedAt: new Date(now) })
      .where(eq(apiTokens.id, row.id));
  }
  return principal;
}

/**
 * Contract C1: an OAuth access token on /api/v0 stands for its user only when its grant holds an
 * `api:` scope; one of an MCP-only grant is no credential here. It runs with no REST scope until
 * authenticate.ts gives it the route's (apiBearerScopes), so any other path fails closed.
 */
async function apiBearerPrincipal(db: Executor, token: string): Promise<Principal | null> {
  const { principal } = await lookupAccessToken(db, token);
  if (!principal || principal.apiScopes.length === 0) return null;
  return { ...principal, audience: 'api', scopes: [] };
}

export async function resolveRequestPrincipal(
  db: Executor,
  authorization: string | undefined,
  sessionSecret: string | undefined,
): Promise<Principal | null> {
  if (authorization !== undefined) {
    const token = /^Bearer\s+(\S+)$/i.exec(authorization)?.[1];
    if (!token) return null;
    return token.startsWith(OAUTH_ACCESS_PREFIX)
      ? apiBearerPrincipal(db, token)
      : resolveToken(db, token);
  }
  if (sessionSecret) {
    const user = await resolveSession(db, sessionSecret);
    return user ? { kind: 'session', user, sessionSecret } : null;
  }
  return null;
}
