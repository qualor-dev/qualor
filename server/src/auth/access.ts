import { eq } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import type { Db, Executor } from '../db/client';
import { memberships, organizations, type OrganizationRole, type TokenScope } from '../db/schema';
import { forbidden, notFound, unauthenticated } from '../http/problem';
import { grantInOrganization, memberOf, NO_PERMISSIONS, organizationFacts } from './facts';
import {
  organizationPermissions,
  permissionScope,
  type OrganizationPermission,
  type Permission,
  type ProjectPermission,
} from './policy';
import type { ApiPrincipal, OrganizationPrincipal, Principal, UserPrincipal } from './principal';

export const ORG_TOKEN_ORG_PERMISSIONS: ReadonlySet<OrganizationPermission> = Object.freeze(
  new Set<OrganizationPermission>(['org.read', 'org.projects.create']),
);
export const ORG_TOKEN_PROJECT_PERMISSIONS: ReadonlySet<ProjectPermission> = Object.freeze(
  new Set<ProjectPermission>(['project.read', 'project.analyze']),
);

export function orgTokenOrganizationPermissions(
  principal: OrganizationPrincipal,
  organizationId: string,
): ReadonlySet<OrganizationPermission> {
  return principal.organizationId.toLowerCase() === organizationId.toLowerCase()
    ? ORG_TOKEN_ORG_PERMISSIONS
    : NO_PERMISSIONS;
}

export function orgTokenProjectPermissions(
  principal: OrganizationPrincipal,
  organizationId: string,
): ReadonlySet<ProjectPermission> {
  return principal.organizationId.toLowerCase() === organizationId.toLowerCase()
    ? ORG_TOKEN_PROJECT_PERMISSIONS
    : NO_PERMISSIONS;
}

export type AccessScope = Exclude<TokenScope, 'analysis:write' | 'projects:create'>;
const RANK: Record<AccessScope, number> = { read: 1, write: 2, admin: 3 };

/**
 * A session carries every scope; token scopes are hierarchical (admin ⊃ write ⊃ read) except
 * analysis:write and projects:create (which admin implies).
 */
export function hasScope(principal: Principal, scope: TokenScope): boolean {
  if (principal.kind === 'session') return true;
  if (principal.kind === 'project') return scope === 'analysis:write';
  if (principal.kind === 'organization') {
    return (principal.scopes as readonly TokenScope[]).includes(scope);
  }
  // personal and oauth (the internal call's effective scopes) share this generic branch.
  if (scope === 'analysis:write') return principal.scopes.includes('analysis:write');
  if (scope === 'projects:create') {
    return principal.scopes.includes('projects:create') || principal.scopes.includes('admin');
  }
  return principal.scopes.some(
    (s) => s !== 'analysis:write' && s !== 'projects:create' && RANK[s] >= RANK[scope],
  );
}

export function requirePrincipal(request: FastifyRequest): Principal {
  if (!request.principal) throw unauthenticated();
  return request.principal;
}

/**
 * Ensures the request has an API principal (user principal or organization access token — rejecting
 * project analysis tokens with `403 TOKEN_NOT_ALLOWED`). Passing `scope = null` skips the entry
 * scope check and must be followed by `requirePermission` or `requireOrganizationAccess`.
 */
export function requireApiPrincipal(
  request: FastifyRequest,
  scope: TokenScope | null = 'read',
): ApiPrincipal {
  const principal = requirePrincipal(request);
  if (principal.kind === 'project') {
    throw forbidden(
      'TOKEN_NOT_ALLOWED',
      "Project analysis tokens can only upload and read analyses, upload SBOMs, download their project's SBOM and VEX, and claim and upload their project's fixes",
    );
  }
  if (scope !== null && !hasScope(principal, scope)) {
    throw forbidden('INSUFFICIENT_SCOPE', `This token lacks the "${scope}" scope`);
  }
  return principal;
}

/**
 * Ensures the request has an authenticated user principal (session, personal token, or OAuth
 * grant — rejecting project analysis tokens and organization access tokens with
 * `403 TOKEN_NOT_ALLOWED`). Passing `scope = null` skips the entry scope check and must be
 * followed by `requirePermission` or `requireOrganizationAccess` to enforce the effective scope.
 */
export function requireUser(
  request: FastifyRequest,
  scope: TokenScope | null = 'read',
): UserPrincipal {
  const principal = requireApiPrincipal(request, null);
  if (principal.kind === 'organization') {
    throw forbidden(
      'TOKEN_NOT_ALLOWED',
      'Organization tokens can only read organization resources, create projects, and upload analyses',
    );
  }
  if (scope !== null && !hasScope(principal, scope))
    throw forbidden('INSUFFICIENT_SCOPE', `This token lacks the "${scope}" scope`);
  return principal;
}

/**
 * 0.16 fix MRs B1: the fix claim and result routes take a project analysis token only; a personal
 * token (even with `analysis:write`), an OAuth grant and a session are 403 `TOKEN_NOT_ALLOWED`.
 */
export function requireProjectToken(
  request: FastifyRequest,
): Extract<Principal, { kind: 'project' }> {
  const principal = requirePrincipal(request);
  if (principal.kind !== 'project') {
    throw forbidden(
      'TOKEN_NOT_ALLOWED',
      'Only a project analysis token can claim and upload fixes',
    );
  }
  return principal;
}

export function requireSession(request: FastifyRequest): Extract<Principal, { kind: 'session' }> {
  const principal = requirePrincipal(request);
  if (principal.kind !== 'session') {
    throw forbidden('SESSION_REQUIRED', 'This action requires a browser session, not a token');
  }
  return principal;
}

export function requireInstanceAdmin(request: FastifyRequest): UserPrincipal {
  const principal = requireUser(request, 'admin');
  if (!principal.user.isInstanceAdmin) throw forbidden('FORBIDDEN', 'Instance administrators only');
  return principal;
}

export interface AccessContext {
  db: Executor;
}

type AccessDeps = { db: Db };

/** The access context of a request (rbac-audit.md §5); give `db` to read inside a transaction. */
export function accessOf(deps: AccessDeps): AccessContext & { db: Db };
export function accessOf(deps: AccessDeps, db: Executor): AccessContext;
export function accessOf(deps: AccessDeps, db: Executor = deps.db): AccessContext {
  return { db };
}

/**
 * rbac-audit.md §3.3 steps 3–5: 404 when the caller holds not even `visibility` (the object is
 * invisible to it), 403 FORBIDDEN when its role lacks `permission` (whatever the token), 403
 * INSUFFICIENT_SCOPE when the role allows it but the token lacks the permission's scope.
 */
export function requirePermission<P extends Permission>(
  principal: ApiPrincipal,
  granted: ReadonlySet<P>,
  permission: P,
  visibility: P,
  what: string,
  options?: { scope?: TokenScope },
): void {
  if (!granted.has(visibility)) throw notFound(what);
  if (!granted.has(permission)) throw forbidden('FORBIDDEN', 'Your role does not allow this');
  const scope = options?.scope ?? permissionScope(permission);
  if (!hasScope(principal, scope)) {
    throw forbidden('INSUFFICIENT_SCOPE', `This token lacks the "${scope}" scope`);
  }
}

export interface OrganizationAccess {
  organizationId: string;
  /** The organisation's key (an audit event's organization reference, rbac-audit.md §8). */
  organizationKey: string;
  role: OrganizationRole | null;
  permissions: ReadonlySet<OrganizationPermission>;
}

/**
 * One query: the organisation, the caller's membership, and whether it has a grant in it. Then
 * rbac-audit.md §3.3: 404, 403 FORBIDDEN, 403 INSUFFICIENT_SCOPE.
 */
export async function requireOrganizationAccess(
  access: AccessContext,
  principal: ApiPrincipal,
  organizationId: string,
  permission: OrganizationPermission,
  options?: { scope?: TokenScope },
): Promise<OrganizationAccess> {
  if (principal.kind === 'organization') {
    const [row] = await access.db
      .select({ id: organizations.id, organizationKey: organizations.key })
      .from(organizations)
      .where(eq(organizations.id, organizationId));
    const permissions = row ? orgTokenOrganizationPermissions(principal, row.id) : NO_PERMISSIONS;
    requirePermission(principal, permissions, permission, 'org.read', 'Organization', options);
    if (!row) throw notFound('Organization');
    return {
      organizationId: row.id,
      organizationKey: row.organizationKey,
      role: null,
      permissions,
    };
  }
  const [row] = await access.db
    .select({
      organizationKey: organizations.key,
      organizationRole: memberships.role,
      hasProjectGrant: grantInOrganization(principal.user, organizations.id),
    })
    .from(organizations)
    .leftJoin(memberships, memberOf(principal.user, organizations.id))
    .where(eq(organizations.id, organizationId));
  const permissions = row
    ? organizationPermissions(organizationFacts(principal.user, row))
    : NO_PERMISSIONS;
  requirePermission(principal, permissions, permission, 'org.read', 'Organization', options);
  // requirePermission refused a missing organisation (it holds not even org.read).
  if (!row) throw notFound('Organization');
  return {
    organizationId,
    organizationKey: row.organizationKey,
    role: row.organizationRole ?? null,
    permissions,
  };
}

/**
 * 4E-1 §3: an organisation-level membership (any role), or an instance admin. A user who only
 * holds project grants in the organisation sees it (org.read), so it gets 403 FORBIDDEN here; an
 * invisible organisation is a 404, as everywhere.
 */
export async function requireOrganizationMember(
  access: AccessContext,
  principal: UserPrincipal,
  organizationId: string,
): Promise<OrganizationAccess> {
  const org = await requireOrganizationAccess(access, principal, organizationId, 'org.read');
  if (org.role === null && !principal.user.isInstanceAdmin) {
    throw forbidden('FORBIDDEN', 'Only members of the organisation can do this');
  }
  return org;
}

/**
 * GET /users/lookup (rbac-audit.md §3.4 notes): an instance admin, or a user holding
 * `org.members.manage` in at least one organisation, with a token of the `admin` scope.
 */
export async function requireMembersManager(
  access: AccessContext,
  principal: UserPrincipal,
): Promise<void> {
  if (!hasScope(principal, 'admin')) {
    throw forbidden('INSUFFICIENT_SCOPE', 'This token lacks the "admin" scope');
  }
  if (principal.user.isInstanceAdmin) return;
  const rows = await access.db
    .select({ role: memberships.role })
    .from(memberships)
    .where(eq(memberships.userId, principal.user.id));
  const manages = rows.some((r) =>
    organizationPermissions({
      instanceAdmin: false,
      organizationRole: r.role,
      projectRole: null,
      hasProjectGrantInOrganization: false,
    }).has('org.members.manage'),
  );
  if (!manages) throw forbidden('FORBIDDEN', 'Your role does not allow this');
}
