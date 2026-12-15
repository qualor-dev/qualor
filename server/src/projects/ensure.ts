import { and, asc, eq, inArray } from 'drizzle-orm';
import { hasScope, type AccessContext } from '../auth/access';
import { ORGANIZATION_ROLES, ROLE_PERMISSIONS } from '../auth/policy';
import type { ApiPrincipal } from '../auth/principal';
import type { Db } from '../db/client';
import { PG_UNIQUE_VIOLATION, pgErrorCode } from '../db/errors';
import { first } from '../db/rows';
import { memberships, organizations, projects } from '../db/schema';
import { conflict, forbidden, ProblemError } from '../http/problem';
import type { ProjectRow } from './access';
import { type AuditedActor, createProject } from './create';

const MAX_LISTED_ORGANIZATIONS = 5;

const PROJECT_CREATOR_ROLES = ORGANIZATION_ROLES.filter((role) =>
  ROLE_PERMISSIONS[role].organization.includes('org.projects.create'),
);

export interface EnsureProjectInput {
  organizationId: string;
  key: string;
  name: string;
  mainBranchName: string;
  createdBy: AuditedActor;
}

export interface EnsureProjectResult {
  project: ProjectRow;
  created: boolean;
}

async function findOrganizationIdByKey(db: Db, organizationKey: string): Promise<string | null> {
  const [org] = await db
    .select({ id: organizations.id })
    .from(organizations)
    .where(eq(organizations.key, organizationKey));
  return org?.id ?? null;
}

async function resolveOrganizationPrincipalOrgId(
  access: AccessContext,
  principal: Extract<ApiPrincipal, { kind: 'organization' }>,
  organizationKey: string | undefined,
): Promise<string> {
  if (organizationKey !== undefined) {
    const orgId = await findOrganizationIdByKey(access.db, organizationKey);
    if (orgId !== principal.organizationId) {
      throw new ProblemError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
    }
    return orgId;
  }
  if (!hasScope(principal, 'projects:create')) {
    throw forbidden('INSUFFICIENT_SCOPE', 'This token lacks the "projects:create" scope');
  }
  return principal.organizationId;
}

function listEligibleOrganizations(
  db: Db,
  user: { id: string; isInstanceAdmin: boolean },
): Promise<{ id: string; key: string }[]> {
  if (user.isInstanceAdmin) {
    return db
      .select({ id: organizations.id, key: organizations.key })
      .from(organizations)
      .orderBy(asc(organizations.key))
      .limit(MAX_LISTED_ORGANIZATIONS + 1);
  }
  return db
    .select({ id: organizations.id, key: organizations.key })
    .from(memberships)
    .innerJoin(organizations, eq(organizations.id, memberships.organizationId))
    .where(and(eq(memberships.userId, user.id), inArray(memberships.role, PROJECT_CREATOR_ROLES)))
    .orderBy(asc(organizations.key))
    .limit(MAX_LISTED_ORGANIZATIONS + 1);
}

/**
 * Resolves the target organization id for `POST /projects/ensure`.
 * When `organizationKey` is given, unknown keys fail with `404 ORGANIZATION_NOT_FOUND` (the route
 * handler maps invisible org 404s from `requireOrganizationAccess` to the same error).
 * When `organizationKey` is omitted, eligible organizations are queried and checked in exact
 * precedence: 0 eligible orgs (`403 FORBIDDEN`) -> token scope (`403 INSUFFICIENT_SCOPE`) ->
 * multiple eligible orgs (`409 ORGANIZATION_REQUIRED`) -> single org id.
 * For an `OrganizationPrincipal`, omitted `organizationKey` checks `projects:create` scope and
 * returns `principal.organizationId`; another org or unknown key throws `404 ORGANIZATION_NOT_FOUND`.
 */
export async function resolveEnsureOrganizationId(
  access: AccessContext,
  principal: ApiPrincipal,
  organizationKey: string | undefined,
): Promise<string> {
  if (principal.kind === 'organization') {
    return resolveOrganizationPrincipalOrgId(access, principal, organizationKey);
  }

  if (organizationKey !== undefined) {
    const orgId = await findOrganizationIdByKey(access.db, organizationKey);
    if (orgId === null) {
      throw new ProblemError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
    }
    return orgId;
  }

  const rows = await listEligibleOrganizations(access.db, principal.user);
  if (rows.length === 0) {
    throw forbidden('FORBIDDEN', 'Your role does not allow creating projects in any organization');
  }
  if (!hasScope(principal, 'projects:create')) {
    throw forbidden('INSUFFICIENT_SCOPE', 'This token lacks the "projects:create" scope');
  }
  if (rows.length > 1) {
    const keys = rows.slice(0, MAX_LISTED_ORGANIZATIONS).map((r) => r.key);
    const shown =
      rows.length > MAX_LISTED_ORGANIZATIONS ? `${keys.join(', ')}, …` : keys.join(', ');
    throw conflict(
      'ORGANIZATION_REQUIRED',
      `Multiple organizations allow creating projects (${shown}); specify organizationKey`,
    );
  }
  return first(rows).id;
}

/**
 * Idempotently creates a project and its main branch in `input.organizationId`.
 * Returns `{ project, created: true }` on insert, `{ project, created: false }` when the key
 * already belongs to `input.organizationId`, or throws `409 PROJECT_KEY_TAKEN` if another
 * organization owns that key.
 */
export async function ensureProjectInOrganization(
  db: Db,
  input: EnsureProjectInput,
): Promise<EnsureProjectResult> {
  try {
    const project = await db.transaction((tx) => createProject(tx, input));
    return { project, created: true };
  } catch (err) {
    if (pgErrorCode(err) !== PG_UNIQUE_VIOLATION) throw err;
  }

  const [existing] = await db.select().from(projects).where(eq(projects.key, input.key));
  if (existing && existing.organizationId === input.organizationId) {
    return { project: existing, created: false };
  }
  throw conflict('PROJECT_KEY_TAKEN', 'That project key is already taken');
}
