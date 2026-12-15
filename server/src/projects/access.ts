import { LLM_FEATURES } from '@qualor/shared';
import { and, eq, inArray, type SQL } from 'drizzle-orm';
import {
  hasScope,
  ORG_TOKEN_PROJECT_PERMISSIONS,
  orgTokenProjectPermissions,
  requireOrganizationAccess,
  requirePermission,
  type AccessContext,
} from '../auth/access';
import { grantOf, memberOf, projectFacts } from '../auth/facts';
import { projectPermissions, type ProjectPermission } from '../auth/policy';
import type { ApiPrincipal, Principal } from '../auth/principal';
import type { UserRow } from '../auth/sessions';
import {
  analyses,
  branches,
  issues,
  llmRequests,
  memberships,
  projectMemberships,
  projects,
  type LlmRequestRow,
  type OrganizationRole,
  type ProjectRole,
} from '../db/schema';
import { forbidden, notFound, ProblemError } from '../http/problem';
import { resolveEnsureOrganizationId } from './ensure';

export type ProjectRow = typeof projects.$inferSelect;

/** The access facts every project helper selects next to its object (ruling RB2). */
const FACTS = { organizationRole: memberships.role, projectRole: projectMemberships.role };

/** What the caller may do on the project of `row`. */
function granted(
  user: UserRow,
  row: { organizationRole: OrganizationRole | null; projectRole: ProjectRole | null },
): ReadonlySet<ProjectPermission> {
  return projectPermissions(projectFacts(user, row));
}

/**
 * The project in the path. rbac-audit.md §3.3: 404 when it does not exist or the caller cannot
 * read it, 403 FORBIDDEN when its role lacks `permission`, 403 INSUFFICIENT_SCOPE when its token
 * does.
 */
export async function projectForUser(
  access: AccessContext,
  principal: ApiPrincipal,
  projectId: string,
  permission: ProjectPermission,
): Promise<ProjectRow> {
  if (principal.kind === 'organization') {
    const [project] = await access.db.select().from(projects).where(eq(projects.id, projectId));
    if (!project) throw notFound('Project');
    requirePermission(
      principal,
      orgTokenProjectPermissions(principal, project.organizationId),
      permission,
      'project.read',
      'Project',
    );
    return project;
  }
  const [row] = await access.db
    .select({ project: projects, ...FACTS })
    .from(projects)
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(eq(projects.id, projectId));
  if (!row) throw notFound('Project');
  requirePermission(principal, granted(principal.user, row), permission, 'project.read', 'Project');
  return row.project;
}

/**
 * The project named by `projectKey` for a caller that can see it, else 404 `PROJECT_NOT_FOUND`
 * (a project token sees its own project only; an organization token sees its organization's
 * projects only). `user` is null for a project token.
 */
async function keyedProject(
  access: AccessContext,
  principal: Principal,
  projectKey: string,
): Promise<{
  project: ProjectRow;
  user: ApiPrincipal | null;
  permissions: ReadonlySet<ProjectPermission>;
}> {
  const missing = new ProblemError(404, 'PROJECT_NOT_FOUND', 'Project not found');
  if (principal.kind === 'project') {
    const [project] = await access.db.select().from(projects).where(eq(projects.key, projectKey));
    if (!project || project.id !== principal.projectId) throw missing;
    return { project, user: null, permissions: new Set() };
  }
  if (principal.kind === 'organization') {
    const [project] = await access.db.select().from(projects).where(eq(projects.key, projectKey));
    if (!project || project.organizationId !== principal.organizationId) throw missing;
    return { project, user: principal, permissions: ORG_TOKEN_PROJECT_PERMISSIONS };
  }
  const [row] = await access.db
    .select({ project: projects, ...FACTS })
    .from(projects)
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(eq(projects.key, projectKey));
  if (!row) throw missing;
  const permissions = granted(principal.user, row);
  if (!permissions.has('project.read')) throw missing;
  return { project: row.project, user: principal, permissions };
}

/**
 * The 📤 endpoints (ruling R2): the project named by `?projectKey`. A project token must belong to
 * it; a user needs `project.analyze` on it and a token with `analysis:write` (a session has every
 * scope). An unknown or invisible project is 404 `PROJECT_NOT_FOUND` — distinct from the plain
 * `NOT_FOUND` of a route this server does not have (the CLI relies on that, ruling N3).
 */
export async function projectForUpload(
  access: AccessContext,
  principal: Principal,
  projectKey: string,
): Promise<ProjectRow> {
  const { project, user, permissions } = await keyedProject(access, principal, projectKey);
  if (user) requirePermission(user, permissions, 'project.analyze', 'project.read', 'Project');
  return project;
}

export type BomProjectResolution =
  | { kind: 'existing'; project: ProjectRow }
  | { kind: 'create'; organizationId: string; key: string };

async function findVisibleProject(
  access: AccessContext,
  principal: ApiPrincipal,
  where: SQL,
): Promise<{ project: ProjectRow; permissions: ReadonlySet<ProjectPermission> } | null> {
  if (principal.kind === 'organization') {
    const [project] = await access.db.select().from(projects).where(where);
    if (!project || project.organizationId !== principal.organizationId) return null;
    return { project, permissions: ORG_TOKEN_PROJECT_PERMISSIONS };
  }
  const [row] = await access.db
    .select({ project: projects, ...FACTS })
    .from(projects)
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(where);
  if (!row) return null;
  const permissions = granted(principal.user, row);
  if (!permissions.has('project.read')) return null;
  return { project: row.project, permissions };
}

async function findProjectById(
  access: AccessContext,
  projectId: string,
): Promise<typeof projects.$inferSelect | undefined> {
  const [project] = await access.db.select().from(projects).where(eq(projects.id, projectId));
  return project;
}

async function resolveProjectTokenBomTarget(
  access: AccessContext,
  principal: Extract<Principal, { kind: 'project' }>,
  target: { projectId?: string; projectName?: string; autoCreate: boolean },
  missing: () => ProblemError,
): Promise<BomProjectResolution> {
  const project = await findProjectById(access, principal.projectId);
  if (target.projectId !== undefined) {
    if (!project || project.id !== target.projectId) throw missing();
    return { kind: 'existing', project };
  }
  if (target.projectName === undefined) {
    if (!project) throw missing();
    return { kind: 'existing', project };
  }
  if (project && project.key === target.projectName) {
    return { kind: 'existing', project };
  }
  if (target.autoCreate) {
    throw forbidden(
      'TOKEN_NOT_ALLOWED',
      'A project token cannot create projects; use an organization token or personal token',
    );
  }
  throw missing();
}

/**
 * Resolves the target project for a Dependency-Track BOM upload (`POST` or `PUT /api/v1/bom`),
 * honoring `project` UUID, `projectName` key, or project-token identity, and optionally preparing
 * organization/scope checks for `autoCreate` when a named project does not yet exist.
 */
export async function projectForBomUpload(
  access: AccessContext,
  principal: Principal,
  target: { projectId?: string; projectName?: string; autoCreate: boolean },
): Promise<BomProjectResolution> {
  const missing = (): ProblemError =>
    new ProblemError(404, 'PROJECT_NOT_FOUND', 'Project not found');

  if (principal.kind === 'project') {
    return resolveProjectTokenBomTarget(access, principal, target, missing);
  }

  if (target.projectId !== undefined) {
    const found = await findVisibleProject(access, principal, eq(projects.id, target.projectId));
    if (!found) throw missing();
    requirePermission(principal, found.permissions, 'project.analyze', 'project.read', 'Project');
    return { kind: 'existing', project: found.project };
  }

  if (target.projectName === undefined) {
    throw new ProblemError(422, 'VALIDATION_FAILED', 'Specify project (UUID) or projectName');
  }

  const found = await findVisibleProject(access, principal, eq(projects.key, target.projectName));
  if (found) {
    requirePermission(principal, found.permissions, 'project.analyze', 'project.read', 'Project');
    return { kind: 'existing', project: found.project };
  }
  if (!target.autoCreate) throw missing();

  const organizationId = await resolveEnsureOrganizationId(access, principal, undefined);
  await requireOrganizationAccess(access, principal, organizationId, 'org.projects.create');
  if (!hasScope(principal, 'analysis:write')) {
    throw forbidden('INSUFFICIENT_SCOPE', 'This token lacks the "analysis:write" scope');
  }
  return { kind: 'create', organizationId, key: target.projectName };
}

/**
 * The SBOM and VEX downloads: the project named by `?projectKey`, read by its own project token,
 * or by a user with `project.read` and a token of the `read` scope. An unknown project, one the
 * caller cannot see and another project's token are the same 404 `PROJECT_NOT_FOUND`.
 */
export async function projectForExport(
  access: AccessContext,
  principal: Principal,
  projectKey: string,
): Promise<ProjectRow> {
  const { project, user, permissions } = await keyedProject(access, principal, projectKey);
  if (user) requirePermission(user, permissions, 'project.read', 'project.read', 'Project');
  return project;
}

export type BranchRow = typeof branches.$inferSelect;

/**
 * A branch whose project grants the caller `permission`. A missing branch and a branch of a
 * project the caller cannot see are the same 404 (`Branch not found`), so the answer never
 * reveals that another organisation's branch exists. One query either way (the facts are
 * joined), so neither can be told apart by timing.
 */
export async function branchForUser(
  access: AccessContext,
  principal: ApiPrincipal,
  branchId: string,
  permission: ProjectPermission,
): Promise<BranchRow> {
  if (principal.kind === 'organization') {
    const [row] = await access.db
      .select({ branch: branches, organizationId: projects.organizationId })
      .from(branches)
      .innerJoin(projects, eq(projects.id, branches.projectId))
      .where(eq(branches.id, branchId));
    if (!row) throw notFound('Branch');
    requirePermission(
      principal,
      orgTokenProjectPermissions(principal, row.organizationId),
      permission,
      'project.read',
      'Branch',
    );
    return row.branch;
  }
  const [row] = await access.db
    .select({ branch: branches, organizationId: projects.organizationId, ...FACTS })
    .from(branches)
    .innerJoin(projects, eq(projects.id, branches.projectId))
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(eq(branches.id, branchId));
  if (!row) throw notFound('Branch');
  requirePermission(principal, granted(principal.user, row), permission, 'project.read', 'Branch');
  return row.branch;
}

export type IssueRow = typeof issues.$inferSelect;

/**
 * An issue whose project grants the caller `permission`, with the same non-disclosure as
 * {@link branchForUser}: a missing issue and an issue of a project the caller cannot see are the
 * same 404 (`Issue not found`), answered by one query either way.
 */
export async function issueForUser(
  access: AccessContext,
  principal: ApiPrincipal,
  issueId: string,
  permission: ProjectPermission,
): Promise<IssueRow> {
  if (principal.kind === 'organization') {
    const [row] = await access.db
      .select({ issue: issues, organizationId: projects.organizationId })
      .from(issues)
      .innerJoin(projects, eq(projects.id, issues.projectId))
      .where(eq(issues.id, issueId));
    if (!row) throw notFound('Issue');
    requirePermission(
      principal,
      orgTokenProjectPermissions(principal, row.organizationId),
      permission,
      'project.read',
      'Issue',
    );
    return row.issue;
  }
  const [row] = await access.db
    .select({ issue: issues, organizationId: projects.organizationId, ...FACTS })
    .from(issues)
    .innerJoin(projects, eq(projects.id, issues.projectId))
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(eq(issues.id, issueId));
  if (!row) throw notFound('Issue');
  requirePermission(principal, granted(principal.user, row), permission, 'project.read', 'Issue');
  return row.issue;
}

export type AnalysisRow = typeof analyses.$inferSelect;

/**
 * GET /analyses/:id: the project token of its project, or a user with `project.read` on it and a
 * token of the `read` or `analysis:write` scope (api.md §3). A missing and an invisible analysis
 * are one 404, answered by one query either way.
 */
export async function analysisForPrincipal(
  access: AccessContext,
  principal: Principal,
  analysisId: string,
): Promise<{ analysis: AnalysisRow; branch: BranchRow | null }> {
  if (principal.kind === 'project') {
    const [row] = await access.db
      .select({ analysis: analyses, branch: branches })
      .from(analyses)
      .leftJoin(branches, eq(branches.id, analyses.branchId))
      .where(eq(analyses.id, analysisId));
    if (!row || row.analysis.projectId !== principal.projectId) throw notFound('Analysis');
    return row;
  }
  if (principal.kind === 'organization') {
    const [row] = await access.db
      .select({ analysis: analyses, branch: branches, organizationId: projects.organizationId })
      .from(analyses)
      .innerJoin(projects, eq(projects.id, analyses.projectId))
      .leftJoin(branches, eq(branches.id, analyses.branchId))
      .where(eq(analyses.id, analysisId));
    if (!row || row.organizationId !== principal.organizationId) throw notFound('Analysis');
    if (!hasScope(principal, 'read') && !hasScope(principal, 'analysis:write')) {
      throw forbidden('INSUFFICIENT_SCOPE', 'This token lacks the "read" scope');
    }
    return { analysis: row.analysis, branch: row.branch };
  }
  const [row] = await access.db
    .select({ analysis: analyses, branch: branches, ...FACTS })
    .from(analyses)
    .innerJoin(projects, eq(projects.id, analyses.projectId))
    .leftJoin(branches, eq(branches.id, analyses.branchId))
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(eq(analyses.id, analysisId));
  if (!row || !granted(principal.user, row).has('project.read')) {
    throw notFound('Analysis');
  }
  if (!hasScope(principal, 'read') && !hasScope(principal, 'analysis:write')) {
    throw forbidden('INSUFFICIENT_SCOPE', 'This token lacks the "read" scope');
  }
  return { analysis: row.analysis, branch: row.branch };
}

/**
 * An AI request, through its project (rbac-audit.md §3.4 notes), so a project grant counts: read
 * it with `project.read`, post it with `ai.use`. A missing request and one of a project the
 * caller cannot see are the same 404 (`Request not found`), answered by one query either way. The
 * record of a review call (6I-3) is not an AI request of this API: it reads as missing.
 */
export async function aiRequestFor(
  access: AccessContext,
  principal: ApiPrincipal,
  requestId: string,
  permission: ProjectPermission,
): Promise<LlmRequestRow> {
  if (principal.kind === 'organization') {
    const [row] = await access.db
      .select({ request: llmRequests, organizationId: projects.organizationId })
      .from(llmRequests)
      .innerJoin(projects, eq(projects.id, llmRequests.projectId))
      .where(and(eq(llmRequests.id, requestId), inArray(llmRequests.feature, [...LLM_FEATURES])));
    if (!row) throw notFound('Request');
    requirePermission(
      principal,
      orgTokenProjectPermissions(principal, row.organizationId),
      permission,
      'project.read',
      'Request',
    );
    return row.request;
  }
  const [row] = await access.db
    .select({ request: llmRequests, ...FACTS })
    .from(llmRequests)
    .innerJoin(projects, eq(projects.id, llmRequests.projectId))
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(and(eq(llmRequests.id, requestId), inArray(llmRequests.feature, [...LLM_FEATURES])));
  if (!row) throw notFound('Request');
  requirePermission(principal, granted(principal.user, row), permission, 'project.read', 'Request');
  return row.request;
}
