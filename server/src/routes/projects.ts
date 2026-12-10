import { compareCodeUnits, type ScmProvider } from '@qualor/shared';
import { and, asc, eq, gt, ilike, inArray, isNull, or } from 'drizzle-orm';
import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteDeps } from '../app';
import {
  accessOf,
  hasScope,
  orgTokenProjectPermissions,
  requireApiPrincipal,
  requireOrganizationAccess,
  requireUser,
  type AccessContext,
} from '../auth/access';
import { canonicalJson } from '../audit/canonical';
import { PROJECT_CHANGE_FIELDS } from '../audit/catalogue';
import { actorOf } from '../audit/recorder';
import { projectRefs } from '../audit/refs';
import { projectFacts, visibleProjectsCondition } from '../auth/facts';
import { permissionScope, PROJECT_PERMISSIONS, projectPermissions } from '../auth/policy';
import type { ApiPrincipal } from '../auth/principal';
import type { UserRow } from '../auth/sessions';
import type { Executor } from '../db/client';
import { PG_UNIQUE_VIOLATION, pgErrorCode } from '../db/errors';
import { first } from '../db/rows';
import {
  analyses,
  apiTokens,
  branches,
  memberships,
  projectMemberships,
  projects,
  qualityGates,
  scmConnections,
  type OrganizationRole,
  type ProjectRole,
} from '../db/schema';
import { decodeCursor, pageQuery, pageSchema, toPage } from '../http/pagination';
import { conflict, notFound, ProblemError, validationFailed } from '../http/problem';
import {
  createdTokenSchema,
  expiresAtFrom,
  gateStatusSchema,
  idParams,
  iso,
  isoOrNull,
  noContent,
  text,
  timestamp,
  tokenDto,
  tokenSchema,
} from '../http/schemas';
import type { Limits } from '../limits';
import {
  organizationAutoFixEnabled,
  projectAutoFixEnabled,
  projectExcludedFromAi,
} from '../llm/auto-fix-settings';
import { readLlmSettings } from '../llm/settings';
import { headlineMeasures } from '../measures/read';
import { containsPattern } from '../issues/query';
import { ORGANIZATION_KEY_PATTERN, PROJECT_KEY_PATTERN } from '../patterns';
import { projectForUser, type ProjectRow } from '../projects/access';
import { mergeMatches, parseRemote, projectsForRemote } from '../projects/by-repository';
import { projectsByScmId, RepositoryIdCache } from '../projects/by-repository-scm';
import { createProject } from '../projects/create';
import { ensureProjectInOrganization, resolveEnsureOrganizationId } from '../projects/ensure';
import { createProjectToken } from '../projects/tokens';
import { queueRemapPurgeIfCopies, queueSnapshotPurge } from '../review/jobs';
import { projectAiReview } from '../review/settings';
import { listAzureRepositories } from '../scm/azure/connections';
import { AZURE_REPOSITORY_ID } from '../scm/azure/url';
import { forgetForeignMergeRequestUrls, scmDepsOf } from '../scm/connections';
import { codeSpan } from '../scm/markdown';
import { ScmError } from '../scm/provider';
import { anyProjectRefProblem, PROVIDER } from '../scm/providers';
import { projectAutoFixSchema } from './auto-fix';
import { vulnerabilitySettingsOf } from '../versions/settings';
import { mainOpenCounts, portfolioVulnerabilityFacts } from '../vulnerabilities/portfolio';
import { newVulnerabilityMarkers } from '../vulnerabilities/summary';
import { enqueueRecheck } from '../vulnerabilities/recheck';
import { readVulndbSettings } from '../vulndb/settings';
import { projectAiReviewSchema } from './review';
import { scmProjectRef } from './scm-connections';

export const newCodeDefinitionSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('days'), value: z.number().int().min(1).max(3_650) }),
  z.strictObject({ type: z.literal('previous_version') }),
  z.strictObject({ type: z.literal('analysis'), analysisId: z.uuid() }),
]);

export const branchSummarySchema = z.object({
  id: z.uuid(),
  name: z.string(),
  gateStatus: gateStatusSchema.nullable(),
  /** The last succeeded analysis (`GET /analyses/{id}` has its gate result); null before one. */
  lastAnalysisId: z.uuid().nullable(),
  lastAnalyzedAt: timestamp.nullable(),
  /** Headline measures of the last analysis (measures/read.ts HEADLINE_METRICS). */
  measures: z.record(z.string(), z.number().nullable()),
});

export const projectSchema = z.object({
  id: z.uuid(),
  organizationId: z.uuid(),
  key: z.string(),
  name: z.string(),
  mainBranchName: z.string(),
  qualityGateId: z.uuid().nullable(),
  newCodeDefinition: newCodeDefinitionSchema.nullable(),
  /** scm.md §2.2: the GitLab connection and project that decorate this project, or null. */
  scmConnectionId: z.uuid().nullable(),
  scmProjectRef: z.string().nullable(),
  createdAt: timestamp,
  updatedAt: timestamp,
  mainBranch: branchSummarySchema.nullable(),
  /** rbac-audit.md §16: the caller's effective permissions on the project (the UI hides the rest). */
  permissions: z.array(z.enum(PROJECT_PERMISSIONS)),
  /**
   * 4E-3a §2, §4: whether automatic fix suggestions are available (the enterprise feature
   * llm.auto-fix), the project is not opted out of them, and the organisation has them on.
   */
  autoFix: projectAutoFixSchema,
  /**
   * 6I-2: whether AI review is on for the project, whether its organisation has it on (the
   * organisation admin switches it on in Settings → AI), and why it does not run for the
   * project.
   */
  aiReview: projectAiReviewSchema,
  /**
   * Dependency vulnerability monitoring: how many tracked targets have new vulnerabilities (main,
   * branches, versions), the main branch's open Critical and High vulnerabilities (null until it
   * has a dependency inventory), the distinct exploited (KEV) ids open on main and the tracked
   * versions (null without `vuln.priority`), and how many tracked versions have an open
   * vulnerability. Open means effective-open and not ignored. The three counts are for the
   * projects list: only `GET /projects` fills them, one project's answers give them as null.
   * Null while the instance or the project switch is off.
   */
  vulnerabilities: z
    .object({
      newIn: z.object({
        main: z.boolean(),
        branches: z.number().int(),
        versions: z.number().int(),
      }),
      main: z.object({ critical: z.number().int(), high: z.number().int() }).nullable(),
      exploited: z.number().int().nullable(),
      vulnerableReleases: z.number().int().nullable(),
    })
    .nullable(),
});
export type ProjectDto = z.infer<typeof projectSchema>;

const projectKey = z.string().regex(PROJECT_KEY_PATTERN);
const ensureProjectResponseSchema = z.object({
  id: z.uuid(),
  organizationId: z.uuid(),
  key: z.string(),
  name: z.string(),
  mainBranchName: z.string(),
  created: z.boolean(),
});
const projectTokenParams = z.strictObject({ id: z.uuid(), tokenId: z.uuid() });

/** Who reads the DTOs: its permissions go into each one. */
export interface ProjectViewer {
  access: AccessContext;
  principal: ApiPrincipal;
}

/** What the DTOs need beyond the rows: the live limits (enterprise.md §7). */
export interface ProjectDtoDeps {
  db: Executor;
  limits: Limits;
}

/** What only some answers carry. */
export interface ProjectDtoOptions {
  /**
   * The vulnerability counts of the projects list (`main`, `exploited`, `vulnerableReleases`).
   * Without it they are null, and the queries behind them do not run.
   */
  vulnerabilityCounts?: boolean;
}

/** The viewer's organisation roles and project grants for `rows`: two queries, none for an admin. */
async function viewerRoles(
  db: Executor,
  rows: readonly ProjectRow[],
  user: UserRow,
): Promise<{
  organizationRoles: Map<string, OrganizationRole>;
  projectRoles: Map<string, ProjectRole>;
}> {
  if (user.isInstanceAdmin) return { organizationRoles: new Map(), projectRoles: new Map() };
  const organizationIds = [...new Set(rows.map((r) => r.organizationId))];
  const [orgRows, grantRows] = await Promise.all([
    db
      .select({ organizationId: memberships.organizationId, role: memberships.role })
      .from(memberships)
      .where(
        and(eq(memberships.userId, user.id), inArray(memberships.organizationId, organizationIds)),
      ),
    db
      .select({ projectId: projectMemberships.projectId, role: projectMemberships.role })
      .from(projectMemberships)
      .where(
        and(
          eq(projectMemberships.userId, user.id),
          inArray(
            projectMemberships.projectId,
            rows.map((r) => r.id),
          ),
        ),
      ),
  ]);
  return {
    organizationRoles: new Map(orgRows.map((r) => [r.organizationId, r.role])),
    projectRoles: new Map(grantRows.map((r) => [r.projectId, r.role])),
  };
}

export async function projectDtos(
  deps: ProjectDtoDeps,
  rows: readonly ProjectRow[],
  viewer: ProjectViewer,
  options: ProjectDtoOptions = {},
): Promise<ProjectDto[]> {
  if (rows.length === 0) return [];
  const { db } = deps;
  const { principal } = viewer;
  const roles =
    principal.kind === 'organization' ? null : await viewerRoles(db, rows, principal.user);
  const autoFixAvailable = deps.limits.llm.automaticFixSuggestions;
  const llmSettings = await readLlmSettings(db);
  const mains = await db
    .select({ branch: branches, gateStatus: analyses.gateStatus })
    .from(branches)
    .leftJoin(analyses, eq(analyses.id, branches.lastAnalysisId))
    .where(
      and(
        inArray(
          branches.projectId,
          rows.map((r) => r.id),
        ),
        eq(branches.isMain, true),
      ),
    );
  const byProject = new Map(mains.map((m) => [m.branch.projectId, m]));
  const headlines = await headlineMeasures(
    db,
    mains.flatMap((m) => (m.branch.lastAnalysisId ? [m.branch.lastAnalysisId] : [])),
  );
  const ids = rows.map((r) => r.id);
  // Null for every project while the instance switch is off, and for those whose own is off.
  const instanceEnabled = (await readVulndbSettings(db)).enabled;
  const monitored = instanceEnabled ? await vulnerabilitySettingsOf(db, ids) : null;
  const markers = monitored ? await newVulnerabilityMarkers(db, ids) : null;
  // The counts beside the marker, for the projects list only: a fixed number of queries for the
  // whole page, never one per project.
  const counted = options.vulnerabilityCounts === true ? monitored : null;
  const facts = counted
    ? await portfolioVulnerabilityFacts(db, ids, {
        priority: deps.limits.vulnerabilities.priority,
        instanceEnabled,
      })
    : null;
  const mainCounts = counted
    ? await mainOpenCounts(
        db,
        mains.flatMap((m) =>
          counted.get(m.branch.projectId)?.enabled === true
            ? [{ projectId: m.branch.projectId, branchId: m.branch.id }]
            : [],
        ),
      )
    : null;
  return rows.map((p) => {
    const main = byProject.get(p.id);
    const marker = markers?.get(p.id);
    return {
      id: p.id,
      organizationId: p.organizationId,
      key: p.key,
      name: p.name,
      mainBranchName: p.mainBranchName,
      qualityGateId: p.qualityGateId,
      newCodeDefinition: p.newCodeDefinition,
      scmConnectionId: p.scmConnectionId,
      scmProjectRef: p.scmProjectRef,
      createdAt: iso(p.createdAt),
      updatedAt: iso(p.updatedAt),
      mainBranch: main
        ? {
            id: main.branch.id,
            name: main.branch.name,
            gateStatus: main.gateStatus,
            lastAnalysisId: main.branch.lastAnalysisId,
            lastAnalyzedAt: isoOrNull(main.branch.lastAnalyzedAt),
            measures: main.branch.lastAnalysisId
              ? (headlines.get(main.branch.lastAnalysisId) ?? {})
              : {},
          }
        : null,
      permissions: (principal.kind === 'organization'
        ? [...orgTokenProjectPermissions(principal, p.organizationId)].filter((perm) =>
            hasScope(principal, permissionScope(perm)),
          )
        : [
            ...projectPermissions(
              projectFacts(principal.user, {
                organizationRole: roles?.organizationRoles.get(p.organizationId) ?? null,
                projectRole: roles?.projectRoles.get(p.id) ?? null,
              }),
            ),
          ]
      ).sort(compareCodeUnits),
      autoFix: {
        available: autoFixAvailable,
        enabled: projectAutoFixEnabled(llmSettings, p),
        organizationEnabled: organizationAutoFixEnabled(llmSettings, p.organizationId),
        excludedFromAi: projectExcludedFromAi(llmSettings, p),
      },
      aiReview: projectAiReview(llmSettings, p),
      vulnerabilities:
        monitored?.get(p.id)?.enabled === true && marker !== undefined
          ? {
              newIn: marker,
              main: mainCounts?.get(p.id) ?? null,
              exploited: facts?.get(p.id)?.exploited ?? null,
              vulnerableReleases: facts?.get(p.id)?.vulnerableReleases ?? null,
            }
          : null,
    };
  });
}

/** The fields a project PATCH may send. */
interface ProjectPatch {
  name?: string;
  mainBranchName?: string;
  newCodeDefinition?: z.infer<typeof newCodeDefinitionSchema> | null;
  qualityGateId?: string | null;
  scmConnectionId?: string | null;
  scmProjectRef?: string | null;
}

/**
 * scm.md §2.2: only a connection of the project's own organisation (a project never changes
 * organisation). Locked FOR KEY SHARE so a concurrent DELETE waits for this update instead of
 * racing it, and locked before the project row: a DELETE locks the connection, then (ON DELETE
 * SET NULL) the projects that reference it, so taking the two in the same order means one waits
 * for the other instead of a deadlock. Answers the connection's provider.
 */
async function lockConnection(
  tx: Executor,
  connectionId: string,
  organizationId: string,
): Promise<ScmProvider> {
  const [connection] = await tx
    .select({ id: scmConnections.id, provider: scmConnections.provider })
    .from(scmConnections)
    .where(
      and(eq(scmConnections.id, connectionId), eq(scmConnections.organizationId, organizationId)),
    )
    .for('key share');
  if (!connection) {
    throw validationFailed([{ path: 'body.scmConnectionId', message: 'Unknown SCM connection' }]);
  }
  return connection.provider;
}

/**
 * scm.md §2.2, github.md §2.3, Azure DevOps design §7.2: the reference is the mapped connection's
 * own kind (a GitLab project id or path, a GitHub owner/repo, an Azure DevOps repository id),
 * checked whenever either changes; without a connection, one some provider takes. `provider` is
 * the sent connection's, when one was sent. Answers the reference to store, in the provider's own
 * form (an Azure DevOps id in lower case), or undefined when the PATCH changes neither.
 */
async function checkedScmProjectRef(
  tx: Executor,
  body: ProjectPatch,
  locked: ProjectRow,
  provider: ScmProvider | null,
): Promise<string | null | undefined> {
  if (body.scmConnectionId === undefined && body.scmProjectRef === undefined) return undefined;
  const connectionId =
    body.scmConnectionId !== undefined ? body.scmConnectionId : locked.scmConnectionId;
  const ref = body.scmProjectRef !== undefined ? body.scmProjectRef : locked.scmProjectRef;
  if (ref === null) return null;
  let kind = provider;
  if (kind === null && connectionId !== null) {
    const [current] = await tx
      .select({ provider: scmConnections.provider })
      .from(scmConnections)
      .where(eq(scmConnections.id, connectionId));
    kind = current?.provider ?? null;
  }
  let problem: string | null = null;
  if (kind !== null) problem = PROVIDER[kind].projectRefProblem(ref);
  else if (body.scmProjectRef !== undefined) problem = anyProjectRefProblem(ref);
  if (problem) throw validationFailed([{ path: 'body.scmProjectRef', message: problem }]);
  return kind === null ? ref : PROVIDER[kind].storedRef(ref);
}

/**
 * Azure DevOps design §7.2: a `Project/Repository` typed as the mapping is resolved to the
 * repository's id here, before the transaction (it asks Azure DevOps): the listing's exact name,
 * without case. An id, or a reference of another provider's connection, is left as sent.
 */
async function resolvedAzureRef(
  deps: RouteDeps,
  body: ProjectPatch,
  project: ProjectRow,
): Promise<string | null | undefined> {
  const typed = body.scmProjectRef;
  if (typeof typed !== 'string' || AZURE_REPOSITORY_ID.test(typed)) return typed;
  // Only the shape of a name is looked up; anything else keeps the id rule's answer.
  if (typed.split('/').length !== 2 || typed.startsWith('/') || typed.endsWith('/')) return typed;
  const connectionId =
    body.scmConnectionId !== undefined ? body.scmConnectionId : project.scmConnectionId;
  if (connectionId === null) return typed;
  const [row] = await deps.db
    .select()
    .from(scmConnections)
    .where(
      and(
        eq(scmConnections.id, connectionId),
        eq(scmConnections.organizationId, project.organizationId),
      ),
    );
  if (row?.provider !== 'azure') return typed;
  let repositories;
  try {
    ({ repositories } = await listAzureRepositories(
      row,
      scmDepsOf(deps.config),
      { page: 1, perPage: Number.MAX_SAFE_INTEGER, filter: typed },
      deps.scmRuntime,
    ));
  } catch (err) {
    if (!(err instanceof ScmError)) throw err;
    throw new ProblemError(502, 'SCM_UNAVAILABLE', 'The SCM provider could not list repositories', {
      detail: err.message,
    });
  }
  const wanted = typed.toLowerCase();
  const found = repositories.find((r) => r.name.toLowerCase() === wanted);
  if (!found) {
    throw validationFailed([
      {
        path: 'body.scmProjectRef',
        message: `No repository ${codeSpan(typed)} in this connection`,
      },
    ]);
  }
  return found.ref;
}

/** The columns a PATCH sets from its body, besides the main branch. */
function patchedColumns(body: ProjectPatch): Partial<typeof projects.$inferInsert> {
  const changes: Partial<typeof projects.$inferInsert> = { updatedAt: new Date() };
  if (body.name !== undefined) changes.name = body.name;
  if (body.newCodeDefinition !== undefined) changes.newCodeDefinition = body.newCodeDefinition;
  if (body.qualityGateId !== undefined) changes.qualityGateId = body.qualityGateId;
  if (body.scmConnectionId !== undefined) changes.scmConnectionId = body.scmConnectionId;
  if (body.scmProjectRef !== undefined) changes.scmProjectRef = body.scmProjectRef;
  return changes;
}

/** Makes `name` the project's main branch, creating the branch when it does not exist. */
async function switchMainBranch(tx: Executor, projectId: string, name: string): Promise<void> {
  await tx
    .update(branches)
    .set({ isMain: false })
    .where(and(eq(branches.projectId, projectId), eq(branches.isMain, true)));
  await tx
    .insert(branches)
    .values({ projectId, kind: 'branch', name, isMain: true })
    .onConflictDoUpdate({
      target: [branches.projectId, branches.kind, branches.name],
      set: { isMain: true },
    });
}

/**
 * gates.md §5: a newCodeDefinition of type 'analysis' is a main-branch baseline. This must run
 * inside the lock, after any switch of the main branch, against whichever branch is main *after*
 * the request — never the pre-switch main — so a single PATCH that both moves mainBranchName and
 * sets newCodeDefinition can't leave the baseline pointing at a branch that is no longer main. If
 * the (possibly just-promoted) main branch has no matching succeeded analysis yet, this fails,
 * rolling back the whole request.
 */
async function requireMainBranchAnalysis(
  tx: Executor,
  projectId: string,
  analysisId: string,
): Promise<void> {
  const [mainBranch] = await tx
    .select({ id: branches.id })
    .from(branches)
    .where(and(eq(branches.projectId, projectId), eq(branches.isMain, true)));
  const [analysis] = mainBranch
    ? await tx
        .select({ id: analyses.id })
        .from(analyses)
        .where(
          and(
            eq(analyses.id, analysisId),
            eq(analyses.projectId, projectId),
            eq(analyses.status, 'succeeded'),
            eq(analyses.branchId, mainBranch.id),
          ),
        )
    : [];
  if (!analysis) {
    throw validationFailed([
      {
        path: 'body.newCodeDefinition.analysisId',
        message: 'Must be a succeeded analysis on the main branch',
      },
    ]);
  }
}

/** What a change of the project's SCM mapping starts, in the PATCH's transaction. */
async function purgeAfterMappingChange(
  tx: Executor,
  locked: ProjectRow,
  saved: ProjectRow,
): Promise<void> {
  // scm.md §8: merge request links are kept only on the mapped connection's address.
  if (saved.scmConnectionId !== null && saved.scmConnectionId !== locked.scmConnectionId) {
    await forgetForeignMergeRequestUrls(tx, { projectId: saved.id });
  }
  // AI review needs a mapped project: when the mapping goes, a job deletes the copies of
  // its merge requests once this commits.
  if (saved.scmConnectionId === null && locked.scmConnectionId !== null) {
    await queueSnapshotPurge(tx, saved.organizationId);
  }
  // Mapped to another repository or connection, or mapped again after an unmap whose
  // purge has not run yet: the copies of the old mapping go (R41).
  await queueRemapPurgeIfCopies(tx, locked, saved);
}

export const projectRoutes: FastifyPluginAsyncZod<{ deps: RouteDeps }> = async (app, { deps }) => {
  const dtoDeps = (): ProjectDtoDeps => ({ db: deps.db, limits: deps.edition.limits() });
  const one = async (row: ProjectRow, viewer: ProjectViewer): Promise<ProjectDto> =>
    first(await projectDtos(dtoDeps(), [row], viewer));

  app.get(
    '/projects',
    {
      schema: {
        tags: ['projects'],
        summary: 'Projects you can see',
        querystring: z.strictObject({
          ...pageQuery,
          organizationId: z.uuid().optional(),
          q: text(255).optional(),
        }),
        response: { 200: pageSchema(projectSchema) },
      },
    },
    async (request) => {
      const principal = requireApiPrincipal(request);
      const { limit, cursor, organizationId, q } = request.query;
      const after = decodeCursor(cursor);
      const access = accessOf(deps);
      const rows = await deps.db
        .select()
        .from(projects)
        .where(
          and(
            after ? gt(projects.id, after) : undefined,
            organizationId ? eq(projects.organizationId, organizationId) : undefined,
            q
              ? or(
                  ilike(projects.name, containsPattern(q)),
                  ilike(projects.key, containsPattern(q)),
                )
              : undefined,
            visibleProjectsCondition(access, principal),
          ),
        )
        .orderBy(asc(projects.id))
        .limit(limit + 1);
      const page = toPage(rows, limit);
      return {
        items: await projectDtos(
          dtoDeps(),
          page.items,
          { access, principal },
          { vulnerabilityCounts: true },
        ),
        nextCursor: page.nextCursor,
      };
    },
  );

  app.post(
    '/projects',
    {
      config: { openapi: { problems: [404, 409] } },
      schema: {
        tags: ['projects'],
        summary: 'Create a project and its main branch',
        body: z.strictObject({
          organizationId: z.uuid(),
          key: projectKey,
          name: text(255),
          mainBranchName: text(255).optional(),
        }),
        response: { 201: projectSchema },
      },
    },
    async (request, reply) => {
      const principal = requireApiPrincipal(request, null);
      const body = request.body;
      const access = accessOf(deps);
      await requireOrganizationAccess(
        access,
        principal,
        body.organizationId,
        'org.projects.create',
      );
      let project: ProjectRow;
      try {
        project = await deps.db.transaction((tx) =>
          createProject(tx, {
            organizationId: body.organizationId,
            key: body.key,
            name: body.name,
            mainBranchName: body.mainBranchName ?? 'main',
            createdBy: { audit: deps.audit, actor: actorOf(request) },
          }),
        );
      } catch (err) {
        if (pgErrorCode(err) === PG_UNIQUE_VIOLATION)
          throw conflict('PROJECT_KEY_TAKEN', 'That project key is already taken');
        throw err;
      }
      return reply.code(201).send(await one(project, { access, principal }));
    },
  );

  app.post(
    '/projects/ensure',
    {
      config: {
        openapi: {
          problems: [404, 409],
          problemDescriptions: {
            404: 'ORGANIZATION_NOT_FOUND (the named organizationKey does not exist or is not visible to the caller)',
            409: 'ORGANIZATION_REQUIRED (organizationKey omitted and the caller can create projects in multiple organizations); PROJECT_KEY_TAKEN (key already belongs to a project in another organization)',
          },
        },
      },
      schema: {
        tags: ['projects'],
        summary: 'Ensure a project and its main branch exist',
        body: z.strictObject({
          key: projectKey,
          name: text(255).optional(),
          mainBranchName: text(255).optional(),
          organizationKey: z.string().regex(ORGANIZATION_KEY_PATTERN).optional(),
        }),
        response: {
          200: ensureProjectResponseSchema,
          201: ensureProjectResponseSchema,
        },
      },
    },
    async (request, reply) => {
      const principal = requireApiPrincipal(request, null);
      const body = request.body;
      const access = accessOf(deps);
      const organizationId = await resolveEnsureOrganizationId(
        access,
        principal,
        body.organizationKey,
      );
      try {
        await requireOrganizationAccess(access, principal, organizationId, 'org.projects.create');
      } catch (err) {
        if (
          body.organizationKey !== undefined &&
          err instanceof ProblemError &&
          err.status === 404
        ) {
          throw new ProblemError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }
        throw err;
      }
      const { project, created } = await ensureProjectInOrganization(deps.db, {
        organizationId,
        key: body.key,
        name: body.name ?? body.key,
        mainBranchName: body.mainBranchName ?? 'main',
        createdBy: { audit: deps.audit, actor: actorOf(request) },
      });
      return reply.code(created ? 201 : 200).send({
        id: project.id,
        organizationId: project.organizationId,
        key: project.key,
        name: project.name,
        mainBranchName: project.mainBranchName,
        created,
      });
    },
  );

  app.get(
    '/projects/by-key',
    {
      config: { openapi: { problems: [404] } },
      schema: {
        tags: ['projects'],
        summary: 'Find a project by key',
        querystring: z.strictObject({ key: projectKey }),
        response: { 200: projectSchema },
      },
    },
    async (request) => {
      const principal = requireApiPrincipal(request);
      const [row] = await deps.db
        .select({ id: projects.id })
        .from(projects)
        .where(eq(projects.key, request.query.key));
      if (!row) throw notFound('Project');
      const access = accessOf(deps);
      return one(await projectForUser(access, principal, row.id, 'project.read'), {
        access,
        principal,
      });
    },
  );

  const repositoryIds = deps.repositoryLookup?.cache ?? new RepositoryIdCache();
  app.get(
    '/projects/by-repository',
    {
      schema: {
        tags: ['projects'],
        summary: 'Find the projects mapped to a git remote',
        querystring: z.strictObject({ remote: text(2048) }),
        response: {
          200: z.object({
            items: z
              .array(
                z.object({
                  id: z.uuid(),
                  key: z.string(),
                  name: z.string(),
                  organizationId: z.uuid(),
                }),
              )
              .max(20),
          }),
        },
      },
    },
    async (request) => {
      const principal = requireApiPrincipal(request);
      const remote = parseRemote(request.query.remote);
      if (!remote) return { items: [] };
      const visible = visibleProjectsCondition(accessOf(deps), principal);
      const [byPath, byScmId] = await Promise.all([
        projectsForRemote(deps.db, remote, visible),
        projectsByScmId(deps.db, remote, visible, {
          scm: scmDepsOf(deps.config),
          runtime: deps.scmRuntime,
          cache: repositoryIds,
          log: request.log,
          clients: deps.repositoryLookup?.clients,
        }),
      ]);
      return { items: mergeMatches(byPath, byScmId) };
    },
  );

  app.get(
    '/projects/:id',
    {
      schema: {
        tags: ['projects'],
        summary: 'A project',
        params: idParams,
        response: { 200: projectSchema },
      },
    },
    async (request) => {
      const principal = requireApiPrincipal(request);
      const access = accessOf(deps);
      return one(await projectForUser(access, principal, request.params.id, 'project.read'), {
        access,
        principal,
      });
    },
  );

  app.patch(
    '/projects/:id',
    {
      config: { openapi: { problems: [409] } },
      schema: {
        tags: ['projects'],
        summary:
          'Update name, main branch, new-code definition, quality gate or SCM mapping (GitLab project, GitHub owner/repo or Azure DevOps repository id, or a typed Project/Repository that is looked up; the mapping needs an organization admin)',
        params: idParams,
        body: z
          .strictObject({
            name: text(255).optional(),
            mainBranchName: text(255).optional(),
            newCodeDefinition: newCodeDefinitionSchema.nullable().optional(),
            qualityGateId: z.uuid().nullable().optional(),
            scmConnectionId: z.uuid().nullable().optional(),
            scmProjectRef: scmProjectRef.nullable().optional(),
          })
          .refine((b) => Object.keys(b).length > 0, { message: 'At least one field is required' }),
        response: { 200: projectSchema },
      },
    },
    async (request) => {
      const principal = requireUser(request);
      const body = request.body;
      const access = accessOf(deps);
      const project = await projectForUser(
        access,
        principal,
        request.params.id,
        'project.settings',
      );
      // rbac-audit.md §3.4 notes: the SCM mapping aims the organisation's credentials at a
      // repository, so it also needs org.scm.manage (403 FORBIDDEN for a project admin).
      if (body.scmConnectionId !== undefined || body.scmProjectRef !== undefined) {
        await requireOrganizationAccess(
          access,
          principal,
          project.organizationId,
          'org.scm.manage',
        );
      }
      if (body.qualityGateId) {
        const [gate] = await deps.db
          .select({ id: qualityGates.id })
          .from(qualityGates)
          .where(
            and(
              eq(qualityGates.id, body.qualityGateId),
              eq(qualityGates.organizationId, project.organizationId),
            ),
          );
        if (!gate)
          throw validationFailed([{ path: 'body.qualityGateId', message: 'Unknown quality gate' }]);
      }
      // A typed Azure DevOps `Project/Repository` becomes the id the mapping stores.
      const resolved = await resolvedAzureRef(deps, body, project);
      if (resolved !== undefined) body.scmProjectRef = resolved;
      let updated: ProjectRow;
      try {
        updated = await deps.db.transaction(async (tx) => {
          let provider: ScmProvider | null = null;
          if (body.scmConnectionId) {
            provider = await lockConnection(tx, body.scmConnectionId, project.organizationId);
          }
          // Lock the project row before deciding anything: reading mainBranchName outside a
          // lock (as above) lets two concurrent switches both see the old name, both clear it
          // and both insert a new is_main branch, tripping branches_one_main — a non-deferrable
          // unique index, so Postgres checks it per row as each insert/update happens, not once
          // per statement. Locking here serialises the two requests so the second sees the
          // first's committed mainBranchName before it decides whether to switch at all.
          // FOR NO KEY UPDATE (not FOR UPDATE): it still conflicts with itself, but not with the
          // FOR KEY SHARE locks that inserts referencing the project (uploads, tokens, branches)
          // take, so those are not blocked for the length of this transaction.
          const locked = first(
            await tx
              .select()
              .from(projects)
              .where(eq(projects.id, project.id))
              .for('no key update'),
          );
          const ref = await checkedScmProjectRef(tx, body, locked, provider);
          let mainSwitched = false;
          const changes = patchedColumns(body);
          if (ref !== undefined) changes.scmProjectRef = ref;
          if (body.mainBranchName !== undefined && body.mainBranchName !== locked.mainBranchName) {
            changes.mainBranchName = body.mainBranchName;
            await switchMainBranch(tx, locked.id, body.mainBranchName);
            mainSwitched = true;
          }
          if (body.newCodeDefinition?.type === 'analysis') {
            await requireMainBranchAnalysis(tx, locked.id, body.newCodeDefinition.analysisId);
          }
          const saved = first(
            await tx.update(projects).set(changes).where(eq(projects.id, locked.id)).returning(),
          );
          await purgeAfterMappingChange(tx, locked, saved);
          // rbac-audit.md §8: only the fields whose value changed.
          const fieldChanges = PROJECT_CHANGE_FIELDS.filter(
            (field) => canonicalJson(locked[field]) !== canonicalJson(saved[field]),
          ).map((field) => ({ field, from: locked[field], to: saved[field] }));
          if (fieldChanges.length > 0 && deps.audit.active()) {
            const refs = await projectRefs(tx, saved.id);
            await deps.audit.record(tx, actorOf(request), [
              {
                action: 'project.updated',
                organization: refs.organization,
                project: refs.project,
                target: { type: 'project', id: saved.id, label: saved.name },
                details: { changes: fieldChanges },
              },
            ]);
          }
          // Another branch is main now: which target counts as main for monitoring changed. Last
          // in the transaction: enqueueRecheck holds a global lock until the commit.
          if (mainSwitched && (await readVulndbSettings(tx)).enabled) {
            await enqueueRecheck(tx, { projectIds: [saved.id] });
          }
          return saved;
        });
      } catch (err) {
        // Defence in depth: the row lock above should make this unreachable, but a residual
        // unique violation must still be a 409, never an unhandled 500.
        if (pgErrorCode(err) === PG_UNIQUE_VIOLATION) {
          throw conflict('MAIN_BRANCH_CONFLICT', 'The main branch changed concurrently; retry');
        }
        throw err;
      }
      return one(updated, { access, principal });
    },
  );

  app.delete(
    '/projects/:id',
    {
      schema: {
        tags: ['projects'],
        summary: 'Delete a project (?confirm must equal its key)',
        params: idParams,
        querystring: z.strictObject({ confirm: z.string().max(255) }),
        response: { 204: noContent },
      },
    },
    async (request, reply) => {
      const project = await projectForUser(
        accessOf(deps),
        requireUser(request),
        request.params.id,
        'project.delete',
      );
      if (request.query.confirm !== project.key) {
        throw validationFailed([{ path: 'query.confirm', message: 'Must equal the project key' }]);
      }
      await deps.db.transaction(async (tx) => {
        // The refs are read before the delete: the event outlives the project (§7.3). They are
        // an audit-only read: none while audit-log is inactive (§8.1).
        const refs = deps.audit.active() ? await projectRefs(tx, project.id) : null;
        const deleted = await tx
          .delete(projects)
          .where(eq(projects.id, project.id))
          .returning({ id: projects.id, key: projects.key, name: projects.name });
        const [row] = deleted;
        if (row && refs) {
          await deps.audit.record(tx, actorOf(request), [
            {
              action: 'project.deleted',
              organization: refs.organization,
              project: refs.project,
              target: { type: 'project', id: row.id, label: row.name },
              details: { key: row.key },
            },
          ]);
        }
      });
      return reply.code(204).send();
    },
  );

  app.get(
    '/projects/:id/tokens',
    {
      schema: {
        tags: ['projects'],
        summary: 'Live analysis tokens of a project',
        params: idParams,
        querystring: z.strictObject(pageQuery),
        response: { 200: pageSchema(tokenSchema) },
      },
    },
    async (request) => {
      const project = await projectForUser(
        accessOf(deps),
        requireUser(request),
        request.params.id,
        'project.tokens.manage',
      );
      const after = decodeCursor(request.query.cursor);
      const rows = await deps.db
        .select()
        .from(apiTokens)
        .where(
          and(
            eq(apiTokens.projectId, project.id),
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
    '/projects/:id/tokens',
    {
      schema: {
        tags: ['projects'],
        summary: 'Create a project analysis token (returned once)',
        params: idParams,
        body: z.strictObject({
          name: text(100),
          expiresInDays: z.number().int().min(1).max(3_650).optional(),
        }),
        response: { 201: createdTokenSchema },
      },
    },
    async (request, reply) => {
      const principal = requireUser(request);
      const project = await projectForUser(
        accessOf(deps),
        principal,
        request.params.id,
        'project.tokens.manage',
      );
      const { row, token } = await deps.db.transaction((tx) =>
        createProjectToken(tx, {
          projectId: project.id,
          name: request.body.name,
          scopes: ['analysis:write'],
          expiresAt: expiresAtFrom(request.body.expiresInDays),
          createdBy: { userId: principal.user.id, audit: deps.audit, actor: actorOf(request) },
        }),
      );
      return reply.code(201).send({ ...tokenDto(row), token });
    },
  );

  app.delete(
    '/projects/:id/tokens/:tokenId',
    {
      schema: {
        tags: ['projects'],
        summary: 'Revoke a project analysis token',
        params: projectTokenParams,
        response: { 204: noContent },
      },
    },
    async (request, reply) => {
      const project = await projectForUser(
        accessOf(deps),
        requireUser(request),
        request.params.id,
        'project.tokens.manage',
      );
      const revoked = await deps.db.transaction(async (tx) => {
        const rows = await tx
          .update(apiTokens)
          .set({ revokedAt: new Date() })
          .where(
            and(
              eq(apiTokens.id, request.params.tokenId),
              eq(apiTokens.projectId, project.id),
              isNull(apiTokens.revokedAt),
            ),
          )
          .returning({ id: apiTokens.id, name: apiTokens.name, prefix: apiTokens.prefix });
        const [token] = rows;
        if (token && deps.audit.active()) {
          const refs = await projectRefs(tx, project.id);
          // rbac-audit.md §10.2.1: a revocation is never blocked by a malformed audit anchor.
          await deps.audit.recordOrSkipWhenAnchorMalformed(tx, actorOf(request), [
            {
              action: 'project_token.revoked',
              organization: refs.organization,
              project: refs.project,
              target: { type: 'token', id: token.id, label: token.name },
              details: { name: token.name, prefix: token.prefix },
            },
          ]);
        }
        return rows;
      });
      if (revoked.length === 0) throw notFound('Token');
      return reply.code(204).send();
    },
  );
};
