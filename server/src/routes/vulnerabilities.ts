import { and, eq, sql } from 'drizzle-orm';
import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteDeps } from '../app';
import { actorOf } from '../audit/recorder';
import { accessOf, requireApiPrincipal, requireUser } from '../auth/access';
import { boardsLinkSchema, boardsLinksForPairs, liveLink } from '../boards/links';
import { boardsMappingOf } from '../boards/mapping';
import type { Executor } from '../db/client';
import { branches, projectVersions } from '../db/schema';
import { fixFacets } from '../fixes/eligibility';
import { dependencyFixSchema } from '../fixes/rows';
import { notFound, ProblemError, validationFailed } from '../http/problem';
import { idParams, noNul } from '../http/schemas';
import { transitionComment } from '../issues/comment';
import { issueChangeCharge, type ChargeIssueChanges } from '../issues/rate-limit';
import { setLockTimeout, TRANSITION_LOCK_TIMEOUT_MS } from '../issues/transitions';
import {
  blocksOtherTracker,
  jiraLinkSchema,
  linksForPairs,
  pairKey,
  pairPresence,
} from '../jira/links';
import { projectForUser } from '../projects/access';
import {
  DECISION_STATUSES,
  VEX_JUSTIFICATIONS,
  writeDecision,
  type TargetScope,
} from '../vulnerabilities/decisions';
import { decisionsOf, listVulnerabilities } from '../vulnerabilities/list';
import { readTargetSummary, SEVERITIES } from '../vulnerabilities/summary';
import { PRIORITY_FEATURE, priorityNotLicensed } from '../vulndb/priority/feature';

const TRACKING_REASONS = [
  'pinned',
  'unsupported',
  'prerelease',
  'newest_in_line',
  'replaced',
  'older_line',
  'recent',
  'older',
  'rule_all',
  'rule_none',
] as const;

const severitySchema = z.enum(SEVERITIES);
const decisionStatusSchema = z.enum(DECISION_STATUSES);
const trackingSchema = z.enum(['auto', 'pinned', 'unsupported']);

const sourceSchema = z.enum(['tag', 'label', 'sbom']);
const distributionSchema = z.object({ family: z.string(), version: z.string() });

const countsSchema = z.object({
  critical: z.number().int(),
  high: z.number().int(),
  medium: z.number().int(),
  low: z.number().int(),
  unknown: z.number().int(),
});

const targetSchema = z.object({
  kind: z.enum(['branch', 'version']),
  id: z.uuid(),
  /** The branch name or the version label. */
  name: z.string(),
  isMain: z.boolean(),
  /** A version's override; null for a branch. */
  tracking: trackingSchema.nullable(),
  /** Whether a dependency list exists to read the vulnerabilities from. */
  hasInventory: z.boolean(),
  /** A version's source; null for a branch. */
  source: sourceSchema.nullable(),
  /** What an uploaded SBOM describes; null otherwise. */
  sbomSubject: z.string().nullable(),
  /** The operating system an image SBOM names; null otherwise. */
  distribution: distributionSchema.nullable(),
  /** Open, not ignored rows (a decision that is not Open takes a row out). */
  counts: countsSchema,
  /** Open, not ignored rows in the KEV catalog; null without the vuln.priority feature. */
  exploited: z.number().int().nullable(),
  /** Open, not ignored rows first seen after the target's last scan was checked. */
  new: z.number().int(),
  checkedAt: z.iso.datetime().nullable(),
});

const untrackedSchema = z.object({
  id: z.uuid(),
  name: z.string(),
  tracking: trackingSchema,
  trackingReason: z.enum(TRACKING_REASONS),
  hasInventory: z.boolean(),
  source: sourceSchema,
  sbomSubject: z.string().nullable(),
  distribution: distributionSchema.nullable(),
  /** The rows the version kept when it stopped being tracked. */
  counts: countsSchema,
  exploited: z.number().int().nullable(),
  checkedAt: z.iso.datetime().nullable(),
});

const targetsAnswerSchema = z.object({
  /** Whether the vuln.priority feature (KEV and EPSS) is licensed. */
  priority: z.boolean(),
  /** Whether the sbom feature (SBOM and VEX export) is licensed. */
  sbom: z.boolean(),
  /** Off while the instance or the project switch is off; the lists are then empty. */
  monitoring: z.enum(['on', 'off']),
  /** Which switch is off: the instance's (Settings → Vulnerability database) or the project's. Null while on. */
  offBy: z
    .enum(['instance', 'project'])
    .nullable()
    .describe(
      'Which switch turned monitoring off: instance (the server-wide switch, also when both are off), project, or null while monitoring is on.',
    ),
  /** The vulnerability database in use; null when there is none. */
  data: z.object({ builtAt: z.iso.datetime().nullable() }).nullable(),
  /** The latest check over the tracked targets. */
  checkedAt: z.iso.datetime().nullable(),
  versionCount: z.number().int(),
  targets: z.array(targetSchema),
  untracked: z.array(untrackedSchema),
});

const targetRefSchema = z.object({
  kind: z.enum(['branch', 'version']),
  id: z.uuid(),
  name: z.string(),
});

const decisionSchema = z.object({
  id: z.uuid(),
  scope: z.enum(['project', 'branch', 'version']),
  status: decisionStatusSchema,
  reason: z.enum(VEX_JUSTIFICATIONS).nullable(),
  comment: z.string().nullable(),
  decidedAt: z.iso.datetime(),
  decidedBy: z.object({ id: z.uuid(), name: z.string() }).nullable(),
});

const itemSchema = z.object({
  vulnerabilityId: z.string(),
  packageName: z.string(),
  ecosystem: z.string(),
  severity: severitySchema,
  title: z.string().nullable(),
  primaryUrl: z.string().nullable(),
  installedVersions: z.array(z.string()),
  fixedVersion: z.string().nullable(),
  /** The targets in scope that have it. */
  in: z.array(targetRefSchema),
  /** The tracked targets in scope that do not; empty when the list is for one target. */
  notIn: z.array(targetRefSchema),
  foundAt: z.iso.datetime(),
  /** A row appeared after the target's last scan: the database changed, the code did not. */
  withoutScan: z.boolean(),
  new: z.boolean(),
  /** Every row in scope is ignored in .trivyignore. */
  ignored: z.boolean(),
  /** The decision in force: the viewed target's, or the project-wide one without `target`. */
  status: decisionStatusSchema,
  decision: decisionSchema.nullable(),
  /** In the CISA KEV catalog. Null without the vuln.priority feature or when not listed. */
  exploited: z.object({ dateAdded: z.iso.date(), ransomware: z.boolean() }).nullable(),
  /** The EPSS score. Null without the vuln.priority feature or when not scored. */
  epss: z.object({ score: z.number(), percentile: z.number() }).nullable(),
  /** 0.16 Jira §6.8: the pair's Jira link while one exists that is not dismissed; null otherwise. */
  jira: jiraLinkSchema.nullable(),
  /**
   * Ruling T6d: whether a Jira issue may be requested for the pair: it has a row on a tracked
   * target, or a non-closed Trivy issue of main or a tracked branch (not only an untracked target),
   * and no Azure Boards link in any state, dismissed included, except a failed one without a work
   * item whose failure is not `outcome_unknown` (Azure DevOps plan Ruling 9: one tracker per
   * finding).
   */
  jiraLinkable: z.boolean(),
  /** Azure DevOps design §7.8: the pair's Azure Boards link while one exists that is not dismissed. */
  boards: boardsLinkSchema.nullable(),
  /**
   * Whether a work item may be requested for the pair: as T6d, while the project has an Azure
   * Boards mapping and the pair has no Jira link in any state, except a failed one without a Jira
   * issue whose failure is not `outcome_unknown` (Ruling 9).
   */
  boardsLinkable: z.boolean(),
  /**
   * 0.16 fix MRs R12: the fix of the pair's package while main has a row of the pair; null
   * otherwise (also on a pair only another target has).
   */
  fix: dependencyFixSchema.nullable(),
  /**
   * R12: whether a fix MR may be requested: the pair has an effective-open, not ignored row on the
   * main branch with a fixed version, in a supported ecosystem, and is not Go's standard library.
   */
  fixable: z.boolean(),
});

const TARGET_PATTERN =
  /^(branch|version):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const listQuerySchema = z.strictObject({
  target: z
    .string()
    .regex(TARGET_PATTERN)
    .describe(
      'branch:<id> or version:<id>, tracked or not; without it, every tracked target. A merge request is not a target (404)',
    )
    .optional(),
  status: z.enum(['all', ...DECISION_STATUSES]).default('all'),
  severity: severitySchema.optional(),
  /** Only the exploited (KEV) rows; 403 FEATURE_NOT_LICENSED without vuln.priority when true. */
  exploited: z.enum(['true', 'false']).optional(),
  page: z.coerce.number().int().min(1).max(100_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(50),
});

const targetScopeSchema = z.strictObject({ kind: z.enum(['branch', 'version']), id: z.uuid() });

const decisionBodySchema = z.strictObject({
  packageName: noNul(z.string().min(1).max(512)),
  vulnerabilityId: noNul(z.string().min(1).max(128)),
  scope: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('project') }),
    targetScopeSchema,
  ]),
  status: decisionStatusSchema,
  /** Required for Not affected, and only then. */
  reason: z.enum(VEX_JUSTIFICATIONS).optional(),
  /** At most 2 000 characters; required for Not affected and Won't fix. */
  comment: noNul(z.string().max(2_000)).optional(),
  /** A project-wide write only: the override of this target is removed in the same transaction. */
  replaceOverrideOf: targetScopeSchema.optional(),
});

/** 404 for a target that is not the project's, 422 for a merge request (it has no decisions). */
async function requireTarget(
  db: Executor,
  projectId: string,
  target: TargetScope,
  path: string,
): Promise<void> {
  if (target.kind === 'version') {
    const [row] = await db
      .select({ id: projectVersions.id })
      .from(projectVersions)
      .where(and(eq(projectVersions.id, target.id), eq(projectVersions.projectId, projectId)));
    if (!row) throw notFound();
    return;
  }
  const [row] = await db
    .select({ kind: branches.kind })
    .from(branches)
    .where(and(eq(branches.id, target.id), eq(branches.projectId, projectId)));
  if (!row) throw notFound();
  if (row.kind === 'merge_request') {
    throw validationFailed([{ path, message: 'A merge request has no vulnerability decisions' }]);
  }
}

/** Whether the project has a vulnerability row, or a Trivy issue, for the pair. */
async function pairExists(
  db: Executor,
  projectId: string,
  packageName: string,
  vulnerabilityId: string,
): Promise<boolean> {
  const found = await db.execute(sql`
    SELECT 1 WHERE EXISTS (
      SELECT 1 FROM target_vulnerabilities
       WHERE project_id = ${projectId} AND package_name = ${packageName}
         AND vulnerability_id = ${vulnerabilityId})
    OR EXISTS (
      SELECT 1 FROM issues i JOIN rules r ON r.id = i.rule_id
       WHERE i.project_id = ${projectId} AND i.package_name = ${packageName}
         AND r.engine_id = 'trivy' AND r.engine_rule_id = ${vulnerabilityId})`);
  return found.rows.length > 0;
}

export const vulnerabilityRoutes: FastifyPluginAsyncZod<{
  deps: RouteDeps;
  /** The app's G7 bound, shared with the issue routes (routes/index.ts). */
  chargeIssueChanges?: ChargeIssueChanges;
}> = async (app, { deps, chargeIssueChanges }) => {
  const chargeChanges = chargeIssueChanges ?? issueChangeCharge();

  app.get(
    '/projects/:id/vulnerabilities/targets',
    {
      config: { openapi: { problems: [404] } },
      schema: {
        tags: ['vulnerabilities'],
        summary: 'The tracked branches and versions with their vulnerability counts',
        params: idParams,
        response: { 200: targetsAnswerSchema },
      },
    },
    async (request) => {
      const project = await projectForUser(
        accessOf(deps),
        requireApiPrincipal(request),
        request.params.id,
        'project.read',
      );
      return readTargetSummary(deps.db, project.id, {
        priority: deps.edition.limits().vulnerabilities.priority,
        sbom: deps.edition.limits().vulnerabilities.sbom,
      });
    },
  );

  app.get(
    '/projects/:id/vulnerabilities',
    {
      config: {
        openapi: {
          problems: [404],
          problemDescriptions: {
            404: 'The project is not found, or target names no branch or version of it; a merge request is not a target (NOT_FOUND)',
            403: `FEATURE_NOT_LICENSED: \`exploited=true\` needs the enterprise feature ${PRIORITY_FEATURE}`,
          },
        },
      },
      schema: {
        tags: ['vulnerabilities'],
        summary:
          'The vulnerabilities of the tracked targets, or of one target, by package and vulnerability',
        params: idParams,
        querystring: listQuerySchema,
        response: { 200: z.object({ items: z.array(itemSchema), total: z.number().int() }) },
      },
    },
    async (request) => {
      const { target, exploited, ...query } = request.query;
      const priority = deps.edition.limits().vulnerabilities.priority;
      const project = await projectForUser(
        accessOf(deps),
        requireApiPrincipal(request),
        request.params.id,
        'project.read',
      );
      if (exploited === 'true' && !priority) throw priorityNotLicensed();
      const [kind, id] = target?.split(':') ?? [];
      const page = await listVulnerabilities(
        deps.db,
        project.id,
        {
          ...query,
          ...(exploited === 'true' && { exploited: true }),
          ...(kind !== undefined &&
            id !== undefined && {
              target: { kind: kind as 'branch' | 'version', id: id.toLowerCase() },
            }),
        },
        { priority },
      );
      // One batched lookup each for the page, never a query per item. Dismissed links are read
      // too: a row of either tracker keeps the other one's create away, unless it failed before
      // its issue or work item was made (Ruling 9, `blocksOtherTracker`).
      const links = await linksForPairs(deps.db, project.id, page.items, { dismissed: true });
      const boards = await boardsLinksForPairs(deps.db, project.id, page.items, {
        dismissed: true,
      });
      const presence = await pairPresence(deps.db, project.id, page.items);
      const mapped =
        presence.linkable.size > 0 && (await boardsMappingOf(deps.db, project.id)) !== null;
      const fixes = await fixFacets(deps.db, project.id, page.items);
      return {
        ...page,
        items: page.items.map((item) => {
          const key = pairKey(item.packageName, item.vulnerabilityId);
          const linkable = presence.linkable.has(key);
          const jiraLink = links.get(key);
          const boardsLink = boards.get(key);
          return {
            ...item,
            jira: liveLink(jiraLink),
            jiraLinkable:
              linkable &&
              !(boardsLink !== undefined && blocksOtherTracker(boardsLink, boardsLink.workItemId)),
            boards: liveLink(boardsLink),
            boardsLinkable:
              mapped &&
              linkable &&
              !(jiraLink !== undefined && blocksOtherTracker(jiraLink, jiraLink.key)),
            fix: fixes.get(key)?.fix ?? null,
            fixable: fixes.get(key)?.fixable ?? false,
          };
        }),
      };
    },
  );

  app.put(
    '/projects/:id/vulnerability-decisions',
    {
      config: {
        openapi: {
          problems: [404, 429, 503],
          problemDescriptions: {
            404: 'The project, a scope target or the (package, vulnerability) pair is not found (NOT_FOUND)',
            422: 'Validation failed (VALIDATION_FAILED; also a reason with a status other than false_positive, a replaceOverrideOf with a target scope, or a merge-request branch), a required comment is missing (COMMENT_REQUIRED), or a false positive has no reason (REASON_REQUIRED)',
            429: 'Too many issue changes by this user (RATE_LIMITED); see Retry-After',
            503: 'The decision stayed locked by a concurrent change (CONCURRENCY_CONFLICT); see Retry-After',
          },
        },
      },
      schema: {
        tags: ['vulnerabilities'],
        summary:
          "Change a vulnerability's status for the whole project or for one branch or version; applied to the matching Trivy issues",
        params: idParams,
        body: decisionBodySchema,
        response: {
          200: z.object({ decision: decisionSchema, appliedIssues: z.number().int() }),
        },
      },
    },
    async (request) => {
      const principal = requireUser(request, 'write');
      const { packageName, vulnerabilityId, scope, status, replaceOverrideOf } = request.body;
      // Access first: a non-member gets 404 and a viewer 403 before the handler reads the body, and
      // neither is charged. (A zod-level 422 on a malformed body still answers before this check.)
      const project = await projectForUser(
        accessOf(deps),
        principal,
        request.params.id,
        'issue.triage',
      );
      if (request.body.reason !== undefined && status !== 'false_positive') {
        throw validationFailed([
          { path: 'body.reason', message: 'Only a false positive takes a reason' },
        ]);
      }
      if (replaceOverrideOf && scope.kind !== 'project') {
        throw validationFailed([
          {
            path: 'body.replaceOverrideOf',
            message: 'Only a project-wide decision replaces an override',
          },
        ]);
      }
      const comment = transitionComment(status, request.body.comment);
      if (status === 'false_positive' && request.body.reason === undefined) {
        throw new ProblemError(422, 'REASON_REQUIRED', 'A reason is required for false_positive', {
          errors: [{ path: 'body.reason', message: 'Required for false_positive' }],
        });
      }
      chargeChanges(principal.user.id, 1);
      // From here a failure rolls the decision back or never starts one, so everything charged
      // goes back: the request's own token, and the issues' once they were taken.
      let charged = 1;
      try {
        if (scope.kind !== 'project') {
          await requireTarget(deps.db, project.id, scope, 'body.scope');
        }
        if (replaceOverrideOf) {
          await requireTarget(deps.db, project.id, replaceOverrideOf, 'body.replaceOverrideOf');
        }
        if (!(await pairExists(deps.db, project.id, packageName, vulnerabilityId))) {
          throw notFound('Vulnerability');
        }

        return await deps.db.transaction(async (tx) => {
          await setLockTimeout(tx, TRANSITION_LOCK_TIMEOUT_MS);
          // writeDecision takes the pair's lock first; nothing above it locks anything.
          const { decision, appliedIssueIds } = await writeDecision(
            tx,
            {
              projectId: project.id,
              packageName,
              vulnerabilityId,
              scope,
              status,
              reason: request.body.reason ?? null,
              comment,
              userId: principal.user.id,
              source: 'tab',
              ...(replaceOverrideOf && { replaceOverrideOf }),
            },
            { recorder: deps.audit, context: actorOf(request) },
          );
          // The request paid for one change; each issue the decision changed costs one more, and a
          // refusal rolls the decision back.
          if (appliedIssueIds.length > 0) {
            chargeChanges(principal.user.id, appliedIssueIds.length);
            charged += appliedIssueIds.length;
          }
          const dto = (await decisionsOf(tx, [decision.id])).get(decision.id);
          if (!dto) throw new Error('The decision just written is missing');
          return { decision: dto, appliedIssues: appliedIssueIds.length };
        });
      } catch (err) {
        // Also a failure after the issues' charge (decisionsOf, the COMMIT): nothing was changed.
        chargeChanges.refund(principal.user.id, charged);
        throw err;
      }
    },
  );
};
