import { eq } from 'drizzle-orm';
import { z } from 'zod';
import { hasScope, type AccessContext } from '../auth/access';
import { grantOf, memberOf, organizationFacts, projectFacts } from '../auth/facts';
import { organizationPermissions, projectPermissions } from '../auth/policy';
import type { Principal } from '../auth/principal';
import type { Db } from '../db/client';
import { memberships, projectMemberships, projects, scmConnections } from '../db/schema';
import { notFound } from '../http/problem';
import { readLlmSettings } from '../llm/settings';
import type { AnalysisRow, BranchRow } from '../projects/access';
import { openProtectionCount } from '../scm/decoration-data';
import { ROW_NOTES, ROW_STATUSES, type Coverage, type StoredRow } from './stored';
import { taskCheckActive } from './settings';
import { NOT_READ_REASONS, SOURCE_PROBLEM_REASONS, TASK_SOURCE_KINDS } from './types';
import { loadTaskCheck } from './view';

/** "Check again" is pressed at most this often for one merge request in an hour (R5). */
export const TASK_CHECK_AGAIN_PER_HOUR = 6;

const source = z.enum(TASK_SOURCE_KINDS);
const line = z.number().int();
const COVERAGES = ['covered', 'uncovered', 'partly', 'unknown'] as const;

/** `GET /analyses/{id}/task-check`: what a check says, for the card and for agents (R3, R4). */
export const taskCheckResultSchema = z
  .object({
    status: z.enum(['off', 'none', 'pending', 'done', 'skipped', 'failed']).meta({
      description:
        'off: Task check does not run for the project now and the analysis has no check; none: it runs, and this analysis predates it; pending: waiting, running or superseded; done, skipped or failed as the check ended',
    }),
    reason: z.string().nullable().meta({
      description:
        'Why the check was skipped or failed; for off, why Task check is not running for the project',
    }),
    detail: z.string().nullable().meta({
      description: "The skip's stored detail, such as share_too_small on a budget_spent skip",
    }),
    provider: z.enum(['gitlab', 'github', 'azure', 'forgejo']).nullable().meta({
      description: "The provider of the project's connection; null when it has none",
    }),
    analysisId: z.uuid(),
    branchId: z.uuid(),
    commit: z.string().nullable(),
    finishedAt: z.iso.datetime().nullable(),
    requestedBy: z.string().nullable(),
    subject: z.enum(['tasks', 'description']).nullable(),
    tasks: z.array(
      z.object({
        source,
        key: z.string(),
        title: z.string(),
        url: z
          .string()
          .nullable()
          .meta({ description: 'The task page; null unless http or https' }),
        edited: z.boolean(),
        cut: z.boolean(),
      }),
    ),
    notRead: z.array(z.object({ source, key: z.string(), reason: z.enum(NOT_READ_REASONS) })),
    problems: z.array(z.object({ source, reason: z.enum(SOURCE_PROBLEM_REASONS) })),
    moreRequirements: z.boolean(),
    rows: z.array(
      z.object({
        id: z.string(),
        status: z.enum(ROW_STATUSES),
        text: z.string(),
        quote: z.string(),
        code: z.array(
          z.object({
            path: z.string(),
            startLine: line,
            endLine: line,
            inChange: z.boolean(),
            coverage: z.enum(COVERAGES),
            uncovered: z.array(z.tuple([line, line])),
            excerpt: z.object({ startLine: line, lines: z.array(z.string()) }).nullable(),
          }),
        ),
        tests: z.array(z.object({ path: z.string(), name: z.string(), line })),
        measured: z.object({
          testFound: z.boolean().nullable(),
          coverage: z.enum(COVERAGES).nullable(),
        }),
        notes: z.array(z.enum(ROW_NOTES)),
        reason: z.string().nullable(),
      }),
    ),
    outside: z.array(z.object({ path: z.string(), text: z.string() })),
    counts: z.object({
      requirements: line,
      tested: line,
      doneNoTest: line,
      partlyDone: line,
      notFound: line,
      cantCheck: line,
    }),
    coverageKnown: z.boolean(),
    jira: z.boolean().meta({ description: 'Jira projects were ticked when the tasks were read' }),
    testProtection: z.object({
      openIssues: line.meta({ description: 'Open test protection issues in new code' }),
    }),
    canCheckAgain: z.boolean(),
    adminHint: z.boolean().meta({
      description:
        'Task check is off or paused, and the caller may switch it on or confirm it in Settings → AI',
    }),
  })
  .meta({
    description:
      "A merge request's Task check: whether the task it links is done, one row per requirement",
  });
export type TaskCheckResult = z.infer<typeof taskCheckResultSchema>;

type Row = TaskCheckResult['rows'][number];

/** A task page is a link only when it is http or https. */
function webUrl(url: string): string | null {
  try {
    const { protocol } = new URL(url);
    return protocol === 'https:' || protocol === 'http:' ? url : null;
  } catch {
    return null;
  }
}

/** Whether the code's coverage is known to hold, fail, or only partly hold. */
function coverageOf(code: readonly { coverage: Coverage }[]): Row['measured']['coverage'] {
  if (code.length === 0) return null;
  const seen = new Set(code.map((citation) => citation.coverage));
  if (seen.has('uncovered')) return 'uncovered';
  if (seen.has('partly')) return 'partly';
  if (seen.size === 1) return code[0]?.coverage ?? null;
  return 'unknown';
}

function testFoundOf(row: StoredRow): boolean | null {
  if (row.tests.length > 0) return true;
  return row.notes.includes('test_not_found') || row.notes.includes('test_not_readable')
    ? false
    : null;
}

function rowOf(row: StoredRow, requirement: { text: string; quote: string } | undefined): Row {
  return {
    id: row.id,
    status: row.status,
    text: requirement?.text ?? '',
    quote: requirement?.quote ?? '',
    code: row.code,
    tests: row.tests,
    measured: { testFound: testFoundOf(row), coverage: coverageOf(row.code) },
    notes: row.notes,
    reason: row.reason,
  };
}

/** What the caller may do on the analysis' project: `ai.use` and `org.ai.manage`. */
async function callerMay(
  db: Db,
  principal: Principal,
  project: { id: string; organizationId: string },
): Promise<{ aiUse: boolean; aiManage: boolean }> {
  if (principal.kind === 'project' || principal.kind === 'organization') {
    return { aiUse: false, aiManage: false };
  }
  const [row] = await db
    .select({ organizationRole: memberships.role, projectRole: projectMemberships.role })
    .from(projects)
    .leftJoin(memberships, memberOf(principal.user, projects.organizationId))
    .leftJoin(projectMemberships, grantOf(principal.user, projects.id))
    .where(eq(projects.id, project.id));
  if (!row) return { aiUse: false, aiManage: false };
  return {
    aiUse:
      hasScope(principal, 'write') &&
      projectPermissions(projectFacts(principal.user, row)).has('ai.use'),
    aiManage:
      hasScope(principal, 'admin') &&
      organizationPermissions(
        organizationFacts(principal.user, {
          organizationRole: row.organizationRole,
          hasProjectGrant: row.projectRole !== null,
        }),
      ).has('org.ai.manage'),
  };
}

/**
 * The answer for one analysis of a merge request (R4). The caller was let see the analysis
 * (`analysisForPrincipal`); this reads the check and what the caller may do with it.
 */
export async function taskCheckResult(
  deps: { db: Db; access: AccessContext },
  principal: Principal,
  analysis: AnalysisRow,
  branch: BranchRow | null,
): Promise<TaskCheckResult> {
  const { db } = deps;
  if (branch === null) throw notFound('Analysis');
  const [project] = await db.select().from(projects).where(eq(projects.id, analysis.projectId));
  if (!project) throw notFound('Analysis');
  // U25: a check a newer analysis replaced is final and holds nothing: it reads as no check.
  const stored = await loadTaskCheck(db, analysis.id);
  const view = stored?.status === 'superseded' ? null : stored;
  const active = taskCheckActive(await readLlmSettings(db), project);
  const may = await callerMay(db, principal, project);
  const openIssues = await openProtectionCount(db, branch.id);
  const [connection] =
    project.scmConnectionId === null
      ? []
      : await db
          .select({ provider: scmConnections.provider })
          .from(scmConnections)
          .where(eq(scmConnections.id, project.scmConnectionId));

  let status: TaskCheckResult['status'];
  let reason: string | null = null;
  if (view === null) {
    status = active.active ? 'none' : 'off';
    reason = active.active ? null : active.reason;
  } else if (view.status === 'done' || view.status === 'skipped' || view.status === 'failed') {
    status = view.status;
    reason = view.reason;
  } else {
    status = 'pending';
  }

  const requirements = new Map(view?.requirements?.items.map((item) => [item.id, item]));
  return {
    status,
    reason,
    detail: view?.detail ?? null,
    provider: connection?.provider ?? null,
    analysisId: analysis.id,
    branchId: branch.id,
    commit: view?.headSha ?? null,
    finishedAt: view?.finishedAt?.toISOString() ?? null,
    requestedBy: view?.requestedBy ?? null,
    subject: view?.sources?.subject ?? null,
    tasks: (view?.sources?.tasks ?? []).map((task) => ({
      source: task.source,
      key: task.key,
      title: task.title,
      url: webUrl(task.url),
      edited: task.edited,
      cut: task.cut,
    })),
    notRead: view?.sources?.notRead ?? [],
    problems: view?.sources?.problems ?? [],
    moreRequirements: view?.requirements?.more ?? false,
    rows: (view?.rows ?? []).map((row) => rowOf(row, requirements.get(row.id))),
    outside: view?.outside ?? [],
    counts: {
      requirements: view?.counts.total ?? 0,
      tested: view?.counts.tested ?? 0,
      doneNoTest: view?.counts.doneNoTest ?? 0,
      partlyDone: view?.counts.partlyDone ?? 0,
      notFound: view?.counts.notFound ?? 0,
      cantCheck: view?.counts.cantCheck ?? 0,
    },
    coverageKnown: view?.coverageKnown ?? false,
    jira: view?.sources?.jira ?? false,
    testProtection: { openIssues },
    canCheckAgain:
      may.aiUse &&
      active.active &&
      branch.kind === 'merge_request' &&
      branch.lastAnalysisId === analysis.id,
    adminHint:
      status === 'off' &&
      (reason === 'task_check_off' || reason === 'task_check_consent') &&
      may.aiManage,
  };
}
