import { and, desc, eq, isNotNull, ne, sql } from 'drizzle-orm';
import type { Executor } from '../db/client';
import { branches, taskChecks, type TaskCheckStatus } from '../db/schema';
import {
  rowCounts,
  storedOutsideSchema,
  storedRequirementsSchema,
  storedRowSchema,
  storedSourcesSchema,
  type StoredRequirements,
  type StoredRow,
  type StoredSources,
} from './stored';

/** What a check shows and serves. */
export interface TaskCheckView {
  id: string;
  analysisId: string;
  branchId: string;
  status: TaskCheckStatus;
  reason: string | null;
  detail: string | null;
  headSha: string | null;
  /** sha256 of the checked changes; a later check compares it to reuse this one. */
  diffDigest: string | null;
  requestedBy: string | null;
  finishedAt: Date | null;
  sources: StoredSources | null;
  requirements: StoredRequirements | null;
  rows: StoredRow[];
  outside: { path: string; text: string }[];
  counts: ReturnType<typeof rowCounts>;
  coverageKnown: boolean;
  /** The check was carried over from an earlier analysis. */
  carried: boolean;
}

/** Where a row that does not parse is reported; no content goes in. */
export interface ViewLogger {
  warn(message: string): void;
}

type CheckRow = typeof taskChecks.$inferSelect;

function readRows(stored: unknown, logger: ViewLogger | undefined, checkId: string): StoredRow[] {
  if (!Array.isArray(stored)) return [];
  const rows: StoredRow[] = [];
  stored.forEach((item: unknown, index) => {
    const parsed = storedRowSchema.safeParse(item);
    if (parsed.success) rows.push(parsed.data);
    else logger?.warn(`task check ${checkId}: row ${index} does not parse and is left out`);
  });
  return rows;
}

/**
 * Only a `done` check shows its listing (U9): Check again keeps the earlier one on the row for the
 * ids (K49), and a check that ended any other way must not show it as its own.
 */
const SHOWS_LISTING: TaskCheckStatus = 'done';

function viewOf(row: CheckRow, logger: ViewLogger | undefined): TaskCheckView {
  const sources = storedSourcesSchema.safeParse(row.sources);
  const requirements = storedRequirementsSchema.safeParse(row.requirements);
  const outside = storedOutsideSchema.safeParse(row.outside);
  const rows = readRows(row.rows, logger, row.id);
  return {
    id: row.id,
    analysisId: row.analysisId,
    branchId: row.branchId,
    status: row.status,
    reason: row.reason,
    detail: row.detail,
    headSha: row.headSha,
    diffDigest: row.diffDigest,
    requestedBy: row.requestedBy,
    finishedAt: row.finishedAt,
    sources: sources.success ? sources.data : null,
    requirements: requirements.success && row.status === SHOWS_LISTING ? requirements.data : null,
    rows,
    outside: outside.success ? outside.data : [],
    counts: rowCounts(rows),
    coverageKnown: row.coverageKnown,
    carried: row.carriedFrom !== null,
  };
}

/** The check of one analysis, or null when it has none. */
export async function loadTaskCheck(
  db: Executor,
  analysisId: string,
  logger?: ViewLogger,
): Promise<TaskCheckView | null> {
  const [row] = await db.select().from(taskChecks).where(eq(taskChecks.analysisId, analysisId));
  return row ? viewOf(row, logger) : null;
}

/** The check of the branch's newest analysis, or null when that analysis has none. */
export async function newestTaskCheck(
  db: Executor,
  branchId: string,
  logger?: ViewLogger,
): Promise<TaskCheckView | null> {
  const [branch] = await db
    .select({ newest: branches.lastAnalysisId })
    .from(branches)
    .where(eq(branches.id, branchId));
  return branch?.newest ? loadTaskCheck(db, branch.newest, logger) : null;
}

/**
 * The branch's check that was done last, but `exceptCheckId` (the one running now): by when it
 * finished, then by when it was made. Null when the branch has none.
 */
export async function previousDoneTaskCheck(
  db: Executor,
  branchId: string,
  exceptCheckId: string,
  logger?: ViewLogger,
): Promise<TaskCheckView | null> {
  const [row] = await db
    .select()
    .from(taskChecks)
    .where(
      and(
        eq(taskChecks.branchId, branchId),
        eq(taskChecks.status, 'done'),
        ne(taskChecks.id, exceptCheckId),
      ),
    )
    .orderBy(
      sql`${taskChecks.finishedAt} DESC NULLS LAST`,
      desc(taskChecks.createdAt),
      desc(taskChecks.id),
    )
    .limit(1);
  return row ? viewOf(row, logger) : null;
}

/**
 * Where R5 takes ids from (K49): the listing of the branch's newest check, by creation, that holds
 * one, whatever its status. A check that Check again reset holds its kept listing. Not through
 * `viewOf`, which hides it. Null when no check holds one, or the newest does not parse.
 */
export async function newestListing(
  db: Executor,
  branchId: string,
): Promise<StoredRequirements | null> {
  const [row] = await db
    .select({ requirements: taskChecks.requirements })
    .from(taskChecks)
    .where(and(eq(taskChecks.branchId, branchId), isNotNull(taskChecks.requirements)))
    .orderBy(desc(taskChecks.createdAt), desc(taskChecks.id))
    .limit(1);
  if (!row) return null;
  const parsed = storedRequirementsSchema.safeParse(row.requirements);
  return parsed.success ? parsed.data : null;
}
