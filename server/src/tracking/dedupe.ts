import { compareCodeUnits, duplicatePrimaries, type Quality } from '@qualor/shared';
import { and, eq, ne, sql } from 'drizzle-orm';
import { jsonChunks, uuidList } from '../db/bulk';
import type { Executor } from '../db/client';
import { issues, rules } from '../db/schema';
import type { IssueStatus, LiveIssue } from './plan';

export { compareCodeUnits };

export interface DuplicateChange {
  id: string;
  duplicateOf: string | null;
}

/** data-model.md §5.3 (the rule itself is `duplicatePrimaries` in @qualor/shared): the issues whose `duplicate_of_issue_id` must change. */
export function planDedupe(live: readonly LiveIssue[]): DuplicateChange[] {
  const primaryOf = duplicatePrimaries(live);
  return live
    .filter((issue) => (primaryOf.get(issue.id) ?? null) !== issue.duplicateOfIssueId)
    .map((issue) => ({ id: issue.id, duplicateOf: primaryOf.get(issue.id) ?? null }));
}

/**
 * The branch's issues that are not closed as they really are after `writePlan`: `live` is what
 * the plan intended, which differs for every row whose transition the lost-update guard blocked
 * (`blockedIds`). Those rows are re-read — a blocked close is still live with its current
 * pointer, a blocked reopen stays closed and drops out — so dedupe never promotes the duplicates
 * of a primary that is in fact still open, nor points at one that is in fact closed.
 */
export async function liveAfterWrites(
  tx: Executor,
  live: readonly LiveIssue[],
  blockedIds: readonly string[],
): Promise<LiveIssue[]> {
  if (blockedIds.length === 0) return [...live];
  const blocked = new Set(blockedIds);
  const current = await tx
    .select({
      id: issues.id,
      engineId: rules.engineId,
      ruleKey: rules.key,
      quality: rules.quality,
      cwe: rules.cwe,
      path: issues.path,
      startLine: issues.startLine,
      status: issues.status,
      duplicateOfIssueId: issues.duplicateOfIssueId,
    })
    .from(issues)
    .innerJoin(rules, eq(rules.id, issues.ruleId))
    .where(and(sql`${issues.id} IN ${uuidList([...blocked])}`, ne(issues.status, 'closed')));
  return [
    ...live.filter((issue) => !blocked.has(issue.id)),
    ...current.map((r) => ({
      ...r,
      quality: r.quality as Quality,
      status: r.status as IssueStatus,
    })),
  ];
}

/** Writes {@link planDedupe}'s changes, sorted by id like the other row-locking writes (writes.ts). */
export async function writeDedupe(
  tx: Executor,
  changes: readonly DuplicateChange[],
): Promise<void> {
  const rows = [...changes]
    .sort((a, b) => compareCodeUnits(a.id, b.id))
    .map((c) => ({ id: c.id, duplicate_of: c.duplicateOf }));
  for (const chunk of jsonChunks(rows)) {
    await tx.execute(sql`
      UPDATE issues AS i SET duplicate_of_issue_id = r.duplicate_of, updated_at = now()
      FROM jsonb_to_recordset(${chunk}::jsonb) AS r(id uuid, duplicate_of uuid)
      WHERE i.id = r.id`);
  }
}
