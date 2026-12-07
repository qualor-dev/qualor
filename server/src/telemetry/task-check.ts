import { GUARD_RULE_IDS } from '@qualor/shared';
import { sql, type SQL } from 'drizzle-orm';
import type { Db } from '../db/client';
import type { StoredLlmSettings } from '../llm/settings';
import { consentMatches, organizationReviewInactive } from '../review/settings';
import { taskCheckOf } from '../taskcheck/settings';

/** telemetry.md `taskCheck`: how Task check is used, in counts only (0.19, schema 3). */
export interface TaskCheckUsage {
  /** The existing organisations where Task check can run: review runs, Task check on, consent current. */
  organizations: number;
  /** The checks that ended in the last 30 days, by how they ended. */
  checks30d: { done: number; skipped: number; failed: number; superseded: number };
  /** The done checks by where their task came from: the first task's source, or the description. */
  subjects30d: { github: number; gitlab: number; azure: number; jira: number; description: number };
  /** The rows of the done checks, by what they say. */
  rows30d: {
    tested: number;
    doneNoTest: number;
    partlyDone: number;
    notFound: number;
    cantCheck: number;
  };
  /** The checks somebody asked for with "Check again" (`requested_by` is set). */
  checkAgain30d: number;
}

/** telemetry.md `testProtection`: how the test protection rules fire, and how often they are accepted. */
export interface TestProtectionUsage {
  /** The guard findings first seen in the last 30 days, by rule. */
  findings30d: {
    testRemoved: number;
    testSkipped: number;
    assertionsRemoved: number;
    suppressionAdded: number;
    analysisConfigChanged: number;
  };
  /** The guard issues accepted (won't fix or false positive) in the last 30 days. */
  accepted30d: number;
}

/** The one row of an aggregate query, each of its counts a number. */
async function counts<K extends string>(db: Db, query: SQL): Promise<Record<K, number>> {
  const row = (await db.execute<Record<K, string | number>>(query)).rows[0];
  const out = {} as Record<K, number>;
  for (const [key, value] of Object.entries(row ?? {})) {
    out[key as K] = Number(value ?? 0);
  }
  return out;
}

/**
 * The Task check numbers of the report; every window is the last 30 days on the database's clock.
 * It reads the status and count columns of `task_checks` and, by path, two enum values inside its
 * JSON: the source kind of the first task, and the subject. Never a key, a title, a requirement
 * or a path (V3).
 */
export async function collectTaskCheckUsage(
  db: Db,
  settings: StoredLlmSettings,
): Promise<TaskCheckUsage> {
  const [organizations, ended, done] = await Promise.all([
    db.execute<{ id: string }>(sql`SELECT id FROM organizations`),
    counts<'done' | 'skipped' | 'failed' | 'superseded' | 'again'>(
      db,
      sql`
        SELECT count(*) FILTER (WHERE status = 'done') AS done,
               count(*) FILTER (WHERE status = 'skipped') AS skipped,
               count(*) FILTER (WHERE status = 'failed') AS failed,
               count(*) FILTER (WHERE status = 'superseded') AS superseded,
               count(*) FILTER (WHERE requested_by IS NOT NULL) AS again
          FROM task_checks
         WHERE status IN ('done', 'skipped', 'failed', 'superseded')
           AND finished_at > now() - interval '30 days'`,
    ),
    counts<
      | 'github'
      | 'gitlab'
      | 'azure'
      | 'jira'
      | 'description'
      | 'tested'
      | 'done_no_test'
      | 'partly_done'
      | 'not_found'
      | 'cant_check'
    >(
      db,
      sql`
        SELECT count(*) FILTER (
                 WHERE sources ->> 'subject' = 'tasks' AND sources -> 'tasks' -> 0 ->> 'source' = 'github'
               ) AS github,
               count(*) FILTER (
                 WHERE sources ->> 'subject' = 'tasks' AND sources -> 'tasks' -> 0 ->> 'source' = 'gitlab'
               ) AS gitlab,
               count(*) FILTER (
                 WHERE sources ->> 'subject' = 'tasks' AND sources -> 'tasks' -> 0 ->> 'source' = 'azure'
               ) AS azure,
               count(*) FILTER (
                 WHERE sources ->> 'subject' = 'tasks' AND sources -> 'tasks' -> 0 ->> 'source' = 'jira'
               ) AS jira,
               count(*) FILTER (WHERE sources ->> 'subject' = 'description') AS description,
               coalesce(sum(tested), 0) AS tested,
               coalesce(sum(done_no_test), 0) AS done_no_test,
               coalesce(sum(partly_done), 0) AS partly_done,
               coalesce(sum(not_found), 0) AS not_found,
               coalesce(sum(cant_check), 0) AS cant_check
          FROM task_checks
         WHERE status = 'done' AND finished_at > now() - interval '30 days'`,
    ),
  ]);
  return {
    organizations: organizations.rows.filter((o) => {
      const taskCheck = taskCheckOf(settings, o.id);
      return (
        organizationReviewInactive(settings, o.id) === null &&
        taskCheck.enabled &&
        consentMatches(settings, taskCheck.consent)
      );
    }).length,
    checks30d: {
      done: ended.done,
      skipped: ended.skipped,
      failed: ended.failed,
      superseded: ended.superseded,
    },
    subjects30d: {
      github: done.github,
      gitlab: done.gitlab,
      azure: done.azure,
      jira: done.jira,
      description: done.description,
    },
    rows30d: {
      tested: done.tested,
      doneNoTest: done.done_no_test,
      partlyDone: done.partly_done,
      notFound: done.not_found,
      cantCheck: done.cant_check,
    },
    checkAgain30d: ended.again,
  };
}

/**
 * The test protection numbers of the report: the issues of the guard rules, by rule, and those
 * accepted. A rule TC-2 holds back (`GUARD_LEFT_OUT`) raises none and counts 0; its key stays.
 */
export async function collectTestProtectionUsage(db: Db): Promise<TestProtectionUsage> {
  const keys = GUARD_RULE_IDS.map((id) => `guard:${id}`);
  const row = await counts<
    | 'test_removed'
    | 'test_skipped'
    | 'assertions_removed'
    | 'suppression_added'
    | 'config'
    | 'accepted'
  >(
    db,
    sql`
      SELECT count(*) FILTER (
               WHERE r.key = ${keys[0]} AND i.first_seen_at > now() - interval '30 days'
             ) AS test_removed,
             count(*) FILTER (
               WHERE r.key = ${keys[1]} AND i.first_seen_at > now() - interval '30 days'
             ) AS test_skipped,
             count(*) FILTER (
               WHERE r.key = ${keys[2]} AND i.first_seen_at > now() - interval '30 days'
             ) AS assertions_removed,
             count(*) FILTER (
               WHERE r.key = ${keys[3]} AND i.first_seen_at > now() - interval '30 days'
             ) AS suppression_added,
             count(*) FILTER (
               WHERE r.key = ${keys[4]} AND i.first_seen_at > now() - interval '30 days'
             ) AS config,
             count(*) FILTER (
               WHERE i.status IN ('wont_fix', 'false_positive')
                 AND i.resolved_at > now() - interval '30 days'
             ) AS accepted
        FROM issues i JOIN rules r ON r.id = i.rule_id
       WHERE r.engine_id = 'guard'`,
  );
  return {
    findings30d: {
      testRemoved: row.test_removed,
      testSkipped: row.test_skipped,
      assertionsRemoved: row.assertions_removed,
      suppressionAdded: row.suppression_added,
      analysisConfigChanged: row.config,
    },
    accepted30d: row.accepted,
  };
}
