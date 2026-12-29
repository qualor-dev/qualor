import type { IssueKind, Quality, Severity } from '@qualor/shared';
import { and, eq, inArray, sql } from 'drizzle-orm';
import type { Executor } from '../db/client';
import { uuidv7 } from '../db/ids';
import { rules } from '../db/schema';
import type { ResolvedRule } from '../ingest/state';

/** A rule of an engine that only the server runs (server-engines.ts). */
export interface ServerRule {
  /** The rule's id within its engine: the key is `<engine>:<id>`. */
  id: string;
  name: string;
  description: string;
  severity: Severity;
  quality: Quality;
  kind: IssueKind;
  cwe?: readonly number[];
  /** The page of the guide that says what to do. */
  helpUri?: string;
}

/**
 * Creates the rules of a server engine when they are missing, repairs one a report created (origin
 * `reported`, before reports were barred from the engine), and reads them back, by their id.
 *
 * A built-in row is never touched: the insert is `ON CONFLICT DO NOTHING` and the repair matches
 * only `origin = 'reported'`, so neither takes a row lock on the usual path. The read-back is
 * checked: rules are global, and a finding must never take another quality (6M L6).
 */
export async function ensureServerRules(
  tx: Executor,
  engine: string,
  wanted: readonly ServerRule[],
): Promise<Map<string, ResolvedRule>> {
  const rows = wanted.map((r) => ({
    key: `${engine}:${r.id}`,
    engineId: engine,
    engineRuleId: r.id,
    name: r.name,
    descriptionMd: r.description,
    defaultSeverity: r.severity,
    quality: r.quality,
    kind: r.kind,
    cwe: [...(r.cwe ?? [])],
    helpUri: r.helpUri ?? null,
    origin: 'builtin' as const,
  }));
  await tx
    .insert(rules)
    .values(rows.map((row) => ({ id: uuidv7(), ...row })))
    .onConflictDoNothing({ target: rules.key });
  for (const { key, ...row } of rows) {
    await tx
      .update(rules)
      .set({
        ...row,
        languages: [],
        tags: [],
        status: 'ready',
        updatedAt: sql`now()`,
      })
      .where(and(eq(rules.key, key), eq(rules.origin, 'reported')));
  }
  const stored = await tx
    .select({
      id: rules.id,
      key: rules.key,
      engineId: rules.engineId,
      defaultSeverity: rules.defaultSeverity,
      quality: rules.quality,
      kind: rules.kind,
      cwe: rules.cwe,
    })
    .from(rules)
    .where(
      inArray(
        rules.key,
        rows.map((row) => row.key),
      ),
    );
  const resolved = new Map<string, ResolvedRule>();
  for (const { id, quality, kind } of wanted) {
    const key = `${engine}:${id}`;
    const rule = stored.find((row) => row.key === key);
    if (rule?.engineId !== engine || rule.quality !== quality || rule.kind !== kind) {
      const is = rule ? `${rule.engineId}/${rule.quality}/${rule.kind}` : 'missing';
      throw new Error(`rule ${key} is ${is}, not ${engine}/${quality}/${kind}`);
    }
    resolved.set(id, {
      ...rule,
      defaultSeverity: rule.defaultSeverity as Severity,
      quality,
      kind,
      // No report gives a server rule metadata; its findings never pass the scope check.
      reportScope: null,
    });
  }
  return resolved;
}
