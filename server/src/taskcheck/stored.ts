import { z } from 'zod';
import { NOT_READ_REASONS, SOURCE_PROBLEM_REASONS, TASK_SOURCE_KINDS } from './types';

/** How one requirement came out: the five answers a check row can carry. */
export const ROW_STATUSES = [
  'tested',
  'done_no_test',
  'partly_done',
  'not_found',
  'cant_check',
] as const;
export type RowStatus = (typeof ROW_STATUSES)[number];

/** The statuses that ask the reader to act: done without a test, partly done, not found. */
export const OPEN_STATUSES: ReadonlySet<RowStatus> = new Set<RowStatus>([
  'done_no_test',
  'partly_done',
  'not_found',
]);

export type Coverage = 'covered' | 'uncovered' | 'partly' | 'unknown';
const COVERAGES = [
  'covered',
  'uncovered',
  'partly',
  'unknown',
] as const satisfies readonly Coverage[];

/** Why a row says less than a plain answer would. */
export const ROW_NOTES = [
  'test_not_found',
  'test_not_readable',
  'lines_not_covered',
  'coverage_unknown',
  'code_not_found',
  'not_answered',
] as const;
export type RowNote = (typeof ROW_NOTES)[number];

/** At most this many requirements are checked in one run. */
export const MAX_REQUIREMENTS = 20;
export const MAX_REQUIREMENT_TEXT = 160;
export const MAX_REQUIREMENT_QUOTE = 400;
/** Per row. */
export const MAX_CODE_CITATIONS = 3;
export const MAX_CITATION_LINES = 40;
export const MAX_ROW_TESTS = 3;
export const MAX_ROW_REASON = 300;
export const MAX_OUTSIDE = 5;
export const MAX_EXCERPT_LINES = 20;
/** An excerpt line is cut to this many code points, with `…`. */
export const MAX_EXCERPT_LINE_CHARS = 500;
const MAX_NOT_READ = 20;
const MAX_PROBLEMS = 4;
const MAX_TASKS = 3;

const requirementId = z.string().regex(/^r\d{1,4}$/);
const SHA256 = /^[0-9a-f]{64}$/;
const line = z.number().int().min(1);
const text = z.string();

const citation = z
  .object({ path: text, startLine: line, endLine: line })
  .refine((c) => c.endLine >= c.startLine && c.endLine - c.startLine < MAX_CITATION_LINES, {
    message: `a citation spans 1 to ${MAX_CITATION_LINES} lines`,
  });
const testRef = z.object({ path: text, name: text });
const rowStatus = z.enum(ROW_STATUSES);
// The cut (safeMultilineText) is at code points, and a code point takes at most two UTF-16 units: a
// zod that counts units must still accept a model text at its cap in emoji, so the bound is twice
// the cap.
const reason = z
  .string()
  .max(2 * MAX_ROW_REASON)
  .nullable();

const source = z.enum(TASK_SOURCE_KINDS);

export const storedSourcesSchema = z.object({
  subject: z.enum(['tasks', 'description']),
  tasks: z
    .array(
      z.object({
        source,
        key: text,
        title: text,
        url: text,
        sha256: text,
        cut: z.boolean(),
        edited: z.boolean(),
      }),
    )
    .max(MAX_TASKS),
  notRead: z
    .array(z.object({ source, key: text, reason: z.enum(NOT_READ_REASONS) }))
    .max(MAX_NOT_READ),
  problems: z.array(z.object({ source, reason: z.enum(SOURCE_PROBLEM_REASONS) })).max(MAX_PROBLEMS),
  description: z.object({ sha256: text, cut: z.boolean() }).nullable(),
  /** Jira projects were ticked when the sources were read. */
  jira: z.boolean().default(false),
});
export type StoredSources = z.infer<typeof storedSourcesSchema>;

export const storedRequirementsSchema = z.object({
  items: z
    .array(
      z.object({
        id: requirementId,
        /** The task key, or '' for the description. */
        task: text,
        // Twice the cap in code points: see `reason`.
        text: z.string().max(2 * MAX_REQUIREMENT_TEXT),
        quote: z.string().max(2 * MAX_REQUIREMENT_QUOTE),
      }),
    )
    .max(MAX_REQUIREMENTS),
  more: z.boolean(),
  dropped: z.number().int().min(0),
  nextId: z.number().int().min(1),
});
export type StoredRequirements = z.infer<typeof storedRequirementsSchema>;

export const storedRowSchema = z.object({
  id: requirementId,
  status: rowStatus,
  /** What the model claimed, before the check of its citations. */
  claim: z.object({
    status: rowStatus,
    code: z.array(citation).max(MAX_CODE_CITATIONS),
    tests: z.array(testRef).max(MAX_ROW_TESTS),
    reason,
  }),
  code: z
    .array(
      z
        .object({
          path: text,
          startLine: line,
          endLine: line,
          inChange: z.boolean(),
          coverage: z.enum(COVERAGES),
          uncovered: z.array(z.tuple([z.number().int(), z.number().int()])),
          excerpt: z
            .object({
              startLine: line,
              // zod counts UTF-16 units: a line of MAX_EXCERPT_LINE_CHARS code points takes at most
              // twice as many.
              lines: z.array(z.string().max(2 * MAX_EXCERPT_LINE_CHARS)).max(MAX_EXCERPT_LINES),
            })
            .nullable(),
        })
        .refine((c) => c.endLine >= c.startLine && c.endLine - c.startLine < MAX_CITATION_LINES),
    )
    .max(MAX_CODE_CITATIONS),
  tests: z.array(testRef.extend({ line: z.number().int().min(0) })).max(MAX_ROW_TESTS),
  notes: z.array(z.enum(ROW_NOTES)),
  reason,
  /**
   * Each file the claim cites, its code and its tests, with the sha256 of its text in the snapshot
   * the row was verified on (null: the snapshot had no text for it). A later check reuses the claim
   * only while every one is the same (N7); a row stored without them is never reused.
   */
  cited: z
    .array(z.object({ path: text, sha256: z.string().regex(SHA256).nullable() }))
    .max(MAX_CODE_CITATIONS + MAX_ROW_TESTS)
    .optional(),
});
export type StoredRow = z.infer<typeof storedRowSchema>;
/** A file a row's claim cites, with its content as the row was verified (`cited`). */
export type CitedFile = NonNullable<StoredRow['cited']>[number];

export const storedOutsideSchema = z.array(z.object({ path: text, text })).max(MAX_OUTSIDE);
export type StoredOutside = z.infer<typeof storedOutsideSchema>;

export interface RowCounts {
  total: number;
  tested: number;
  doneNoTest: number;
  partlyDone: number;
  notFound: number;
  cantCheck: number;
}

/** The counters of a check's rows, as `task_checks` keeps them. */
export function rowCounts(rows: readonly StoredRow[]): RowCounts {
  const counts: RowCounts = {
    total: rows.length,
    tested: 0,
    doneNoTest: 0,
    partlyDone: 0,
    notFound: 0,
    cantCheck: 0,
  };
  for (const { status } of rows) {
    if (status === 'tested') counts.tested += 1;
    else if (status === 'done_no_test') counts.doneNoTest += 1;
    else if (status === 'partly_done') counts.partlyDone += 1;
    else if (status === 'not_found') counts.notFound += 1;
    else counts.cantCheck += 1;
  }
  return counts;
}
