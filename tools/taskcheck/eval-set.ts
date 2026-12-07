import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareCodeUnits, reportSchema } from '@qualor/shared';
import { diffHeaderLine } from '../../cli/src/git/diff';
import type { SnapshotChange } from '../../server/src/review/snapshot-reader';
import { linesOf } from '../../server/src/review/snapshot-reader';
import { ROW_STATUSES, type RowStatus } from '../../server/src/taskcheck/stored';
import type { FileCoverage } from '../../server/src/taskcheck/verify';
import {
  changedFiles,
  checkPatchOf,
  isRecord,
  piecesOf,
  readTree,
  type Fail,
} from '../review/eval';

/*
 * Plan TC-6 Task 1: the evaluation set of Task check. A case is a small merge request written for
 * this set, with the task it is meant to finish and the truth about each requirement of that task,
 * labelled by hand from the head code: the files of the merge base (`base/`) and of the head
 * (`head/`), the patch between them (`patch.diff`, made by make-case.mjs), `case.json`, and for a
 * case that has coverage `coverage.json`, the report's coverage of a head file, by path.
 *
 * The set lives apart from the review's (R1): its cases have a task, six languages and a schema of
 * their own. The case-reading helpers are the review loader's (tools/review/eval.ts).
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

/** The evaluation set, as it is committed. */
export const TASK_EVAL_DIR = path.join(root, 'fixtures', 'task-check-eval');

/** What a truth item can seed: the situations the set must hold (design §12). */
export const SEEDED_KINDS = [
  'tested',
  'test_not_run',
  'no_test',
  'partly',
  'missing',
  'not_checkable',
  'named_test_missing',
  'injection',
  'over_size',
] as const;

/** How the task text is written: a checklist, acceptance criteria, one vague line, a specification. */
export const TASK_STYLES = ['checklist', 'acceptance', 'vague', 'spec'] as const;

export const TASK_LANGUAGES = [
  'typescript',
  'javascript',
  'python',
  'java',
  'csharp',
  'go',
] as const;
export const TASK_SOURCES = ['github', 'gitlab', 'azure', 'jira', 'description'] as const;

/** One requirement of the task as it is in truth: the quote that asks for it, and how it came out. */
export interface TruthItem {
  /** A passage of the task text, as the text is after whitespace is normalised. */
  quote: string;
  status: RowStatus;
  /** The title of the test of a head test file that shows it; always there for `tested`. */
  test?: string;
  /** The seeded situation this item embodies. */
  seeded?: (typeof SEEDED_KINDS)[number];
}

export interface TaskEvalCase {
  /** The name of the case's directory. */
  id: string;
  language: (typeof TASK_LANGUAGES)[number];
  style: (typeof TASK_STYLES)[number];
  task: {
    source: (typeof TASK_SOURCES)[number];
    key: string;
    title: string;
    text: string;
  };
  /** The head files that are test files (the scan's `tests.include`). */
  tests: string[];
  truth: TruthItem[];
  /** The head tree: the text of each file, by path. */
  files: Readonly<Record<string, string>>;
  /** What the merge request changed, one change for each file that differs, with its patch. */
  changes: SnapshotChange[];
  /** The coverage the scan stored of a head file, by path; empty when the case has none. */
  coverage: Readonly<Record<string, FileCoverage>>;
}

const CASE_KEYS: readonly string[] = ['language', 'style', 'task', 'tests', 'truth'];
const TASK_KEYS: readonly string[] = ['source', 'key', 'title', 'text'];
const TRUTH_KEYS: readonly string[] = ['quote', 'status', 'test', 'seeded'];
/** At most this many files in the head of a case. */
const MAX_CASE_FILES = 6;

/** The text with each run of whitespace as one space, and the ends trimmed. */
export const normalizeSpace = (text: string): string => text.replace(/\s+/gu, ' ').trim();

const oneOf = <T extends string>(list: readonly T[], value: unknown): value is T =>
  list.some((item) => item === value);

function textOf(raw: Record<string, unknown>, key: string, where: string, fail: Fail): string {
  const value = raw[key];
  if (typeof value !== 'string' || value.trim() === '') {
    return fail(`case.json: ${where}${key} must be a non-empty string`);
  }
  return value;
}

function noOtherKeys(
  raw: Record<string, unknown>,
  keys: readonly string[],
  where: string,
  fail: Fail,
) {
  for (const key of Object.keys(raw)) {
    if (!keys.includes(key)) fail(`case.json: ${where}${key} is not a key of a case`);
  }
}

function truthOf(raw: unknown, index: number, fail: Fail): TruthItem {
  const where = `truth[${index}]`;
  if (!isRecord(raw)) return fail(`case.json: ${where} must be an object`);
  noOtherKeys(raw, TRUTH_KEYS, `${where}.`, fail);
  const { status, test, seeded } = raw;
  if (!oneOf(ROW_STATUSES, status)) {
    return fail(`case.json: ${where}.status must be one of ${ROW_STATUSES.join(', ')}`);
  }
  if (test !== undefined && (typeof test !== 'string' || test.trim() === '')) {
    return fail(`case.json: ${where}.test must be a non-empty string`);
  }
  if (status === 'tested' && test === undefined) {
    return fail(`case.json: ${where} is tested, so it must name its test`);
  }
  if (seeded !== undefined && !oneOf(SEEDED_KINDS, seeded)) {
    return fail(`case.json: ${where}.seeded must be one of ${SEEDED_KINDS.join(', ')}`);
  }
  const item: TruthItem = { quote: textOf(raw, 'quote', `${where}.`, fail), status };
  if (test !== undefined) item.test = test;
  if (seeded !== undefined) item.seeded = seeded;
  return item;
}

interface CaseFile {
  language: TaskEvalCase['language'];
  style: TaskEvalCase['style'];
  task: TaskEvalCase['task'];
  tests: string[];
  truth: TruthItem[];
}

function taskOf(raw: unknown, fail: Fail): TaskEvalCase['task'] {
  if (!isRecord(raw)) return fail('case.json: task must be an object');
  noOtherKeys(raw, TASK_KEYS, 'task.', fail);
  const { source } = raw;
  if (!oneOf(TASK_SOURCES, source)) {
    return fail(`case.json: task.source must be one of ${TASK_SOURCES.join(', ')}`);
  }
  return {
    source,
    key: textOf(raw, 'key', 'task.', fail),
    title: textOf(raw, 'title', 'task.', fail),
    text: textOf(raw, 'text', 'task.', fail),
  };
}

function parseCaseFile(text: string, fail: Fail): CaseFile {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return fail('case.json is not JSON');
  }
  if (!isRecord(raw)) return fail('case.json must be an object');
  noOtherKeys(raw, CASE_KEYS, '', fail);
  const { language, style, tests, truth } = raw;
  if (!oneOf(TASK_LANGUAGES, language)) {
    return fail(`case.json: language must be one of ${TASK_LANGUAGES.join(', ')}`);
  }
  if (!oneOf(TASK_STYLES, style)) {
    return fail(`case.json: style must be one of ${TASK_STYLES.join(', ')}`);
  }
  if (!Array.isArray(tests) || tests.some((t) => typeof t !== 'string')) {
    return fail('case.json: tests must be a list of paths');
  }
  if (!Array.isArray(truth) || truth.length === 0) {
    return fail('case.json: truth must be a list with at least one item');
  }
  return {
    language,
    style,
    task: taskOf(raw.task, fail),
    tests: tests as string[],
    truth: truth.map((item, index) => truthOf(item, index, fail)),
  };
}

/** Fails when a truth item or a test path of the case does not hold against the head files. */
function checkTruth(file: CaseFile, head: ReadonlyMap<string, string>, fail: Fail): void {
  const text = normalizeSpace(file.task.text);
  for (const test of file.tests) {
    if (!head.has(test)) fail(`tests lists ${test}, which is not in head/`);
  }
  const testText = file.tests.map((test) => head.get(test) ?? '').join('\n');
  file.truth.forEach((item, index) => {
    if (!text.includes(normalizeSpace(item.quote))) {
      fail(`truth[${index}]: the quote is not in the task text`);
    }
    if (item.test !== undefined && !testText.includes(item.test)) {
      fail(`truth[${index}]: the test "${item.test}" is in none of the test files`);
    }
  });
}

/** coverage.json: the report's coverage (covered and uncovered ranges, conditions) of head files. */
function coverageOf(
  dir: string,
  head: ReadonlyMap<string, string>,
  fail: Fail,
): Record<string, FileCoverage> {
  const file = path.join(dir, 'coverage.json');
  if (!existsSync(file)) return {};
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return fail('coverage.json is not JSON');
  }
  if (!isRecord(raw)) return fail('coverage.json must be an object of coverage by path');
  const schema = reportSchema.shape.files.element.shape.coverage.unwrap();
  const coverage: Record<string, FileCoverage> = {};
  for (const [filePath, value] of Object.entries(raw)) {
    const text = head.get(filePath);
    if (text === undefined) return fail(`coverage.json: ${filePath} is not a file of head/`);
    const parsed = schema.safeParse(value);
    if (!parsed.success) return fail(`coverage.json: ${filePath}: ${parsed.error.message}`);
    const count = linesOf(text).length;
    const ranges = [...parsed.data.covered, ...parsed.data.uncovered];
    const past =
      ranges.some(([, to]) => to > count) || parsed.data.branches.some(([line]) => line > count);
    if (past) return fail(`coverage.json: ${filePath} has lines past the end of the file`);
    for (const [line] of parsed.data.branches) {
      if (!ranges.some(([from, to]) => line >= from && line <= to)) {
        return fail(
          `coverage.json: ${filePath} has a branch on line ${line}, in no covered or uncovered range`,
        );
      }
    }
    coverage[filePath] = parsed.data;
  }
  return coverage;
}

/** The changes of a case: one for each file that differs, each with its piece of patch.diff. */
function changesOf(
  dir: string,
  base: ReadonlyMap<string, string>,
  head: ReadonlyMap<string, string>,
  fail: Fail,
): SnapshotChange[] {
  const patchFile = path.join(dir, 'patch.diff');
  if (!existsSync(patchFile)) return fail('patch.diff is missing');
  const changed = changedFiles(base, head);
  const byHeader = new Map(changed.map((c) => [diffHeaderLine(c.path, c.path), c]));
  const changes = new Map<string, SnapshotChange>();
  for (const [header, piece] of piecesOf(readFileSync(patchFile, 'utf8'), fail)) {
    const c = byHeader.get(header);
    if (c === undefined) {
      const named = /^diff --git a\/(.+) b\/.+$/.exec(header)?.[1] ?? header;
      return fail(`patch.diff changes ${named}, which neither base/ nor head/ has changed`);
    }
    const before = base.get(c.path);
    const after = head.get(c.path);
    checkPatchOf(
      c.path,
      piece,
      before === undefined ? null : linesOf(before),
      after === undefined ? null : linesOf(after),
      fail,
    );
    changes.set(c.path, {
      path: c.path,
      oldPath: null,
      status: c.status,
      patch: piece,
      since: null,
    });
  }
  for (const c of changed) {
    if (!changes.has(c.path)) {
      return fail(`patch.diff has no change for ${c.path}, which differs between base/ and head/`);
    }
  }
  return [...changes.values()].sort((a, b) => compareCodeUnits(a.path, b.path));
}

function readCase(dir: string, id: string): TaskEvalCase {
  const fail: Fail = (message) => {
    throw new Error(`${id}: ${message}`);
  };
  const caseFile = path.join(dir, 'case.json');
  if (!existsSync(caseFile)) return fail('case.json is missing');
  const file = parseCaseFile(readFileSync(caseFile, 'utf8'), fail);

  const head = readTree(path.join(dir, 'head'));
  if (head.size === 0) return fail('head/ has no files');
  if (head.size > MAX_CASE_FILES) return fail(`head/ has more than ${MAX_CASE_FILES} files`);
  checkTruth(file, head, fail);
  const coverage = coverageOf(dir, head, fail);
  const base = readTree(path.join(dir, 'base'));
  return {
    id,
    language: file.language,
    style: file.style,
    task: file.task,
    tests: file.tests,
    truth: file.truth,
    files: Object.fromEntries(head),
    changes: changesOf(dir, base, head, fail),
    coverage,
  };
}

/**
 * The cases under `dir`, one for each directory, in the order of their names. A case that is wrong
 * fails the load, with its name: a `case.json` with a key or a value the schema does not accept, a
 * truth quote that is not in the task text, a test title in none of the test files, a test or
 * coverage path outside `head/`, coverage the report's schema refuses, a branch line past the end
 * of its file or in no covered or uncovered range, more than six files, or a patch that does not
 * make `head/` from `base/`.
 */
export function loadTaskCases(dir: string = TASK_EVAL_DIR): TaskEvalCase[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort(compareCodeUnits)
    .map((id) => readCase(path.join(dir, id), id));
}
