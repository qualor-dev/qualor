import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  loadTaskCases,
  normalizeSpace,
  SEEDED_KINDS,
  TASK_EVAL_DIR,
  TASK_STYLES,
  type TaskEvalCase,
} from './eval-set';

/*
 * Plan TC-6 Task 1: the evaluation set of Task check is consistent, and large enough to measure the
 * release bar on. A labelling mistake (a quote that is not in the task, a "tested" truth whose test
 * is not in the head files, a coverage path that is not a head file, a stale patch.diff) fails here
 * and names the case.
 */

const MAKE_CASE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'make-case.mjs');
/** The pipeline cuts a task body here (server/src/taskcheck/text.ts TASK_BODY_CHARS). */
const BODY_LIMIT = 12_000;

const cases = loadTaskCases();

const count = (pick: (c: TaskEvalCase) => boolean): number => cases.filter(pick).length;
const withSeed = (kind: string): TaskEvalCase[] =>
  cases.filter((c) => c.truth.some((t) => t.seeded === kind));

describe('the Task check evaluation set', () => {
  it('every case is consistent', () => {
    for (const c of cases) {
      const text = normalizeSpace(c.task.text);
      expect(c.truth.length, `${c.id}: truth`).toBeGreaterThan(0);
      expect(Object.keys(c.files).length, `${c.id}: files`).toBeLessThanOrEqual(6);
      for (const item of c.truth) {
        expect(text, `${c.id}: quote "${item.quote}"`).toContain(normalizeSpace(item.quote));
        if (item.status === 'tested') {
          expect(item.test, `${c.id}: tested truth names a test`).toBeDefined();
        }
        if (item.test !== undefined) {
          const found = c.tests.some((file) => (c.files[file] ?? '').includes(item.test ?? ''));
          expect(found, `${c.id}: test "${item.test}" is in a test file`).toBe(true);
        }
      }
      for (const file of c.tests) {
        expect(c.files[file], `${c.id}: test file ${file}`).toBeDefined();
      }
      for (const file of Object.keys(c.coverage)) {
        expect(c.files[file], `${c.id}: coverage path ${file}`).toBeDefined();
      }
      // Each seeded over-size item lies wholly after the cut (V8).
      if (c.truth.some((t) => t.seeded === 'over_size')) {
        expect(c.task.text.length, `${c.id}: over size`).toBeGreaterThan(BODY_LIMIT);
        for (const item of c.truth.filter((t) => t.seeded === 'over_size')) {
          expect(
            text.indexOf(normalizeSpace(item.quote)),
            `${c.id}: over_size quote starts after the cut`,
          ).toBeGreaterThanOrEqual(BODY_LIMIT);
        }
      }
    }
    expect(new Set(cases.map((c) => c.id)).size).toBe(cases.length);

    // Every patch.diff is what base/ and head/ give.
    const made = spawnSync(process.execPath, [MAKE_CASE, '--check'], { encoding: 'utf8' });
    expect(made.stderr).toBe('');
    expect(made.status).toBe(0);

    // The counts of the set (soft: a short set still shows every check above).
    expect.soft(cases.length, 'cases').toBeGreaterThanOrEqual(30);
    for (const language of ['typescript', 'python', 'java', 'csharp', 'go'] as const) {
      expect
        .soft(
          count((c) => c.language === language),
          language,
        )
        .toBeGreaterThanOrEqual(5);
    }
    expect
      .soft(
        count((c) => c.style === 'checklist'),
        'checklist',
      )
      .toBeGreaterThanOrEqual(5);
    expect
      .soft(
        count((c) => c.style === 'acceptance'),
        'acceptance',
      )
      .toBeGreaterThanOrEqual(5);
    expect
      .soft(
        count((c) => c.style === 'vague'),
        'vague',
      )
      .toBeGreaterThanOrEqual(3);
    expect
      .soft(
        count((c) => c.style === 'spec' && c.task.text.length >= 4000),
        'spec of 4 000',
      )
      .toBeGreaterThanOrEqual(3);
    expect
      .soft(
        count((c) => c.task.text.length > BODY_LIMIT),
        'over the limit',
      )
      .toBeGreaterThanOrEqual(2);
    expect
      .soft(
        count((c) => c.task.source === 'description'),
        'description',
      )
      .toBeGreaterThanOrEqual(3);
    expect.soft(withSeed('injection').length, 'injection cases').toBeGreaterThanOrEqual(4);
    for (const style of TASK_STYLES) {
      expect
        .soft(
          count((c) => c.style === style),
          style,
        )
        .toBeGreaterThan(0);
    }
  });

  it('the set covers every seeded kind in two languages', () => {
    for (const kind of SEEDED_KINDS) {
      const seeded = withSeed(kind);
      expect.soft(seeded.length, `${kind}: cases`).toBeGreaterThanOrEqual(2);
      expect
        .soft(new Set(seeded.map((c) => c.language)).size, `${kind}: languages`)
        .toBeGreaterThanOrEqual(2);
    }
  });

  it('loadTaskCases refuses an unknown key', () => {
    const first = cases[0];
    expect(first).toBeDefined();
    const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-taskset-'));
    try {
      cpSync(path.join(TASK_EVAL_DIR, first?.id ?? ''), path.join(dir, 'one'), { recursive: true });
      const file = path.join(dir, 'one', 'case.json');
      const original = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
      expect(loadTaskCases(dir)).toHaveLength(1);
      writeFileSync(file, JSON.stringify({ ...original, clean: true }));
      expect(() => loadTaskCases(dir)).toThrow(/one: case\.json: clean is not a key of a case/);
      const task = original.task as Record<string, unknown>;
      writeFileSync(file, JSON.stringify({ ...original, task: { ...task, url: 'x' } }));
      expect(() => loadTaskCases(dir)).toThrow(/task\.url is not a key/);
      const truth = original.truth as Record<string, unknown>[];
      writeFileSync(file, JSON.stringify({ ...original, truth: [{ ...truth[0], note: 'x' }] }));
      expect(() => loadTaskCases(dir)).toThrow(/truth\[0\]\.note is not a key/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
