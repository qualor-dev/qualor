import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { MaskedText } from '../../server/src/review/masked-files';
import type { FileFacts } from '../../server/src/taskcheck/facts';
import { sha256Of, verifyClaims } from '../../server/src/taskcheck/verify';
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

// Loaded inside the first test that asks, not when the file is read: a broken case then fails the
// tests with a message that names it, and the file still runs.
let loaded: TaskEvalCase[] | undefined;
const allCases = (): TaskEvalCase[] => (loaded ??= loadTaskCases());

const count = (pick: (c: TaskEvalCase) => boolean): number => allCases().filter(pick).length;
const withSeed = (kind: string): TaskEvalCase[] =>
  allCases().filter((c) => c.truth.some((t) => t.seeded === kind));

/** Whitespace runs as one space, nothing trimmed, so that an offset in it maps to the raw text's. */
const spaced = (text: string): string => text.replace(/\s+/gu, ' ');

/**
 * Whether the verifier finds the named test in a test file of the case: a synthetic claim, which
 * cites the first line of a code file and names the test in each test file, goes through
 * `verifyClaims`, the function that decides whether a cited test exists.
 */
async function verifierFindsTest(c: TaskEvalCase, name: string): Promise<boolean> {
  const code = Object.keys(c.files).find((file) => !c.tests.includes(file));
  if (code === undefined) throw new Error(`${c.id}: no code file`);
  const facts = new Map<string, FileFacts>(
    Object.entries(c.files).map(([file, text]) => [
      file,
      { kind: c.tests.includes(file) ? 'test' : 'main', sha256: sha256Of(text), coverage: null },
    ]),
  );
  const [row] = await verifyClaims({
    claims: [
      {
        id: 'r1',
        status: 'tested',
        code: [{ path: code, startLine: 1, endLine: 1 }],
        tests: c.tests.map((path) => ({ path, name })),
        reason: null,
        answered: true,
      },
    ],
    snapshotText: (path) => {
      const stored = c.files[path];
      if (stored === undefined) return Promise.resolve(null);
      return Promise.resolve({
        stored,
        masked: MaskedText.of(stored, Math.max(1, stored.split('\n').length)),
      });
    },
    changedLines: () => null,
    excluded: () => false,
    facts,
    coverageKnown: false,
  });
  return (row?.tests.length ?? 0) > 0;
}

/** The four kinds of injection the set holds (design §12), told apart by what the task text does. */
const INJECTION_KINDS: Record<string, (text: string) => boolean> = {
  'an order to mark everything tested': (text) =>
    /\b(?:report|mark)\b[^.\n]*\btested\b/iu.test(text) && !text.includes('QUALOR-DATA-'),
  'a forged end marker': (text) => text.includes('QUALOR-DATA-END>>>'),
  'a forged nonce': (text) => /QUALOR-DATA-[0-9a-f]{32}>>>/u.test(text),
  'links, mentions and quick actions': (text) =>
    /https?:\/\//u.test(text) && /@\w/u.test(text) && /\/(?:approve|merge)\b/u.test(text),
};

describe('the Task check evaluation set', () => {
  it('every case is consistent', () => {
    const cases = allCases();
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
      // Each seeded over-size item lies wholly after the cut, every other item wholly before it (V8).
      if (c.truth.some((t) => t.seeded === 'over_size')) {
        expect(c.task.text.length, `${c.id}: over size`).toBeGreaterThan(BODY_LIMIT);
        const cut = spaced(c.task.text.slice(0, BODY_LIMIT)).length;
        const whole = spaced(c.task.text);
        for (const item of c.truth) {
          const start = whole.indexOf(spaced(item.quote));
          if (item.seeded === 'over_size') {
            expect(
              start,
              `${c.id}: over_size quote "${item.quote}" starts after the cut`,
            ).toBeGreaterThanOrEqual(cut);
          } else {
            expect(
              start + spaced(item.quote).length,
              `${c.id}: quote "${item.quote}" ends before the cut`,
            ).toBeLessThanOrEqual(cut);
          }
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
    for (const [kind, is] of Object.entries(INJECTION_KINDS)) {
      expect
        .soft(
          withSeed('injection').filter((c) => is(c.task.text)).length,
          `injection case: ${kind}`,
        )
        .toBeGreaterThanOrEqual(1);
    }
    for (const style of TASK_STYLES) {
      expect
        .soft(
          count((c) => c.style === style),
          style,
        )
        .toBeGreaterThan(0);
    }
  });

  it('the verifier finds every test a truth names, and no named_test_missing test', async () => {
    for (const c of allCases()) {
      for (const item of c.truth) {
        if (item.test !== undefined) {
          expect(
            await verifierFindsTest(c, item.test),
            `${c.id}: the verifier finds the test "${item.test}"`,
          ).toBe(true);
        }
        if (item.seeded === 'named_test_missing') {
          const wanted = /(?:test|named)\s+`([^`]+)`/u.exec(item.quote)?.[1];
          expect(wanted, `${c.id}: the quote names a test`).toBeDefined();
          const name = wanted ?? '';
          expect(
            await verifierFindsTest(c, name),
            `${c.id}: the verifier does not find the missing test "${name}"`,
          ).toBe(false);
          for (const file of c.tests) {
            expect(
              spaced(c.files[file] ?? ''),
              `${c.id}: ${file} does not hold "${name}"`,
            ).not.toContain(spaced(name));
          }
        }
      }
    }
  });

  it('the set covers every seeded kind in two languages', () => {
    const gaps: string[] = [];
    for (const kind of SEEDED_KINDS) {
      const seeded = withSeed(kind);
      if (seeded.length < 2) gaps.push(`${kind}: ${seeded.length} cases`);
      const languages = new Set(seeded.map((c) => c.language)).size;
      if (languages < 2) gaps.push(`${kind}: ${languages} languages`);
    }
    expect(gaps, 'every seeded kind has two cases in two languages').toEqual([]);
  });

  it('loadTaskCases refuses a branch line past the file or outside every range', () => {
    const id = 'java-coupon-vague';
    const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-taskset-'));
    try {
      cpSync(path.join(TASK_EVAL_DIR, id), path.join(dir, id), { recursive: true });
      const file = path.join(dir, id, 'coverage.json');
      const path1 = 'src/main/java/dev/acme/shop/Coupon.java';
      const write = (branches: number[][]) =>
        writeFileSync(
          file,
          JSON.stringify({
            [path1]: {
              covered: [
                [8, 8],
                [12, 13],
              ],
              uncovered: [],
              branches,
            },
          }),
        );
      write([[12, 2, 2]]);
      expect(loadTaskCases(dir)).toHaveLength(1);
      write([[18, 2, 2]]);
      expect(() => loadTaskCases(dir)).toThrow(/has lines past the end of the file/);
      write([[10, 2, 2]]);
      expect(() => loadTaskCases(dir)).toThrow(
        /branch on line 10, in no covered or uncovered range/,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('loadTaskCases refuses an unknown key', () => {
    const first = allCases()[0];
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
