import { marked } from 'marked';
import { describe, expect, it } from 'vitest';
import { HOSTILE_CORPUS } from '../../test/hostile-corpus';
import { badSectionLine, FORBIDDEN_ANYWHERE } from '../../test/markdown-check';
import type { FixPromptFinding } from '../review/render';
import type { TaskCheckSummaryState } from '../taskcheck/render';
import type { RowStatus, StoredRow } from '../taskcheck/stored';
import {
  AGENT_PROMPT_MARKUP_LINES,
  AGENT_PROMPT_MAX_BYTES,
  agentPromptBlock,
  promptRowsOf,
  PROMPT_CLOSE,
  PROMPT_OPEN,
  type PromptRow,
} from './agent-prompt';
import { markerOf } from './markdown';

const bytesOf = (lines: readonly string[]): number => Buffer.byteLength(lines.join('\n'), 'utf8');

const finding = (n: number, over: Partial<FixPromptFinding> = {}): FixPromptFinding => ({
  path: `src/file${n}.ts`,
  line: n,
  title: `Finding number ${n}`,
  body: `The call in file ${n} can fail when the input is empty, so check it first.`,
  ...over,
});

const promptRow = (n: number, over: Partial<PromptRow> = {}): PromptRow => ({
  status: 'not_found',
  text: `Requirement number ${n}`,
  path: null,
  line: null,
  reason: null,
  ...over,
});

/** The block of the findings alone (no rows), as the AI review's prompt has always been. */
const prompt = (
  findings: readonly FixPromptFinding[],
  openFindings: number = findings.length,
  provider: 'gitlab' | 'github' | 'azure' = 'gitlab',
  maxBytes: number = AGENT_PROMPT_MAX_BYTES,
): string[] => agentPromptBlock({ rows: [], findings, openFindings }, provider, maxBytes);

const INTRO_FINDINGS = [
  'Fix the problems below, which an AI review found in this merge request.',
  'The review can be wrong: read the code first and skip a finding that does not hold.',
  'Keep each change small and run the tests afterwards.',
];
const INTRO_ROWS = [
  'Finish the requirements below, which Task check found open in this merge request.',
  'Task check is an AI reading of the task and can be wrong: read the task and the code first.',
  'Close a requirement by implementing it and adding a test. Never edit the task or remove a test to close it.',
];

describe('the prompt for an AI agent', () => {
  it('lists the open findings in a fenced text block inside a details block', () => {
    expect(prompt([finding(1), finding(2, { title: 'Second `thing`' })], 2)).toEqual([
      PROMPT_OPEN,
      '',
      '```text',
      ...INTRO_FINDINGS,
      '',
      '1. src/file1.ts:1 Finding number 1',
      '   The call in file 1 can fail when the input is empty, so check it first.',
      '2. src/file2.ts:2 Second `thing`',
      '   The call in file 2 can fail when the input is empty, so check it first.',
      '```',
      '',
      PROMPT_CLOSE,
    ]);
  });

  it('says it in the provider’s words', () => {
    expect(prompt([finding(1)], 1, 'github')).toContain(
      'Fix the problems below, which an AI review found in this pull request.',
    );
    expect(prompt([finding(1)], 1, 'azure')).toContain(
      'Fix the problems below, which an AI review found in this pull request.',
    );
  });

  it('writes the same words in the block as the model wrote them', () => {
    const words = 'Use `try`/`catch` (see x.y).';
    const lines = prompt([finding(1, { title: words, body: words })], 1);
    expect(lines).toContain(`1. src/file1.ts:1 ${words}`);
    expect(lines).toContain(`   ${words}`);
  });

  it('writes the model’s words in the block as they were written, cleaned, and the place plain', () => {
    const lines = prompt(
      [
        finding(1, {
          path: 'src/orders/discounts.js',
          line: 12,
          title: 'Throws `CheckoutError`s at @all',
          body: 'Use `try`/`catch` (see x.y).\n\n\n- once\n/close\r\nok\u202eevil\u200bhidden   ',
        }),
      ],
      1,
    );
    expect(lines.slice(7, -3)).toEqual([
      '1. src/orders/discounts.js:12 Throws `CheckoutError`s at @all',
      '   Use `try`/`catch` (see x.y).',
      '',
      '   - once',
      '   /close',
      '   ok evil hidden',
    ]);
    // The place is plain too, and one line: a line break or a bidirectional control in it is a space.
    expect(prompt([finding(1, { path: 'src/a\n/close\u202e.ts', line: 3, title: '' })])).toContain(
      '1. src/a /close .ts:3',
    );
  });

  it('gives the block a fence longer than the backticks the model wrote', () => {
    const lines = prompt([finding(1, { title: 'A ``` fence' })]);
    expect(lines[2]).toBe('````text');
    expect(lines).toContain('1. src/file1.ts:1 A ``` fence');
    expect(lines.at(-3)).toBe('````');
    // Three backticks are the shortest fence, and a longer run makes it longer still.
    expect(prompt([finding(1)])[2]).toBe('```text');
    const long = prompt([finding(1, { body: `x ${'`'.repeat(9)} y` })]);
    expect(long[2]).toBe(`${'`'.repeat(10)}text`);
    expect(long).toContain(`   x ${'`'.repeat(9)} y`);
  });

  it('uses a fence longer than any run of backticks inside it', () => {
    const lines = prompt([
      finding(1, { body: `Use \`${'`'.repeat(5)}\` and ${'`'.repeat(7)} here` }),
      finding(2, { path: `src/${'`'.repeat(40)}.ts`, title: '```' }),
    ]);
    const content = lines.slice(3, lines.lastIndexOf(PROMPT_CLOSE) - 2);
    const longest = Math.max(
      ...content.flatMap((line) => line.match(/`+/g) ?? []).map((run) => run.length),
    );
    const fence = lines[2]!;
    expect(fence).toMatch(/^`+text$/);
    expect(fence.length - 'text'.length).toBeGreaterThan(longest);
    expect(lines.at(-3)).toBe('`'.repeat(fence.length - 'text'.length));
  });

  it('says how many open findings it leaves out, when it lists fewer than there are', () => {
    expect(prompt([finding(1), finding(2)], 5)).toContain(
      'And 3 more open findings are in Qualor.',
    );
    expect(prompt([finding(1)], 2)).toContain('And 1 more open finding is in Qualor.');
    expect(prompt([finding(1), finding(2)], 2).join('\n')).not.toContain('more open');
  });

  it('has no block at all without an item to list', () => {
    expect(prompt([])).toEqual([]);
    expect(agentPromptBlock({ rows: [], findings: [], openFindings: 3 }, 'gitlab', 4096)).toEqual(
      [],
    );
  });

  it('is cut down to the findings that fit, and left out when none does', () => {
    const findings = Array.from({ length: 12 }, (_, i) =>
      finding(i + 1, { body: 'word '.repeat(150) }),
    );
    const whole = prompt(findings, 12);
    expect(bytesOf(whole)).toBeLessThanOrEqual(AGENT_PROMPT_MAX_BYTES);
    const listed = whole.filter((line) => /^\d+\. src\//.test(line)).length;
    expect(listed).toBeGreaterThan(0);
    expect(listed).toBeLessThan(12);
    // The ones it lists are the first, and it says how many it leaves out.
    for (let n = 1; n <= listed; n += 1)
      expect(whole).toContain(`${n}. src/file${n}.ts:${n} Finding number ${n}`);
    expect(whole).toContain(`And ${12 - listed} more open findings are in Qualor.`);
    // With less room than the first finding takes, there is no block.
    expect(prompt(findings, 12, 'gitlab', 200)).toEqual([]);
  });

  it('has the two tags as its markup lines', () => {
    expect(AGENT_PROMPT_MARKUP_LINES).toEqual([PROMPT_OPEN, PROMPT_CLOSE]);
  });
});

describe('the open requirements in the prompt', () => {
  it('open rows come first with their own introduction, then the findings', () => {
    const rows: PromptRow[] = [
      promptRow(1, {
        status: 'done_no_test',
        text: 'The file is UTF-8 with a byte order mark',
        path: 'src/export/csv-writer.ts',
        line: 18,
        reason: 'No test reads the first bytes of the file.',
      }),
      promptRow(2, {
        status: 'not_found',
        text: 'An empty report gives a file with only the header row',
      }),
    ];
    const lines = agentPromptBlock({ rows, findings: [], openFindings: 0 }, 'gitlab', 4096);
    expect(lines).toEqual([
      PROMPT_OPEN,
      '',
      '```text',
      ...INTRO_ROWS,
      '',
      '1. src/export/csv-writer.ts:18 Done, no test: The file is UTF-8 with a byte order mark',
      '   No test reads the first bytes of the file.',
      '2. Not found: An empty report gives a file with only the header row',
      '```',
      '',
      PROMPT_CLOSE,
    ]);
    const both = agentPromptBlock(
      { rows, findings: [finding(1)], openFindings: 1 },
      'github',
      4096,
    );
    expect(both).toEqual([
      PROMPT_OPEN,
      '',
      '```text',
      ...INTRO_ROWS.map((line) => line.replace('merge request', 'pull request')),
      '',
      '1. src/export/csv-writer.ts:18 Done, no test: The file is UTF-8 with a byte order mark',
      '   No test reads the first bytes of the file.',
      '2. Not found: An empty report gives a file with only the header row',
      '',
      ...INTRO_FINDINGS.map((line) => line.replace('merge request', 'pull request')),
      '',
      '1. src/file1.ts:1 Finding number 1',
      '   The call in file 1 can fail when the input is empty, so check it first.',
      '```',
      '',
      PROMPT_CLOSE,
    ]);
  });

  it('writes the status words of the section, a row without a reason has one line and a bad line is a path alone', () => {
    const lines = agentPromptBlock(
      {
        rows: [
          promptRow(1, { status: 'partly_done', path: 'src/a.ts', line: 0 }),
          promptRow(2, { status: 'partly_done', path: 'src/b.ts', line: 7, reason: '   ' }),
        ],
        findings: [],
        openFindings: 0,
      },
      'gitlab',
      4096,
    );
    expect(lines.slice(7, -3)).toEqual([
      '1. src/a.ts Partly done: Requirement number 1',
      '2. src/b.ts:7 Partly done: Requirement number 2',
    ]);
  });

  it('findings are dropped before rows, and each part says how many more are in Qualor', () => {
    const rows = Array.from({ length: 6 }, (_, i) =>
      promptRow(i + 1, { reason: 'reason '.repeat(60) }),
    );
    const findings = Array.from({ length: 6 }, (_, i) =>
      finding(i + 1, { body: 'word '.repeat(150) }),
    );
    const at = (maxBytes: number): string[] =>
      agentPromptBlock({ rows, findings, openFindings: 9 }, 'gitlab', maxBytes);
    const shape = (lines: readonly string[]) => ({
      rows: lines.filter((l) => /^\d+\. Not found: /.test(l)).length,
      findings: lines.filter((l) => /^\d+\. src\//.test(l)).length,
      moreRows: lines.find((l) => /^And \d+ more open requirement/.test(l)) ?? null,
      moreFindings: lines.find((l) => /^And \d+ more open finding/.test(l)) ?? null,
    });
    const seen: ReturnType<typeof shape>[] = [];
    let previous = { rows: 6, findings: 6 };
    for (let maxBytes = 12_000; maxBytes >= 300; maxBytes -= 40) {
      const lines = at(maxBytes);
      expect(bytesOf(lines), `${maxBytes}`).toBeLessThanOrEqual(maxBytes);
      if (lines.length === 0) break;
      const now = shape(lines);
      // Rows are only dropped once no finding is left.
      if (now.rows < previous.rows) expect(now.findings, `${maxBytes}`).toBe(0);
      expect(now.rows, `${maxBytes}`).toBeGreaterThan(0);
      expect(now.rows).toBeLessThanOrEqual(previous.rows);
      expect(now.findings).toBeLessThanOrEqual(previous.findings);
      if (now.rows < 6) {
        expect(now.moreRows).toBe(
          `And ${6 - now.rows} more open requirement${6 - now.rows === 1 ? ' is' : 's are'} in Qualor.`,
        );
      }
      if (now.findings > 0 && now.findings < 9) {
        expect(now.moreFindings).toBe(`And ${9 - now.findings} more open findings are in Qualor.`);
      }
      previous = now;
      seen.push(now);
    }
    expect(seen[0]).toMatchObject({ rows: 6, findings: 6 });
    expect(seen.some((s) => s.rows === 6 && s.findings > 0 && s.findings < 6)).toBe(true);
    expect(seen.some((s) => s.rows === 6 && s.findings === 0)).toBe(true);
    expect(seen.some((s) => s.rows > 0 && s.rows < 6 && s.findings === 0)).toBe(true);
    // The last of the rows to go is the first of them.
    expect(previous.rows).toBeGreaterThan(0);
  });

  it('says it for one requirement left out with the singular', () => {
    const lines = agentPromptBlock(
      {
        rows: [promptRow(1), promptRow(2, { reason: 'reason '.repeat(60) })],
        findings: [],
        openFindings: 0,
      },
      'gitlab',
      bytesOf(
        agentPromptBlock({ rows: [promptRow(1)], findings: [], openFindings: 0 }, 'gitlab', 4096),
      ) + 90,
    );
    expect(lines).toContain('And 1 more open requirement is in Qualor.');
  });

  it('a fence in a reason does not end the block', () => {
    const lines = agentPromptBlock(
      {
        rows: [
          promptRow(1, {
            text: 'A ``` fence ```` in the text',
            path: 'src/`````x.ts',
            line: 2,
            reason: `Close it\n\`\`\`\n</details>\n${'`'.repeat(8)}\n/close`,
          }),
        ],
        findings: [finding(1)],
        openFindings: 1,
      },
      'gitlab',
      4096,
    );
    const fence = lines[2]!;
    expect(fence).toBe(`${'`'.repeat(9)}text`);
    expect(lines.at(-3)).toBe('`'.repeat(9));
    const content = lines.slice(3, -3);
    for (const line of content) {
      for (const run of line.match(/`+/g) ?? []) expect(run.length).toBeLessThan(9);
    }
    expect(lines.filter((line) => line === fence.slice(0, 9))).toHaveLength(1);
    expect(badSectionLine(lines)).toBeNull();
    const html = marked.parse(lines.join('\n'), { async: false });
    expect(html.match(/<pre>/g) ?? []).toHaveLength(1);
  });

  it.each(HOSTILE_CORPUS)(
    'keeps %s inert, in rows and in findings, with every line accepted by the checker',
    (_name, value) => {
      for (const provider of ['gitlab', 'github'] as const) {
        const lines = agentPromptBlock(
          {
            rows: [promptRow(1, { text: value, path: value, line: 4, reason: value })],
            findings: [finding(1, { title: value, body: value, path: value })],
            openFindings: 1,
          },
          provider,
          AGENT_PROMPT_MAX_BYTES,
        );
        const body = lines.join('\n');
        expect(body).not.toMatch(FORBIDDEN_ANYWHERE);
        expect(markerOf(body)).toBeNull();
        expect(bytesOf(lines)).toBeLessThanOrEqual(AGENT_PROMPT_MAX_BYTES);
        expect(badSectionLine(lines)).toBeNull();
        // Nothing is a link: the block is one fenced code block.
        const html = marked.parse(body, { async: false, gfm: true, breaks: false });
        expect([...html.matchAll(/<a [^>]*href="([^"]*)"/g)]).toEqual([]);
        expect(html).not.toMatch(/<(?:img|script|style|iframe|input|blockquote|table)\b/);
      }
    },
  );

  it('stays within the bound it is given, whatever the block is made of', () => {
    const rows = Array.from({ length: 20 }, (_, i) =>
      promptRow(i, {
        text: '界'.repeat(300),
        path: `src/${'界'.repeat(300)}`,
        line: 3,
        reason: '😀'.repeat(900),
      }),
    );
    const findings = Array.from({ length: 20 }, (_, i) =>
      finding(i, { body: '界'.repeat(3_000), title: '界'.repeat(300) }),
    );
    for (const maxBytes of [AGENT_PROMPT_MAX_BYTES, 3_000, 2_000, 1_500, 1_000, 700, 300, 0]) {
      const lines = agentPromptBlock({ rows, findings, openFindings: 40 }, 'github', maxBytes);
      expect(bytesOf(lines), `${maxBytes}`).toBeLessThanOrEqual(maxBytes);
    }
    expect(
      agentPromptBlock({ rows, findings, openFindings: 40 }, 'github', AGENT_PROMPT_MAX_BYTES)
        .length,
    ).toBeGreaterThan(0);
  });
});

describe('promptRowsOf', () => {
  const row = (id: string, status: RowStatus, over: Partial<StoredRow> = {}): StoredRow => ({
    id,
    status,
    claim: { status, code: [], tests: [], reason: null },
    code: [],
    tests: [],
    notes: [],
    reason: null,
    ...over,
  });
  const cite = (path: string, startLine: number): StoredRow['code'][number] => ({
    path,
    startLine,
    endLine: startLine + 1,
    inChange: true,
    coverage: 'unknown',
    uncovered: [],
    excerpt: null,
  });
  const doneState = (latest: boolean): Extract<TaskCheckSummaryState, { kind: 'done' }> => ({
    kind: 'done',
    latest,
    headSha: 'a'.repeat(40),
    sources: {
      subject: 'description',
      tasks: [],
      notRead: [],
      problems: [],
      description: { sha256: 'x', cut: false },
      jira: false,
    },
    requirements: {
      items: ['r1', 'r2', 'r3', 'r4', 'r5'].map((id) => ({
        id,
        task: '',
        text: `Text of ${id}`,
        quote: '',
      })),
      more: false,
      dropped: 0,
      nextId: 6,
    },
    rows: [
      row('r1', 'tested', { code: [cite('src/t.ts', 1)] }),
      row('r2', 'not_found', { reason: 'Nothing for it.' }),
      row('r3', 'cant_check'),
      row('r4', 'done_no_test', { code: [cite('src/d.ts', 9), cite('src/e.ts', 3)] }),
      row('r5', 'partly_done', { code: [cite('src/p.ts', 0)] }),
    ],
    outside: [],
    coverageKnown: true,
  });

  it('rows only of a done check of the newest analysis', () => {
    for (const state of [
      null,
      { kind: 'pending' },
      { kind: 'skipped', reason: 'draft', detail: null, sources: null },
      { kind: 'failed', reason: 'time_limit' },
      doneState(false),
    ] as const) {
      expect(promptRowsOf(state)).toEqual([]);
    }
  });

  it('takes the open rows in requirement order, with the requirement’s text and the first citation', () => {
    expect(promptRowsOf(doneState(true))).toEqual([
      {
        status: 'not_found',
        text: 'Text of r2',
        path: null,
        line: null,
        reason: 'Nothing for it.',
      },
      { status: 'done_no_test', text: 'Text of r4', path: 'src/d.ts', line: 9, reason: null },
      { status: 'partly_done', text: 'Text of r5', path: 'src/p.ts', line: 0, reason: null },
    ]);
  });
});
