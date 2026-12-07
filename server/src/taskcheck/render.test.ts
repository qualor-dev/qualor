import { describe, expect, it } from 'vitest';
import { checkSectionLine, FORBIDDEN_ANYWHERE, outsideCodeSpans } from '../../test/markdown-check';
import { TASK_CHECK_FAILURE_REASONS } from '../db/schema';
import {
  notReadSentence,
  TASK_CHECK_HEADING,
  TASK_CHECK_MARKUP_LINES,
  TASK_CHECK_SECTION_MAX_BYTES,
  taskCheckSection,
  type TaskCheckSummaryState,
} from './render';
import type { RowStatus, StoredRow, StoredSources } from './stored';

type Done = Extract<TaskCheckSummaryState, { kind: 'done' }>;
type Skipped = Extract<TaskCheckSummaryState, { kind: 'skipped' }>;

const SHA = 'a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0';
const URL_OF_BRANCH = 'https://q.example/branches/b-1';
const LINK = '[Task check in Qualor →](https://q.example/branches/b-1)';

const sources = (over: Partial<StoredSources> = {}): StoredSources => ({
  subject: 'tasks',
  tasks: [
    {
      source: 'jira',
      key: 'PROJ-412',
      title: 'Export the report to CSV',
      url: 'https://jira.example/browse/PROJ-412',
      sha256: 'x',
      cut: false,
      edited: false,
    },
  ],
  notRead: [],
  problems: [],
  description: null,
  jira: true,
  ...over,
});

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
  endLine: startLine + 2,
  inChange: true,
  coverage: 'covered',
  uncovered: [],
  excerpt: null,
});

const item = (id: string, text: string): Done['requirements']['items'][number] => ({
  id,
  task: 'PROJ-412',
  text,
  quote: '',
});

/** The mockup's check: three tested, one done without a test, one not found. */
const mockup = (over: Partial<Done> = {}): Done => ({
  kind: 'done',
  latest: true,
  headSha: SHA,
  sources: sources(),
  requirements: {
    items: [
      item('r1', 'The report page has an Export button'),
      item('r2', 'The file is UTF-8 with a byte order mark'),
      item('r3', 'An empty report gives a file with only the header row'),
      item('r4', 'The file name has the report date'),
      item('r5', 'Export is limited to report owners'),
    ],
    more: false,
    dropped: 0,
    nextId: 6,
  },
  rows: [
    row('r1', 'tested', {
      code: [cite('src/report/report.page.ts', 41)],
      tests: [{ path: 'src/report/report.page.test.ts', name: 'shows the Export button', line: 9 }],
    }),
    row('r2', 'done_no_test', { code: [cite('src/export/csv-writer.ts', 18)] }),
    row('r3', 'not_found'),
    row('r4', 'tested', {
      code: [cite('src/export/name.ts', 7)],
      tests: [{ path: 'src/export/name.test.ts', name: 'names the file by date', line: 3 }],
    }),
    row('r5', 'tested', {
      code: [cite('src/export/guard.ts', 12)],
      tests: [{ path: 'src/export/guard.test.ts', name: 'refuses a viewer', line: 5 }],
    }),
  ],
  outside: [{ path: 'src/billing/invoice.ts', text: 'Changes the invoice rounding' }],
  coverageKnown: true,
  ...over,
});

const section = (
  state: TaskCheckSummaryState,
  provider: 'gitlab' | 'github' | 'azure' = 'github',
  maxBytes: number = TASK_CHECK_SECTION_MAX_BYTES,
  branchUrl: string | null = URL_OF_BRANCH,
): string[] => taskCheckSection(state, provider, branchUrl, maxBytes);

const NOTE_COVERED =
  'The statuses are an AI reading of the task and may be wrong. Qualor measured that each named test exists and that the lines are covered.';

describe('taskCheckSection', () => {
  it('the done section matches the mockup word for word', () => {
    const lines = section(mockup());
    expect(lines).toEqual([
      TASK_CHECK_HEADING,
      '',
      'Task: ` PROJ-412 ` Export the report to CSV\\',
      'Requirements: 3 tested · 1 done without a test · 1 not found',
      '',
      '**Open:**',
      '',
      '- **Done, no test** · The file is ` UTF-8 ` with a byte order mark · ` src/export/csv-writer.ts:18 `',
      '- **Not found** · An empty report gives a file with only the header row',
      '',
      '<details><summary>3 tested</summary>',
      '',
      '- The report page has an Export button · ` src/report/report.page.ts:41 ` · test ` shows the Export button `',
      '- The file name has the report date · ` src/export/name.ts:7 ` · test ` names the file by date `',
      '- Export is limited to report owners · ` src/export/guard.ts:12 ` · test ` refuses a viewer `',
      '',
      '</details>',
      '',
      'Outside the task: ` src/billing/invoice.ts `',
      '',
      `${NOTE_COVERED} · ${LINK}\\`,
      'Checked commit: ` a1b2c3d4e5f6 `',
    ]);
    for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
    expect(lines.join('\n')).not.toMatch(FORBIDDEN_ANYWHERE);
  });

  it('zero counts are left out and the open rows keep the requirement order', () => {
    const lines = section(
      mockup({
        rows: [row('r5', 'partly_done'), row('r3', 'not_found'), row('r1', 'cant_check')],
      }),
    );
    expect(lines[3]).toBe('Requirements: 1 partly done · 1 not found · 1 not checkable from code');
    const open = lines.filter((line) => line.startsWith('- **'));
    expect(open).toEqual([
      '- **Partly done** · Export is limited to report owners',
      '- **Not found** · An empty report gives a file with only the header row',
    ]);
    expect(lines.some((line) => line.startsWith('<details>'))).toBe(false);
  });

  it('checked against the description: the label and Statements', () => {
    const lines = section(
      mockup({ sources: sources({ subject: 'description', tasks: [], jira: false }) }),
      'gitlab',
    );
    expect(lines.slice(0, 5)).toEqual([
      TASK_CHECK_HEADING,
      '',
      "No task linked: checked against the merge request's description, the author's own words.\\",
      'Statements: 3 tested · 1 done without a test · 1 not found',
      '',
    ]);
    for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
  });

  it('several tasks, an edited task, a task not read and more than 20 requirements', () => {
    const lines = section(
      mockup({
        sources: sources({
          tasks: [
            ...sources().tasks,
            {
              source: 'github',
              key: '#12',
              title: 'Fix the header',
              url: 'https://github.com/o/r/issues/12',
              sha256: 'y',
              cut: false,
              edited: true,
            },
          ],
          notRead: [
            { source: 'github', key: 'other/repo#5', reason: 'outside_repository' },
            { source: 'jira', key: 'SEC-1', reason: 'restricted' },
          ],
        }),
        requirements: { ...mockup().requirements, more: true },
      }),
    );
    expect(lines.slice(0, 7)).toEqual([
      TASK_CHECK_HEADING,
      '',
      'Tasks: ` PROJ-412 ` Export the report to CSV · ` #12 ` Fix the header (edited since the previous check)\\',
      'Not read: ` other/repo#5 ` (outside this repository), ` SEC-1 ` (visible to fewer people)\\',
      'Requirements: 3 tested · 1 done without a test · 1 not found\\',
      'The task lists more requirements; Qualor checked the first 20.',
      '',
    ]);
    for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
  });

  it('names the reason of every task not read in its own words', () => {
    const reasons = {
      outside_repository: 'outside this repository',
      confidential: 'confidential',
      restricted: 'visible to fewer people',
      jira_not_allowed: 'not an allowed Jira project',
      no_jira_connection: 'no Jira connection',
      over_limit: 'over the limit of 3 tasks',
      no_permission: 'no access',
      not_found: 'not found',
      timeout: 'no answer in time',
      unavailable: 'could not be reached',
    } as const;
    for (const [reason, words] of Object.entries(reasons)) {
      const lines = section(
        mockup({
          sources: sources({
            notRead: [{ source: 'jira', key: 'K-1', reason: reason as keyof typeof reasons }],
          }),
        }),
      );
      expect(lines[3], reason).toBe(`Not read: \` K-1 \` (${words})\\`);
    }
  });

  it('counts the not-read tasks past the fifth', () => {
    const notRead = Array.from({ length: 8 }, (_, i) => ({
      source: 'github' as const,
      key: `#${i + 1}`,
      reason: 'no_permission' as const,
    }));
    const lines = section(mockup({ sources: sources({ notRead }) }));
    expect(lines[3]).toBe(
      'Not read: ` #1 ` (no access), ` #2 ` (no access), ` #3 ` (no access), ` #4 ` (no access), ` #5 ` (no access) and 3 more\\',
    );
  });

  it('without coverage data the note says the coverage is unknown', () => {
    const lines = section(mockup({ coverageKnown: false }));
    const note = lines.find((line) => line.startsWith('The statuses'));
    expect(note).toBe(
      `The statuses are an AI reading of the task and may be wrong. Qualor measured that each named test exists. No coverage report came with this analysis, so whether the tests run these lines is unknown. · ${LINK}\\`,
    );
    for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
  });

  it('leaves the link out without a branch URL, and the note and the commit stay', () => {
    const lines = section(mockup(), 'github', TASK_CHECK_SECTION_MAX_BYTES, null);
    expect(lines.slice(-2)).toEqual([`${NOTE_COVERED}\\`, 'Checked commit: ` a1b2c3d4e5f6 `']);
  });

  it('shows the commit with 12 characters, and nothing when there is none', () => {
    expect(section(mockup()).at(-1)).toBe('Checked commit: ` a1b2c3d4e5f6 `');
    expect(section(mockup({ headSha: '' })).at(-1)).toBe(`${NOTE_COVERED} · ${LINK}`);
  });

  const HINT_GITHUB = 'write “Closes #12” in the description';
  const SKIPS: [Skipped['reason'], 'gitlab' | 'azure', string][] = [
    ['draft', 'gitlab', 'This merge request is a draft. Task check runs when it is marked ready.'],
    [
      'budget_spent',
      'azure',
      'Today’s AI review budget is used up. Task check runs again with the next push.',
    ],
    [
      'no_snapshot',
      'gitlab',
      'No code came with this analysis for AI review, so Task check could not run. It runs again with the next push.',
    ],
    [
      'snapshot_rejected',
      'azure',
      'Qualor refused the code the scanner sent for AI review, so Task check could not run. It runs again with the next push.',
    ],
    [
      'nothing_to_check',
      'gitlab',
      `No task is linked to this merge request, and it has no description. To link a task, ${HINT_GITHUB} or put the Jira key in the branch name.`,
    ],
    [
      'task_names_nothing',
      'azure',
      'The task ` PROJ-412 ` names nothing Qualor can check in code.',
    ],
  ];

  describe('every state has its one line', () => {
    it('pending', () => {
      for (const provider of ['gitlab', 'azure'] as const) {
        expect(section({ kind: 'pending' }, provider)).toEqual([
          TASK_CHECK_HEADING,
          '',
          'Task check is reading the task and the change. This comment is updated when it is done.',
        ]);
      }
    });

    it.each(SKIPS)('skipped: %s (%s)', (reason, provider, sentence) => {
      const lines = section(
        { kind: 'skipped', reason, detail: null, sources: sources() },
        provider,
      );
      expect(lines).toEqual([TASK_CHECK_HEADING, '', sentence]);
      for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
    });

    it('nothing_to_check on Azure DevOps has its hint, and no Jira words without Jira', () => {
      const lines = section(
        {
          kind: 'skipped',
          reason: 'nothing_to_check',
          detail: null,
          sources: sources({ jira: false, tasks: [] }),
        },
        'azure',
      );
      expect(lines[2]).toBe(
        'No task is linked to this pull request, and it has no description. To link a task, link a work item to the pull request.',
      );
    });

    it('budget_spent with share_too_small says what to raise', () => {
      const lines = section({
        kind: 'skipped',
        reason: 'budget_spent',
        detail: 'share_too_small',
        sources: null,
      });
      expect(lines).toEqual([
        TASK_CHECK_HEADING,
        '',
        'Tokens per review is below 20 480, so Task check’s share is less than one answer of the model. An organisation admin can raise it in Settings → AI.',
      ]);
      for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
    });

    it('task_not_read gives the sentence of the first entry and the link', () => {
      const lines = section({
        kind: 'skipped',
        reason: 'task_not_read',
        detail: 'no_permission',
        sources: sources({ notRead: [{ source: 'jira', key: 'PROJ-9', reason: 'no_permission' }] }),
      });
      expect(lines).toEqual([
        TASK_CHECK_HEADING,
        '',
        `Task check could not read the task: Jira does not show \` PROJ-9 \` to the account Qualor uses. Give that account access to the Jira project, then push again or press Check again. · ${LINK}`,
      ]);
      for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
    });

    const WHY: Record<(typeof TASK_CHECK_FAILURE_REASONS)[number], string> = {
      provider_error: 'the AI provider did not answer',
      bad_answer: 'the AI’s answer could not be read',
      time_limit: 'it ran out of time',
      masking_failed: 'secrets in the task could not be masked in time',
      no_connection: 'the project has no connection to its repository host',
      merge_request_unreadable: 'Qualor could not read the REQUEST',
      internal: 'an internal error stopped it',
    };
    const FAILURES = TASK_CHECK_FAILURE_REASONS.flatMap((reason) =>
      (['gitlab', 'azure'] as const).map((provider) => [reason, provider] as const),
    );
    it.each(FAILURES)('failed: %s (%s)', (reason, provider) => {
      const request = provider === 'gitlab' ? 'merge request' : 'pull request';
      const lines = section({ kind: 'failed', reason }, provider);
      expect(lines).toEqual([
        TASK_CHECK_HEADING,
        '',
        `Task check did not finish: ${WHY[reason].replace('REQUEST', request)}. It runs again with the next push. · ${LINK}`,
      ]);
      for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
    });

    it('the link is left out of a failure without a branch URL', () => {
      expect(section({ kind: 'failed', reason: 'internal' }, 'github', 3072, null)[2]).toBe(
        'Task check did not finish: an internal error stopped it. It runs again with the next push.',
      );
    });
  });

  it('task and model text in the section stay inert', () => {
    const evil = '[x](http://e) <img src=x> @team /merge ‮​ `tick` ![a](b) #12 !3 www.evil.com';
    const lines = section(
      mockup({
        sources: sources({
          tasks: [
            {
              source: 'github',
              key: '#12',
              title: evil,
              url: 'https://github.com/o/r/issues/12',
              sha256: 'z',
              cut: false,
              edited: false,
            },
          ],
        }),
        requirements: {
          ...mockup().requirements,
          items: [item('r1', evil), item('r2', evil), item('r3', `/merge ${evil}`)],
        },
        outside: [{ path: '[x](http://e)/@team‮.ts', text: evil }],
      }),
    );
    expect(lines.length).toBeGreaterThan(8);
    for (const line of lines) {
      expect(checkSectionLine(line), line).toBe(true);
      expect(line.trimStart().startsWith('/')).toBe(false);
    }
    const text = lines.join('\n');
    expect(text).not.toMatch(FORBIDDEN_ANYWHERE);
    // Outside code spans, and without Qualor's own link and the tags of the tested list, none of
    // the characters that mean something to a provider is left.
    const rest = lines
      .filter(
        (line) =>
          !line.startsWith('<details>') && line !== '</details>' && line !== TASK_CHECK_HEADING,
      )
      .map((line) => outsideCodeSpans(line.replace(LINK, '')))
      .join('\n');
    expect(rest).not.toMatch(/[[\]<>@/!#]|http/);
  });

  it('does not show a stored reason or an outside text', () => {
    const lines = section(
      mockup({
        rows: [row('r3', 'not_found', { reason: 'SECRET-REASON' })],
        outside: [{ path: 'a.ts', text: 'SECRET-OUTSIDE' }],
      }),
    ).join('\n');
    expect(lines).not.toContain('SECRET');
  });

  describe('over 3 KiB', () => {
    const wide = (): Done => {
      const ids = Array.from({ length: 20 }, (_, i) => `r${i + 1}`);
      const text = (i: number): string => `Requirement number ${i} ${'word '.repeat(30)}`;
      return mockup({
        requirements: {
          items: ids.map((id, i) => item(id, text(i))),
          more: false,
          dropped: 0,
          nextId: 21,
        },
        rows: ids.map((id, i) =>
          i < 8
            ? row(id, 'tested', {
                code: [cite(`src/a/file-${i}.ts`, i + 1)],
                tests: [{ path: 't.ts', name: `test number ${i}`, line: 1 }],
              })
            : row(id, 'not_found'),
        ),
        outside: [{ path: 'src/billing/invoice.ts', text: 'x' }],
      });
    };
    const text = (lines: string[]): string => lines.join('\n');
    const size = (lines: string[]): number => Buffer.byteLength(lines.join('\n'), 'utf8');

    it('the tested list goes first, then Outside the task, then open rows down to the counts and the link', () => {
      const whole = section(wide(), 'github', 100_000);
      const wholeSize = size(whole);
      const openLines = (lines: string[]): number =>
        lines.filter((line) => line.startsWith('- **')).length;
      const testedLines = (lines: string[]): number =>
        lines.filter((line) => /^- .* · test `/.test(line)).length;
      expect(openLines(whole)).toBe(12);
      expect(testedLines(whole)).toBe(8);

      // Step by step, the section loses the same things in the same order.
      let last = whole;
      const steps: string[] = [];
      for (let max = wholeSize - 1; max >= 200; max -= 7) {
        const lines = section(wide(), 'github', max);
        if (lines.length === 0) break;
        expect(size(lines), `at ${max}`).toBeLessThanOrEqual(max);
        // What a smaller room shows is never more than a larger room showed.
        expect(openLines(lines)).toBeLessThanOrEqual(openLines(last));
        expect(testedLines(lines)).toBeLessThanOrEqual(testedLines(last));
        const stage = `${openLines(lines) < 12 ? 'open' : testedLines(lines) < 8 ? 'tested' : 'whole'}`;
        // An open row goes only after the tested list and Outside the task are gone.
        if (stage === 'open') {
          expect(testedLines(lines)).toBe(0);
          expect(text(lines)).not.toContain('<details>');
          expect(text(lines)).not.toContain('Outside the task');
        }
        if (stage === 'tested' && !text(lines).includes('Outside the task')) {
          expect(text(lines)).not.toContain('<details>');
        }
        if (steps.at(-1) !== stage) steps.push(stage);
        last = lines;
      }
      expect(steps).toEqual(['tested', 'open']);
    });

    it('drops the tested lines from the end, then the whole details', () => {
      const whole = section(wide(), 'github', 100_000);
      const withoutLast = section(wide(), 'github', size(whole) - 1);
      const details = withoutLast.filter((line) => /^- .* · test `/.test(line));
      expect(details).toHaveLength(7);
      expect(details.at(-1)).toContain('test number 6');
      expect(text(withoutLast)).toContain('<summary>8 tested</summary>');
    });

    it('lists the dropped open rows in a line of their own', () => {
      const lines = section(wide(), 'github', 1500);
      const listed = lines.filter((line) => line.startsWith('- **')).length;
      expect(listed).toBeGreaterThan(0);
      expect(listed).toBeLessThan(12);
      expect(lines).toContain(`…and ${12 - listed} more open in Qualor`);
      expect(lines.at(-1)).toBe('Checked commit: ` a1b2c3d4e5f6 `');
      expect(lines.at(-2)).toContain(LINK);
      for (const line of lines) expect(checkSectionLine(line), line).toBe(true);
    });

    it('never drops below the heading, the task, the counts, the note with its link and the commit', () => {
      // The least room in which the section shows anything at all.
      let room = 2000;
      while (section(wide(), 'github', room - 1).length > 0) room -= 1;
      const smallest = section(wide(), 'github', room);
      expect(smallest).toEqual([
        TASK_CHECK_HEADING,
        '',
        'Task: ` PROJ-412 ` Export the report to CSV\\',
        'Requirements: 8 tested · 12 not found',
        '',
        '…and 12 more open in Qualor',
        '',
        `${NOTE_COVERED} · ${LINK}\\`,
        'Checked commit: ` a1b2c3d4e5f6 `',
      ]);
      expect(section(wide(), 'github', size(smallest) - 1)).toEqual([]);
    });
  });
});

describe('notReadSentence follows the first not-read entry, then the first problem', () => {
  const named = (
    notRead: StoredSources['notRead'],
    problems: StoredSources['problems'] = [],
  ): StoredSources => sources({ tasks: [], notRead, problems });

  it('Jira no_permission gives the mockup sentence', () => {
    expect(
      notReadSentence(
        named([{ source: 'jira', key: 'PROJ-9', reason: 'no_permission' }]),
        'github',
      ),
    ).toBe(
      'Jira does not show ` PROJ-9 ` to the account Qualor uses. Give that account access to the Jira project, then push again or press Check again.',
    );
  });

  it('a task of another source with no_permission names its source', () => {
    expect(
      notReadSentence(named([{ source: 'gitlab', key: '#3', reason: 'no_permission' }]), 'gitlab'),
    ).toBe(
      'GitLab does not show ` #3 ` to the account Qualor uses. Give that account access, then push again or press Check again.',
    );
  });

  it('a GitHub problem gives the App sentence', () => {
    expect(
      notReadSentence(named([], [{ source: 'github', reason: 'no_permission' }]), 'github'),
    ).toBe(
      'The GitHub App cannot read issues. Give it the Issues: read-only permission, then press Check again.',
    );
  });

  it('a problem of another source asks for the connection’s permissions', () => {
    expect(
      notReadSentence(named([], [{ source: 'azure', reason: 'no_permission' }]), 'azure'),
    ).toBe(
      'Azure DevOps does not let Qualor read the linked tasks. Check the connection’s permissions, then press Check again.',
    );
  });

  it('the first entry decides, not the problems', () => {
    expect(
      notReadSentence(
        named(
          [{ source: 'github', key: '#5', reason: 'confidential' }],
          [{ source: 'github', reason: 'no_permission' }],
        ),
        'github',
      ),
    ).toBe('` #5 ` is confidential, so Task check does not read it.');
  });

  it('skips an unsupported problem for the next one', () => {
    expect(
      notReadSentence(
        named(
          [],
          [
            { source: 'github', reason: 'unsupported' },
            { source: 'github', reason: 'timeout' },
          ],
        ),
        'github',
      ),
    ).toBe('GitHub did not answer in time. Press Check again.');
    expect(
      notReadSentence(named([], [{ source: 'github', reason: 'unsupported' }]), 'github'),
    ).toBe('');
  });

  it.each([
    [
      'outside_repository',
      'github',
      '` K-1 ` belongs to another repository, so Task check does not read it.',
    ],
    ['confidential', 'github', '` K-1 ` is confidential, so Task check does not read it.'],
    [
      'restricted',
      'gitlab',
      '` K-1 ` is visible to fewer people than this merge request, so Task check does not read it.',
    ],
    [
      'restricted',
      'azure',
      '` K-1 ` is visible to fewer people than this pull request, so Task check does not read it.',
    ],
    [
      'over_limit',
      'github',
      '` K-1 ` is over the limit of 3 tasks, so Task check does not read it.',
    ],
    [
      'jira_not_allowed',
      'github',
      '` K-1 ` is in a Jira project Task check may not read. An organisation admin can add the project in Settings → AI.',
    ],
    [
      'no_jira_connection',
      'gitlab',
      'This merge request names a Jira key, but the organisation has no Jira connection.',
    ],
    ['not_found', 'github', 'Jira has no task ` K-1 `. Correct the key, then push again.'],
    ['timeout', 'github', 'Jira did not answer in time. Press Check again.'],
    ['unavailable', 'github', 'Qualor could not reach Jira. Press Check again.'],
  ] as const)('%s (%s)', (reason, provider, sentence) => {
    expect(notReadSentence(named([{ source: 'jira', key: 'K-1', reason }]), provider)).toBe(
      sentence,
    );
  });

  it('a problem of no Jira connection', () => {
    expect(
      notReadSentence(named([], [{ source: 'jira', reason: 'no_jira_connection' }]), 'azure'),
    ).toBe('This pull request names a Jira key, but the organisation has no Jira connection.');
  });
});

describe('TASK_CHECK_MARKUP_LINES', () => {
  it('holds the heading, the label of the open list and the closing tag', () => {
    expect(TASK_CHECK_MARKUP_LINES).toEqual(['#### Task check', '**Open:**', '</details>']);
  });
});
