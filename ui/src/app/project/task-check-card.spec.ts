import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { TaskCheckResult } from '../api/types';
import {
  FakeServer,
  FakeTaskCheck,
  me,
  provideFakeServer,
  settle,
  taskCheckResult,
} from '../../testing/fake-server';
import { SessionStore } from '../auth/session';
import {
  TASK_CHECK_MAX_POLLS,
  TASK_CHECK_POLL_FAILURES,
  TASK_CHECK_POLL_INTERVAL,
  TaskCheckCard,
} from './task-check-card';

const PROJECT = 'p1';
const BRANCH = 'b-mr';
const ANALYSIS = 'a-mr';

type Row = TaskCheckResult['rows'][number];
type Code = Row['code'][number];

/** Every button of the card whose words are "Check again" (the Details toggles are not). */
const checkAgainButtons = (root: HTMLElement) =>
  [...root.querySelectorAll('button')].filter((b) => text(b) === 'Check again');

const text = (el: Element | null | undefined) => el?.textContent?.replace(/\s+/g, ' ').trim() ?? '';

function code(over: Partial<Code>): Code {
  return {
    path: 'src/report/report.page.ts',
    startLine: 41,
    endLine: 41,
    inChange: true,
    coverage: 'covered',
    uncovered: [],
    excerpt: null,
    ...over,
  };
}

function row(over: Partial<Row> & Pick<Row, 'id' | 'status' | 'text'>): Row {
  return {
    quote: '',
    code: [],
    tests: [],
    measured: { testFound: null, coverage: null },
    notes: [],
    reason: null,
    ...over,
  };
}

/** The mockup's five rows: three tested, one done without a test, one not found. */
function mockupRows(): Row[] {
  const tested = (
    id: string,
    requirement: string,
    path: string,
    line: number,
    test: Row['tests'],
  ) =>
    row({
      id,
      status: 'tested',
      text: requirement,
      code: [code({ path, startLine: line, endLine: line })],
      tests: test,
      measured: { testFound: true, coverage: 'covered' },
    });
  return [
    tested('r1', 'The report page has an Export button', 'src/report/report.page.ts', 41, [
      { path: 'src/report/report.page.spec.ts', name: 'shows the Export button', line: 12 },
    ]),
    row({
      id: 'r2',
      status: 'done_no_test',
      text: 'The file is UTF-8 with a byte order mark',
      quote: 'The file must open in Excel without broken characters: UTF-8 with a byte order mark.',
      code: [
        code({
          path: 'src/export/csv-writer.ts',
          startLine: 18,
          endLine: 20,
          coverage: 'uncovered',
          uncovered: [[18, 20]],
          excerpt: {
            startLine: 16,
            lines: [
              "  out.write(header(report) + '\\r\\n');",
              '',
              'function writeMark(out: Writable): void {',
              "  out.write('\\uFEFF');",
              '}',
            ],
          },
        }),
      ],
      measured: { testFound: null, coverage: 'uncovered' },
      reason: 'The writer puts the mark first, but no test reads the first bytes of the file.',
    }),
    row({
      id: 'r3',
      status: 'not_found',
      text: 'An empty report gives a file with only the header row',
    }),
    tested('r4', 'Dates follow the user’s locale', 'src/export/csv-writer.ts', 52, [
      {
        path: 'src/export/csv-writer.spec.ts',
        name: "formats dates in the user's locale",
        line: 30,
      },
    ]),
    tested('r5', 'A report of 100,000 rows exports', 'src/export/csv-writer.ts', 70, [
      { path: 'src/export/csv-writer.spec.ts', name: 'exports a large report', line: 44 },
    ]),
  ];
}

function done(over: Partial<TaskCheckResult> = {}): TaskCheckResult {
  return taskCheckResult({
    provider: 'github',
    tasks: [
      {
        source: 'jira',
        key: 'PROJ-412',
        title: 'Export the report to CSV',
        url: 'https://acme.atlassian.net/browse/PROJ-412',
        edited: false,
        cut: false,
      },
    ],
    rows: mockupRows(),
    outside: [{ path: 'src/billing/invoice.ts', text: 'Also changed the invoice total' }],
    counts: { requirements: 5, tested: 3, doneNoTest: 1, partlyDone: 0, notFound: 1, cantCheck: 0 },
    ...over,
  });
}

describe('TaskCheckCard', () => {
  let server: FakeServer;
  let checks: FakeTaskCheck;

  beforeEach(() => {
    server = new FakeServer();
    checks = FakeTaskCheck.install(server);
    server.on('GET', '/api/v0/issues', { body: { items: [], nextCursor: null, facets: {} } });
    TestBed.configureTestingModule({
      imports: [TaskCheckCard],
      providers: [
        provideRouter([{ path: '**', children: [] }]),
        provideFakeServer(server),
        { provide: TASK_CHECK_POLL_INTERVAL, useValue: 10 },
      ],
    });
    TestBed.inject(SessionStore).set(me());
  });

  async function render(answer: TaskCheckResult | null = null) {
    if (answer) checks.results[ANALYSIS] = answer;
    const fixture = TestBed.createComponent(TaskCheckCard);
    fixture.componentRef.setInput('projectId', PROJECT);
    fixture.componentRef.setInput('branchId', BRANCH);
    fixture.componentRef.setInput('analysisId', ANALYSIS);
    await settle(fixture);
    return { fixture, root: fixture.nativeElement as HTMLElement };
  }
  const card = (root: HTMLElement) => root.querySelector('section.task-check');

  it('shows the done card: task, headline, rows, measured column and the disclaimer', async () => {
    const { root } = await render(done());
    expect(text(root.querySelector('h2'))).toBe('Task check');
    expect(text(root.querySelector('.badge-accent'))).toBe('AI-generated, may be wrong');
    expect(text(root.querySelector('.task-line'))).toBe(
      'PROJ-412 · Export the report to CSV · Open in Jira',
    );
    const open = root.querySelector('.task-line a')!;
    expect(open.getAttribute('href')).toBe('https://acme.atlassian.net/browse/PROJ-412');
    expect(text(root.querySelector('.headline-main'))).toBe('3 of 5 requirements are tested');
    expect(text(root.querySelector('.headline-rest'))).toBe(
      '1 is done without a test · 1 is not in this change',
    );
    expect(text(root.querySelector('.headline-commit'))).toBe('Checked commit a1b2c3d4');
    expect([...root.querySelectorAll('thead th')].map(text)).toEqual([
      'Requirement',
      'The task asks for',
      'Status',
      'Code',
      'Test',
      'Measured',
      'Details',
    ]);
    const rows = [...root.querySelectorAll('tbody tr[data-row]')].map((tr) =>
      [...tr.querySelectorAll('th, td')].slice(0, 6).map(text),
    );
    expect(rows).toEqual([
      [
        '1',
        'The report page has an Export button',
        'Tested',
        'report.page.ts:41',
        'shows the Export button report.page.spec.ts',
        'Test exists · lines covered',
      ],
      [
        '2',
        'The file is UTF-8 with a byte order mark',
        'Done, no test',
        'csv-writer.ts:18',
        '—',
        'Lines not covered',
      ],
      ['3', 'An empty report gives a file with only the header row', 'Not found', '—', '—', '—'],
      [
        '4',
        'Dates follow the user’s locale',
        'Tested',
        'csv-writer.ts:52',
        "formats dates in the user's locale csv-writer.spec.ts",
        'Test exists · lines covered',
      ],
      [
        '5',
        'A report of 100,000 rows exports',
        'Tested',
        'csv-writer.ts:70',
        'exports a large report csv-writer.spec.ts',
        'Test exists · lines covered',
      ],
    ]);
    expect(
      root.querySelector('tr[data-row="r2"] td[title="src/export/csv-writer.ts"]'),
    ).not.toBeNull();
    expect(text(root.querySelector('.outside h3'))).toBe('Outside the task');
    expect([...root.querySelectorAll('.outside li')].map(text)).toEqual([
      'src/billing/invoice.ts Also changed the invoice total',
    ]);
    expect(text(root.querySelector('.task-check-notice'))).toBe(
      'The statuses are an AI reading of the task. It may be wrong, and it never counts in the quality gate. Whether a test exists and whether the lines are covered is measured.',
    );
    expect(root.textContent).not.toContain('No coverage report came');
    expect(checkAgainButtons(root)).toHaveLength(0);
  });

  it('a row expands to the quote, the excerpt with uncovered lines marked, the test and the reason', async () => {
    const { fixture, root } = await render(done());
    expect(root.querySelector('.details-row')).toBeNull();
    const toggle = root.querySelector<HTMLButtonElement>('tr[data-row="r2"] button[data-toggle]')!;
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    toggle.click();
    await settle(fixture);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const details = root.querySelector('.details-row')!;
    expect(toggle.getAttribute('aria-controls')).toBe(details.id);
    expect(text(details.querySelector('.quote'))).toBe(
      '“The file must open in Excel without broken characters: UTF-8 with a byte order mark.”',
    );
    expect(text(details)).toContain('src/export/csv-writer.ts, lines 18–20');
    const lines = [...details.querySelectorAll('.snippet-line')];
    expect(lines.map((l) => l.classList.contains('uncovered'))).toEqual([
      false,
      false,
      true,
      true,
      true,
    ]);
    expect(lines.map((l) => text(l.querySelector('.ln')))).toEqual(['16', '17', '18', '19', '20']);
    expect(text(lines[2])).toContain('not covered');
    expect(text(lines[0])).not.toContain('not covered');
    expect(text(details)).toContain('No test names this behaviour. No test runs lines 18–20.');
    expect(text(details)).toContain(
      'The writer puts the mark first, but no test reads the first bytes of the file.',
    );
    toggle.click();
    await settle(fixture);
    expect(root.querySelector('.details-row')).toBeNull();
    // A tested row names the test and where it is.
    root.querySelector<HTMLButtonElement>('tr[data-row="r1"] button[data-toggle]')!.click();
    await settle(fixture);
    expect(text(root.querySelector('.details-row'))).toContain(
      'shows the Export button in src/report/report.page.spec.ts, line 12',
    );
  });

  it('a row with no code and no test still says no test names it', async () => {
    const { fixture, root } = await render(done());
    root.querySelector<HTMLButtonElement>('tr[data-row="r3"] button[data-toggle]')!.click();
    await settle(fixture);
    const details = root.querySelector('.details-row')!;
    expect([...details.querySelectorAll('dt')].map(text)).toEqual(['Test']);
    expect(text(details.querySelector('dd'))).toBe('No test names this behaviour.');
    expect(details.querySelector('.snippet')).toBeNull();
  });

  it('checked against the description: the label and the weaker-check sentence', async () => {
    const { root } = await render(
      done({
        subject: 'description',
        tasks: [],
        jira: true,
        counts: {
          requirements: 2,
          tested: 1,
          doneNoTest: 1,
          partlyDone: 0,
          notFound: 0,
          cantCheck: 0,
        },
      }),
    );
    expect(text(root.querySelector('.task-line'))).toBe(
      "No task linked · Checked against the pull request's description",
    );
    expect(text(root.querySelector('.headline-main'))).toBe('1 of 2 statements are tested');
    expect(text(root.querySelectorAll('thead th')[1])).toBe('The description says');
    expect(text(root.querySelector('.notes'))).toContain(
      "The description is the author's own words, so this check is weaker than a check against a task. To link a task, write “Closes #12” in the description or put the Jira key in the branch name.",
    );
  });

  it('notes: edited, more requirements, not read and coverage unknown', async () => {
    const { root } = await render(
      done({
        tasks: [{ source: 'github', key: '#9', title: 'T', url: null, edited: true, cut: false }],
        moreRequirements: true,
        notRead: [{ source: 'jira', key: 'QUAL-3', reason: 'restricted' }],
        coverageKnown: false,
      }),
    );
    const notes = text(root.querySelector('.notes'));
    expect(notes).toContain('The task was edited since the previous check.');
    expect(notes).toContain('The task lists more requirements. Qualor checked the first 20.');
    expect(notes).toContain('Not read: QUAL-3 (visible to fewer people)');
    expect(root.querySelector('.task-line a')).toBeNull();
    expect([...root.querySelectorAll('.task-check-notice')].map(text)).toContain(
      'No coverage report came with this analysis, so Qualor could not measure whether a test runs these lines.',
    );
  });

  const NO_COVERAGE =
    'No coverage report came with this analysis, so Qualor could not measure whether a test runs these lines.';

  it('the no-coverage notice is absent when no row names a test', async () => {
    const rows = mockupRows().map((r) => ({ ...r, tests: [] }));
    const { root } = await render(done({ rows, coverageKnown: false }));
    expect([...root.querySelectorAll('.task-check-notice')].map(text)).not.toContain(NO_COVERAGE);
  });

  it('the no-coverage notice shows when a row names a test and the coverage is unknown', async () => {
    const { root } = await render(done({ coverageKnown: false }));
    expect([...root.querySelectorAll('.task-check-notice')].map(text)).toContain(NO_COVERAGE);
  });

  describe('the states', () => {
    const head = (root: HTMLElement) => text(root.querySelector('h2'));
    const body = (root: HTMLElement) => text(root.querySelector('.state-text'));

    it("Running says what the mockup says, and waits for the server's retry-after before it polls", async () => {
      const { fixture, root } = await render(taskCheckResult({ status: 'pending' }));
      expect(head(root)).toBe('Task check · Running');
      expect(body(root)).toBe(
        'Qualor is reading the task and the change. It usually takes a minute or two. The quality gate does not wait for it.',
      );
      // The fake server asks for 5 s, the spec's interval is 10 ms: no poll follows within 100 ms.
      const reads = () =>
        server.requestsTo('GET', `/api/v0/analyses/${ANALYSIS}/task-check`).length;
      expect(reads()).toBe(1);
      for (let i = 0; i < 20; i++) {
        await new Promise((resolve) => setTimeout(resolve, 5));
        fixture.detectChanges();
      }
      expect(reads()).toBe(1);
    });

    it('Nothing to check', async () => {
      const { root } = await render(
        taskCheckResult({
          status: 'skipped',
          reason: 'nothing_to_check',
          provider: 'azure',
          jira: true,
        }),
      );
      expect(head(root)).toBe('Task check · Nothing to check');
      expect(body(root)).toBe(
        'No task is linked to this pull request, and it has no description. To link a task, link a work item to the pull request or put the Jira key in the branch name.',
      );
    });

    it('Task not read (Jira no_permission) names the key, the sentence and the Jira settings', async () => {
      const { root } = await render(
        taskCheckResult({
          status: 'skipped',
          reason: 'task_not_read',
          notRead: [{ source: 'jira', key: 'PROJ-9', reason: 'no_permission' }],
        }),
      );
      expect(head(root)).toBe('Task check · Task not read');
      expect(text(root.querySelector('.state-key'))).toBe('PROJ-9');
      expect(body(root)).toBe(
        'Jira does not show PROJ-9 to the account Qualor uses. Give that account access to the Jira project, then push again or press Check again.',
      );
      const link = root.querySelector('.state-actions a')!;
      expect(text(link)).toBe('Settings → Jira');
      expect(link.getAttribute('href')).toBe('/settings/jira');
      expect(root.querySelector('button')).toBeNull();
    });

    it('Task not read: jira_not_allowed leads to Settings → AI, a GitHub problem to the App permissions', async () => {
      const allowed = await render(
        taskCheckResult({
          status: 'skipped',
          reason: 'task_not_read',
          notRead: [{ source: 'jira', key: 'PROJ-9', reason: 'jira_not_allowed' }],
        }),
      );
      const ai = allowed.root.querySelector('.state-actions a')!;
      expect(text(ai)).toBe('Settings → AI');
      expect(ai.getAttribute('href')).toBe('/settings/ai-review#task-check');
      TestBed.resetTestingModule();
      TestBed.configureTestingModule({
        imports: [TaskCheckCard],
        providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
      });
      TestBed.inject(SessionStore).set(me());
      checks.results[ANALYSIS] = taskCheckResult({
        status: 'skipped',
        reason: 'task_not_read',
        provider: 'github',
        problems: [{ source: 'github', reason: 'no_permission' }],
      });
      const fixture = TestBed.createComponent(TaskCheckCard);
      fixture.componentRef.setInput('projectId', PROJECT);
      fixture.componentRef.setInput('branchId', BRANCH);
      fixture.componentRef.setInput('analysisId', ANALYSIS);
      await settle(fixture);
      const root = fixture.nativeElement as HTMLElement;
      expect(body(root)).toBe(
        'The GitHub App cannot read issues. Give it the Issues: read-only permission, then press Check again.',
      );
      const github = root.querySelector('.state-actions a')!;
      expect(text(github)).toBe('GitHub App permissions');
      expect(github.getAttribute('href')).toBe('https://qualor.dev/docs/github');
    });

    it('Skipped (budget spent)', async () => {
      const { root } = await render(taskCheckResult({ status: 'skipped', reason: 'budget_spent' }));
      expect(head(root)).toBe('Task check · Skipped');
      expect(body(root)).toBe(
        "Today's AI review budget is used up. Task check runs again with the next push.",
      );
    });

    it('Not finished (provider_error)', async () => {
      const { root } = await render(
        taskCheckResult({ status: 'failed', reason: 'provider_error' }),
      );
      expect(head(root)).toBe('Task check · Not finished');
      expect(body(root)).toBe(
        'The AI provider did not answer. Task check runs again with the next push.',
      );
    });

    it('none says it did not run for this analysis, with no state word', async () => {
      const { root } = await render(taskCheckResult({ status: 'none' }));
      expect(head(root)).toBe('Task check');
      expect(body(root)).toBe('Task check did not run for this analysis.');
    });

    it('inactive and closed skips render no card: the test protection panel alone', async () => {
      server.on('GET', '/api/v0/issues', (r) => ({
        body: {
          items: [],
          nextCursor: null,
          facets:
            r.query.get('engine') === 'guard'
              ? { rule: [{ value: 'guard:test-removed', count: 1 }] }
              : {},
        },
      }));
      for (const reason of ['inactive', 'closed']) {
        TestBed.resetTestingModule();
        TestBed.configureTestingModule({
          imports: [TaskCheckCard],
          providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
        });
        TestBed.inject(SessionStore).set(me());
        checks.results[ANALYSIS] = taskCheckResult({ status: 'skipped', reason });
        const fixture = TestBed.createComponent(TaskCheckCard);
        fixture.componentRef.setInput('projectId', PROJECT);
        fixture.componentRef.setInput('branchId', BRANCH);
        fixture.componentRef.setInput('analysisId', ANALYSIS);
        await settle(fixture);
        const root = fixture.nativeElement as HTMLElement;
        expect(card(root)).toBeNull();
        expect(root.textContent).toContain('Tests in this change');
      }
    });

    it('the test protection panel sits in the foot of the card', async () => {
      server.on('GET', '/api/v0/issues', (r) => ({
        body: {
          items: [],
          nextCursor: null,
          facets:
            r.query.get('engine') === 'guard'
              ? { rule: [{ value: 'guard:test-removed', count: 1 }] }
              : {},
        },
      }));
      const { root } = await render(done());
      const panel = root.querySelector(
        'section.task-check .task-check-foot q-test-protection-panel',
      )!;
      expect(panel).not.toBeNull();
      expect(panel.classList.contains('has-rules')).toBe(true);
      expect(root.querySelectorAll('section.task-check .card')).toHaveLength(0);
      expect(root.querySelectorAll('h2')).toHaveLength(1);
      expect(text(panel.querySelector('h3'))).toBe('Tests in this change');
      expect(root.textContent).toContain('Tests in this change');
    });

    it('while the first read loads the card shows nothing, and when it fails the panel alone', async () => {
      const fixture = TestBed.createComponent(TaskCheckCard);
      fixture.componentRef.setInput('projectId', PROJECT);
      fixture.componentRef.setInput('branchId', BRANCH);
      fixture.componentRef.setInput('analysisId', ANALYSIS);
      const root = fixture.nativeElement as HTMLElement;
      fixture.detectChanges();
      expect(root.textContent?.trim()).toBe('');
      expect(root.querySelector('q-test-protection-panel')).toBeNull();
      await settle(fixture);
      // No answer is set for the analysis: the fake answers 404.
      expect(card(root)).toBeNull();
      expect(root.querySelector('q-test-protection-panel')).not.toBeNull();
    });
  });

  describe('off', () => {
    it('an admin sees the quiet line with the link to Settings → AI', async () => {
      const { root } = await render(
        taskCheckResult({ status: 'off', reason: 'task_check_off', adminHint: true }),
      );
      expect(text(root.querySelector('h2'))).toBe('Task check · Off');
      expect(text(root.querySelector('.state-text'))).toBe(
        'Task check shows which requirements of the task this change implements and tests.',
      );
      const link = root.querySelector('.state-actions a')!;
      expect(text(link)).toBe('Switch on in Settings → AI');
      expect(link.getAttribute('href')).toBe('/settings/ai-review#task-check');
    });

    it('an admin sees a lapsed consent as Paused, with the link to confirm in Settings → AI', async () => {
      const { root } = await render(
        taskCheckResult({ status: 'off', reason: 'task_check_consent', adminHint: true }),
      );
      expect(text(root.querySelector('h2'))).toBe('Task check · Paused');
      expect(text(root.querySelector('.state-text'))).toBe(
        'Task check is paused: the AI provider or its models changed since it was switched on.',
      );
      const link = root.querySelector('.state-actions a')!;
      expect(text(link)).toBe('Confirm in Settings → AI');
      expect(link.getAttribute('href')).toBe('/settings/ai-review#task-check');
    });

    it('anyone else sees only the test protection panel', async () => {
      const { root } = await render(taskCheckResult({ status: 'off', reason: 'task_check_off' }));
      expect(card(root)).toBeNull();
      expect(root.querySelector('h2')?.textContent ?? '').not.toContain('Task check');
      expect(root.querySelector('q-test-protection-panel')).not.toBeNull();
    });
  });

  describe('Check again and polling', () => {
    beforeEach(() => {
      // A running check's answer asks for 5 s; these specs poll at 10 ms.
      checks.pendingRetryAfter = null;
    });
    const PATH = `/api/v0/analyses/${ANALYSIS}/task-check`;
    const POST_PATH = `/api/v0/branches/${BRANCH}/task-check`;
    const reads = () => server.requestsTo('GET', PATH).length;
    const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
    // The card's timer is an effect, which runs when the fixture checks its view: look often.
    type Fixture = { detectChanges(): void; whenStable(): Promise<unknown> };
    async function look(fixture: Fixture) {
      await wait(5);
      fixture.detectChanges();
      await fixture.whenStable();
    }
    /** Waits until `check` holds. */
    async function until(fixture: Fixture, check: () => boolean) {
      for (let i = 0; i < 600 && !check(); i++) await look(fixture);
      expect(check()).toBe(true);
    }
    /** Lets the card run for `ms`, as a page left open. */
    async function idle(fixture: Fixture, ms: number) {
      const end = Date.now() + ms;
      while (Date.now() < end) await look(fixture);
    }
    const againButton = (root: HTMLElement) => checkAgainButtons(root)[0] ?? null;
    const failing = (status = 500) => ({ status, body: { ...problemOf(status) } });
    const problemOf = (status: number) => ({
      type: 'about:blank',
      title: 'Boom',
      status,
      code: 'INTERNAL',
    });

    it('Check again posts, shows Running and polls until done', async () => {
      const { fixture, root } = await render(done({ canCheckAgain: true }));
      const button = againButton(root)!;
      expect(button.closest('.panel-head')).not.toBeNull();
      expect(button.disabled).toBe(false);
      button.click();
      fixture.detectChanges();
      expect(button.disabled).toBe(true);
      await until(fixture, () => text(root.querySelector('h2')) === 'Task check · Running');
      expect(server.requestsTo('POST', POST_PATH)).toHaveLength(1);
      expect(againButton(root)).toBeNull();
      const before = reads();
      await until(fixture, () => reads() > before);
      checks.results[ANALYSIS] = done({ canCheckAgain: true, commit: 'ffffffffffff' });
      await until(fixture, () => text(root.querySelector('h2')) === 'Task check');
      expect(text(root.querySelector('.headline-commit'))).toBe('Checked commit ffffffff');
      expect(againButton(root)).not.toBeNull();
    });

    it('the card polls while the check runs and stops when it is done, when the page is left or after four failures', async () => {
      // Done at once: no poll.
      const quiet = await render(done());
      await idle(quiet.fixture, 60);
      expect(reads()).toBe(1);
      quiet.fixture.destroy();
      TestBed.resetTestingModule();
      server.requests.length = 0;

      // Pending: polls, then stops with the answer.
      TestBed.configureTestingModule({
        imports: [TaskCheckCard],
        providers: [
          provideRouter([{ path: '**', children: [] }]),
          provideFakeServer(server),
          { provide: TASK_CHECK_POLL_INTERVAL, useValue: 10 },
        ],
      });
      TestBed.inject(SessionStore).set(me());
      const running = await render(taskCheckResult({ status: 'pending' }));
      await until(running.fixture, () => reads() >= 3);
      checks.results[ANALYSIS] = done();
      await until(running.fixture, () => running.root.querySelector('table') !== null);
      const stopped = reads();
      await idle(running.fixture, 80);
      expect(reads()).toBe(stopped);

      // The page is left: no poll after the card is destroyed.
      checks.results[ANALYSIS] = taskCheckResult({ status: 'pending' });
      const left = await render();
      await until(left.fixture, () => reads() >= stopped + 2);
      left.fixture.destroy();
      await wait(30);
      const gone = reads();
      await wait(80);
      expect(reads()).toBe(gone);
    });

    it('stops after four failed polls in a row, tells the reader, and counts only polls in a row', async () => {
      let calls = 0;
      // The first read answers; then three failures, an answer, and failures from there on.
      server.on('GET', PATH, () => {
        calls += 1;
        if (calls === 1 || calls === 5) {
          return { body: taskCheckResult({ status: 'pending' }) };
        }
        return failing();
      });
      const { fixture, root } = await render();
      await until(fixture, () => root.querySelector('[data-poll-failed]') !== null);
      // 1 first read, 3 failures, 1 answer, then four failures in a row.
      expect(calls).toBe(1 + 3 + 1 + TASK_CHECK_POLL_FAILURES);
      const line = root.querySelector('[data-poll-failed]')!;
      expect(text(line)).toBe('Qualor could not read the check. Reload the page to try again.');
      expect(line.getAttribute('role')).toBe('alert');
      expect(text(root.querySelector('h2'))).toBe('Task check · Running');
      await idle(fixture, 80);
      expect(calls).toBe(1 + 3 + 1 + TASK_CHECK_POLL_FAILURES);
    });

    it('stops after the most polls it makes, and says so', { timeout: 15_000 }, async () => {
      const { fixture, root } = await render(taskCheckResult({ status: 'pending' }));
      expect(root.querySelector('[data-poll-capped]')).toBeNull();
      await until(fixture, () => reads() >= 1 + TASK_CHECK_MAX_POLLS);
      await until(fixture, () => root.querySelector('[data-poll-capped]') !== null);
      await idle(fixture, 80);
      expect(reads()).toBe(1 + TASK_CHECK_MAX_POLLS);
      const line = root.querySelector('[data-poll-capped]')!;
      expect(text(line)).toBe(
        'Task check is taking longer than usual. Reload the page to see the result.',
      );
      expect(line.getAttribute('role')).toBe('alert');
      expect(root.querySelector('[data-poll-failed]')).toBeNull();
      expect(text(root.querySelector('h2'))).toBe('Task check · Running');
    });

    it(
      'shows the failed-poll line, not the cap line, when both stops come together',
      { timeout: 15_000 },
      async () => {
        let calls = 0;
        // Every poll answers until the cap is one poll away; then four failures in a row.
        server.on('GET', PATH, () => {
          calls += 1;
          return calls <= TASK_CHECK_MAX_POLLS - TASK_CHECK_POLL_FAILURES + 1
            ? { body: taskCheckResult({ status: 'pending' }) }
            : failing();
        });
        const { fixture, root } = await render();
        await until(fixture, () => root.querySelector('[data-poll-failed]') !== null);
        await idle(fixture, 60);
        expect(root.querySelector('[data-poll-capped]')).toBeNull();
        expect(root.querySelectorAll('[data-poll-failed]')).toHaveLength(1);
      },
    );

    it('waits for the longer of its interval and the retry-after of the server', async () => {
      server.on('GET', PATH, () => ({
        body: taskCheckResult({ status: 'pending' }),
        headers: { 'retry-after': '1' },
      }));
      const { fixture } = await render();
      await idle(fixture, 300);
      expect(reads()).toBe(1);
      await until(fixture, () => reads() === 2);
    });

    it('a superseded check reads as none and is not polled', async () => {
      const { fixture, root } = await render(taskCheckResult({ status: 'none' }));
      await idle(fixture, 60);
      expect(reads()).toBe(1);
      expect(text(root.querySelector('h2'))).toBe('Task check');
    });

    describe('the 429 and the 409', () => {
      async function press(answer: TaskCheckResult = done({ canCheckAgain: true })) {
        const view = await render(answer);
        againButton(view.root)!.click();
        await settle(view.fixture);
        return view;
      }
      const message = (root: HTMLElement) => root.querySelector('[data-check-message]');

      it('the card shows when to try again after 429', async () => {
        checks.checkAgain = 'limited';
        const { root, fixture } = await press();
        expect(text(message(root))).toBe(
          'Check again is limited per pull request. Try again in 60 minutes.',
        );
        expect(message(root)?.getAttribute('role')).toBe('alert');
        expect(againButton(root)!.disabled).toBe(false);
        expect(text(root.querySelector('h2'))).toBe('Task check');
        fixture.destroy();
      });

      it('rounds the wait up to whole minutes, says one minute, and says nothing of time without a retry-after', async () => {
        const limited = (retryAfter: string | null) => ({
          status: 429,
          body: problemOf(429),
          headers:
            retryAfter === null ? ({} as Record<string, string>) : { 'retry-after': retryAfter },
        });
        server.on('POST', POST_PATH, () => limited('61'));
        const first = await press();
        expect(text(message(first.root))).toContain('Try again in 2 minutes.');
        server.on('POST', POST_PATH, () => limited('1'));
        againButton(first.root)!.click();
        await settle(first.fixture);
        expect(text(message(first.root))).toBe(
          'Check again is limited per pull request. Try again in 1 minute.',
        );
        server.on('POST', POST_PATH, () => limited(null));
        againButton(first.root)!.click();
        await settle(first.fixture);
        expect(text(message(first.root))).toBe('Check again is limited per pull request.');
      });

      it('the card says to push again after TASK_CHECK_NO_SNAPSHOT, and shows any other title', async () => {
        checks.checkAgain = 'no_snapshot';
        const { root, fixture } = await press(done({ provider: 'gitlab', canCheckAgain: true }));
        expect(text(message(root))).toBe(
          'The code of this merge request is no longer stored. Push again to check it.',
        );
        checks.checkAgain = 'in_progress';
        againButton(root)!.click();
        await settle(fixture);
        expect(text(message(root))).toBe('Task check is already running for this merge request.');
      });

      it('a press whose answer comes after the branch changed leaves the new card as its own read answered it', async () => {
        const OTHER = 'a-other';
        const reply: { release: () => void } = { release: () => undefined };
        const gate = new Promise<void>((resolve) => (reply.release = resolve));
        server.on('POST', POST_PATH, async () => {
          await gate;
          // A settled answer, so no poll could put the new card back by itself.
          return { status: 202, body: done({ commit: 'ffffffffffff' }) };
        });
        const { root, fixture } = await render(done({ canCheckAgain: true }));
        checks.results[OTHER] = done({ commit: 'eeeeeeeeeeee' });
        againButton(root)!.click();
        await settle(fixture);
        fixture.componentRef.setInput('branchId', 'b-other');
        fixture.componentRef.setInput('analysisId', OTHER);
        await settle(fixture);
        expect(text(root.querySelector('.headline-commit'))).toBe('Checked commit eeeeeeee');
        reply.release();
        await settle(fixture);
        expect(text(root.querySelector('h2'))).toBe('Task check');
        expect(text(root.querySelector('.headline-commit'))).toBe('Checked commit eeeeeeee');
        expect(message(root)).toBeNull();
        expect(againButton(root)?.disabled ?? false).toBe(false);
      });

      it('a refusal that comes after the branch changed shows no message on the new card', async () => {
        const reply: { release: () => void } = { release: () => undefined };
        const gate = new Promise<void>((resolve) => (reply.release = resolve));
        server.on('POST', POST_PATH, async () => {
          await gate;
          return {
            status: 409,
            body: { ...problemOf(409), code: 'TASK_CHECK_NO_SNAPSHOT', title: 'Push again' },
          };
        });
        const { root, fixture } = await render(done({ canCheckAgain: true }));
        checks.results['a-other'] = done({ canCheckAgain: true, commit: 'eeeeeeeeeeee' });
        againButton(root)!.click();
        await settle(fixture);
        fixture.componentRef.setInput('branchId', 'b-other');
        fixture.componentRef.setInput('analysisId', 'a-other');
        await settle(fixture);
        reply.release();
        await settle(fixture);
        expect(message(root)).toBeNull();
        expect(text(root.querySelector('.headline-commit'))).toBe('Checked commit eeeeeeee');
      });

      it('the message of a press clears when the analysis changes', async () => {
        checks.checkAgain = 'no_snapshot';
        const { root, fixture } = await press(done({ canCheckAgain: true }));
        expect(message(root)).not.toBeNull();
        checks.results['a-next'] = done({ canCheckAgain: true, commit: 'dddddddddddd' });
        fixture.componentRef.setInput('analysisId', 'a-next');
        await settle(fixture);
        expect(text(root.querySelector('.headline-commit'))).toBe('Checked commit dddddddd');
        expect(message(root)).toBeNull();
      });

      it('a 409 TASK_CHECK_RUNNING is followed by a read, and the card shows Running and polls', async () => {
        checks.checkAgain = 'in_progress';
        const { root, fixture } = await render(done({ canCheckAgain: true }));
        // The check runs elsewhere: the next read of the analysis answers it so.
        checks.results[ANALYSIS] = taskCheckResult({ status: 'pending' });
        const before = reads();
        againButton(root)!.click();
        await until(fixture, () => text(root.querySelector('h2')) === 'Task check · Running');
        expect(server.requestsTo('POST', POST_PATH)).toHaveLength(1);
        expect(reads()).toBe(before + 1);
        await until(fixture, () => reads() > before + 1);
      });

      it('the running message goes once the polls settle on a finished answer', async () => {
        checks.checkAgain = 'in_progress';
        const { root, fixture } = await render(done({ canCheckAgain: true }));
        checks.results[ANALYSIS] = taskCheckResult({ status: 'pending' });
        againButton(root)!.click();
        await until(fixture, () => text(root.querySelector('h2')) === 'Task check · Running');
        checks.results[ANALYSIS] = done({ canCheckAgain: true, commit: 'ffffffffffff' });
        await until(fixture, () => text(root.querySelector('h2')) === 'Task check');
        expect(text(root.querySelector('.headline-commit'))).toBe('Checked commit ffffffff');
        expect(message(root)).toBeNull();
      });

      it('a refusal on a card that does not run keeps its message while the status stays', async () => {
        checks.checkAgain = 'limited';
        const { root, fixture } = await press();
        expect(message(root)).not.toBeNull();
        await idle(fixture, 60);
        expect(text(root.querySelector('h2'))).toBe('Task check');
        expect(text(message(root))).toContain('Try again in 60 minutes');
      });

      it('a press whose POST does not answer frees the button when the card moves to another merge request', async () => {
        const reply: { release: () => void } = { release: () => undefined };
        const gate = new Promise<void>((resolve) => (reply.release = resolve));
        server.on('POST', POST_PATH, async () => {
          await gate;
          return { status: 202, body: taskCheckResult({ status: 'pending' }) };
        });
        const { root, fixture } = await render(done({ canCheckAgain: true }));
        checks.results['a-other'] = done({ canCheckAgain: true, commit: 'eeeeeeeeeeee' });
        againButton(root)!.click();
        await settle(fixture);
        expect(againButton(root)!.disabled).toBe(true);
        fixture.componentRef.setInput('branchId', 'b-other');
        fixture.componentRef.setInput('analysisId', 'a-other');
        await settle(fixture);
        expect(againButton(root)!.disabled).toBe(false);
        reply.release();
        await settle(fixture);
      });

      it('the first press answering does not free the second press', async () => {
        const gates: (() => void)[] = [];
        const answerLater = async () => {
          await new Promise<void>((resolve) => gates.push(resolve));
          return { status: 202, body: taskCheckResult({ status: 'pending' }) };
        };
        server.on('POST', POST_PATH, answerLater);
        server.on('POST', '/api/v0/branches/b-other/task-check', answerLater);
        const { root, fixture } = await render(done({ canCheckAgain: true }));
        checks.results['a-other'] = done({ canCheckAgain: true, commit: 'eeeeeeeeeeee' });
        againButton(root)!.click();
        await settle(fixture);
        fixture.componentRef.setInput('branchId', 'b-other');
        fixture.componentRef.setInput('analysisId', 'a-other');
        await settle(fixture);
        againButton(root)!.click();
        await settle(fixture);
        expect(gates).toHaveLength(2);
        gates[0]!();
        await settle(fixture);
        expect(againButton(root)!.disabled).toBe(true);
        gates[1]!();
        await settle(fixture);
        expect(againButton(root)?.disabled ?? false).toBe(false);
      });

      it('a new press clears the message, and a success shows Running', async () => {
        checks.checkAgain = 'no_snapshot';
        const { root, fixture } = await press();
        expect(message(root)).not.toBeNull();
        checks.checkAgain = 'queued';
        againButton(root)!.click();
        await settle(fixture);
        expect(message(root)).toBeNull();
        expect(text(root.querySelector('h2'))).toBe('Task check · Running');
      });
    });

    describe('where the button is', () => {
      const states: [string, Partial<TaskCheckResult>][] = [
        ['none', { status: 'none' }],
        ['Nothing to check', { status: 'skipped', reason: 'nothing_to_check' }],
        ['Skipped', { status: 'skipped', reason: 'draft' }],
        ['Not finished', { status: 'failed', reason: 'provider_error' }],
        [
          'Task not read',
          {
            status: 'skipped',
            reason: 'task_not_read',
            notRead: [{ source: 'jira', key: 'PROJ-9', reason: 'no_permission' }],
          },
        ],
      ];
      for (const [name, over] of states) {
        it(`${name} has the button when the caller may press it, and none otherwise`, async () => {
          const may = await render(taskCheckResult({ ...over, canCheckAgain: true }));
          expect(checkAgainButtons(may.root)).toHaveLength(1);
          expect(againButton(may.root)!.closest('.state')).not.toBeNull();
          may.fixture.destroy();
          TestBed.resetTestingModule();
          TestBed.configureTestingModule({
            imports: [TaskCheckCard],
            providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
          });
          TestBed.inject(SessionStore).set(me());
          const mayNot = await render(taskCheckResult({ ...over, canCheckAgain: false }));
          expect(mayNot.root.querySelectorAll('button')).toHaveLength(0);
        });
      }

      it('Task not read has the button next to its setting link', async () => {
        const { root } = await render(taskCheckResult({ ...states[4]![1], canCheckAgain: true }));
        const actions = root.querySelector('.state-actions')!;
        expect(text(actions.querySelector('a'))).toBe('Settings → Jira');
        expect(actions.querySelector('button')).not.toBeNull();
      });

      it('Running and a card the page hides have none, even for a caller who may press it', async () => {
        const running = await render(taskCheckResult({ status: 'pending', canCheckAgain: true }));
        expect(running.root.querySelectorAll('button')).toHaveLength(0);
        for (const reason of ['inactive', 'closed']) {
          TestBed.resetTestingModule();
          TestBed.configureTestingModule({
            imports: [TaskCheckCard],
            providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
          });
          TestBed.inject(SessionStore).set(me());
          const hidden = await render(
            taskCheckResult({ status: 'skipped', reason, canCheckAgain: true }),
          );
          expect(checkAgainButtons(hidden.root)).toHaveLength(0);
        }
      });
    });

    it('a viewer sees no Check again button, in no state', async () => {
      const { root } = await render(done({ canCheckAgain: false }));
      expect(root.querySelectorAll('button[data-toggle]').length).toBeGreaterThan(0);
      for (const button of root.querySelectorAll('button')) {
        expect(text(button)).not.toContain('Check again');
      }
      expect(root.textContent).not.toMatch(/Check again/);
    });
  });

  it('task and model text render as text, never as HTML', async () => {
    const evil = '<img src=x onerror="document.title=1"><b>bold</b>';
    const rows = mockupRows();
    rows[1] = { ...rows[1]!, reason: evil, quote: evil, text: evil };
    const { fixture, root } = await render(
      done({
        tasks: [
          {
            source: 'jira',
            key: 'PROJ-1',
            title: evil,
            url: 'javascript:alert(1)',
            edited: false,
            cut: false,
          },
        ],
        rows,
        outside: [{ path: 'a.ts', text: evil }],
      }),
    );
    root.querySelector<HTMLButtonElement>('tr[data-row="r2"] button[data-toggle]')!.click();
    await settle(fixture);
    expect(root.querySelector('img')).toBeNull();
    expect(root.querySelector('b')).toBeNull();
    expect(root.textContent).toContain(evil);
    expect(root.querySelector('.task-line a')).toBeNull();
  });
});
