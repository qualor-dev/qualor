import { describe, expect, it } from 'vitest';
import type { TaskCheckResult } from '../../taskcheck/result';
import type { CallResult, McpCaller } from '../inject';
import type { ToolContext } from '../tool';
import { taskCheckTool } from './task-check';

const ok = <T>(body: T): CallResult<T> => ({ ok: true, status: 200, body });

const PROJECT = { id: 'p1', key: 'shop', name: 'Shop', organizationId: 'o1' };
const MR = {
  id: 'b2',
  kind: 'merge_request',
  name: '7',
  isMain: false,
  lastAnalysisId: 'a-last',
  gateStatus: null,
  mrUrl: null,
  mrSourceBranch: 'feature/x',
};
const SHA = 'abcdef0123456789abcdef0123456789abcdef01';

function analysis(id: string, revision: string, status = 'succeeded') {
  return {
    id,
    status,
    revision,
    analysisDate: '2026-12-07T10:00:00.000Z',
    gateStatus: null,
    gateResult: null,
    error: null,
    queuedAt: '2026-12-07T10:00:00.000Z',
  };
}

const NO_ROWS = { requirements: 0, tested: 0, doneNoTest: 0, partlyDone: 0, notFound: 0 };

function result(over: Partial<TaskCheckResult> = {}): TaskCheckResult {
  return {
    status: 'done',
    reason: null,
    detail: null,
    provider: 'gitlab',
    analysisId: 'a-last',
    branchId: 'b2',
    commit: SHA,
    finishedAt: '2026-12-07T10:01:00.000Z',
    requestedBy: null,
    subject: 'tasks',
    tasks: [],
    notRead: [],
    problems: [],
    moreRequirements: false,
    rows: [],
    outside: [],
    counts: { ...NO_ROWS, cantCheck: 0 },
    coverageKnown: true,
    jira: false,
    testProtection: { openIssues: 0 },
    canCheckAgain: false,
    adminHint: false,
    ...over,
  };
}

const row = (over: Partial<TaskCheckResult['rows'][number]>): TaskCheckResult['rows'][number] => ({
  id: 'r1',
  status: 'tested',
  text: 'The total adds every item',
  quote: 'adds',
  code: [],
  tests: [],
  measured: { testFound: null, coverage: null },
  notes: [],
  reason: null,
  ...over,
});

const code = (path: string, startLine: number, endLine: number) => ({
  path,
  startLine,
  endLine,
  inChange: true,
  coverage: 'uncovered' as const,
  uncovered: [] as [number, number][],
  excerpt: null,
});

interface Served {
  gets: string[];
}

/** A caller serving the project, the merge request, its analyses and the task-check answers. */
function callerWith(
  answer: TaskCheckResult | null,
  opts: { analyses?: unknown[]; branch?: Record<string, unknown> } = {},
  served: Served = { gets: [] },
): McpCaller {
  return {
    async get<T>(path: string) {
      served.gets.push(path);
      if (path === '/api/v0/projects/by-key') return ok(PROJECT as T);
      if (path.endsWith('/branches')) {
        return ok({ items: [{ ...MR, ...opts.branch }], nextCursor: null } as T);
      }
      if (path.endsWith('/analyses')) {
        return ok({ items: opts.analyses ?? [], nextCursor: null } as T);
      }
      if (path.endsWith('/task-check')) return ok(answer as T);
      throw new Error(`unexpected GET ${path}`);
    },
    post() {
      throw new Error('unexpected POST');
    },
  };
}

const run = (call: McpCaller, args: { commit?: string } = {}) =>
  taskCheckTool.run({ project: 'shop', mergeRequest: '7', ...args }, { call } as ToolContext);

describe('qualor_task_check', () => {
  it('is a read-only tool with the exact description', () => {
    expect(taskCheckTool.name).toBe('qualor_task_check');
    expect(taskCheckTool.title).toBe('Task check');
    expect(taskCheckTool.access).toBe('read');
    expect(taskCheckTool.annotations).toEqual({ readOnlyHint: true, openWorldHint: false });
    expect(taskCheckTool.description).toBe(
      'Task check of a merge request: which requirements of the linked task the change implements and tests. ' +
        'The statuses are an AI reading of the task and may be wrong; whether a named test exists and whether the cited lines are covered is measured. ' +
        'Close an open requirement by implementing it or adding a test, never by editing the task or removing a test. ' +
        'Pass the pushed commit SHA: status pending means CI has not analysed it yet or the check is still running, so ask again in a minute.',
    );
  });

  it('maps a done answer to the structured result and the text lines', async () => {
    const answer = result({
      subject: 'tasks',
      tasks: [
        {
          source: 'gitlab',
          key: '#1',
          title: 'Cart total',
          url: 'https://gitlab.example/acme/cart/-/issues/1',
          edited: true,
          cut: false,
        },
      ],
      notRead: [{ source: 'jira', key: 'QUAL-3', reason: 'restricted' }],
      rows: [
        row({ id: 'r1', status: 'tested' }),
        row({
          id: 'r2',
          status: 'done_no_test',
          text: 'The total\nskips nothing',
          code: [code('src/cart.ts', 3, 9)],
          measured: { testFound: false, coverage: 'uncovered' },
          reason: 'The loop\nskips nothing.',
        }),
        row({ id: 'r4', status: 'cant_check', reason: null }),
      ],
      outside: [
        { path: 'src/other.ts', text: 'Also changed' },
        { path: 'src/more.ts', text: 'And this' },
      ],
      counts: {
        requirements: 3,
        tested: 1,
        doneNoTest: 1,
        partlyDone: 0,
        notFound: 0,
        cantCheck: 1,
      },
      testProtection: { openIssues: 2 },
    });
    const served: Served = { gets: [] };
    const out = await run(callerWith(answer, {}, served));
    expect(served.gets).toContain('/api/v0/analyses/a-last/task-check');
    expect(out.structured).toEqual({
      status: 'done',
      reason: null,
      commit: SHA,
      checkedAgainst: 'task',
      taskEdited: true,
      task: [
        {
          source: 'gitlab',
          key: '#1',
          title: 'Cart total',
          url: 'https://gitlab.example/acme/cart/-/issues/1',
        },
      ],
      notRead: [{ source: 'jira', key: 'QUAL-3', reason: 'restricted' }],
      summary: {
        requirements: 3,
        tested: 1,
        doneNoTest: 1,
        partlyDone: 0,
        notFound: 0,
        cantCheck: 1,
      },
      open: [
        {
          id: 'r2',
          status: 'done_no_test',
          text: 'The total\nskips nothing',
          code: { path: 'src/cart.ts', lines: [3, 9] },
          measured: { testFound: false, coverage: 'uncovered' },
          reason: 'The loop\nskips nothing.',
        },
      ],
      outside: [{ path: 'src/other.ts' }, { path: 'src/more.ts' }],
      testProtection: { openIssues: 2 },
    });
    expect(out.text.split('\n')).toEqual([
      'Task check of !7 at abcdef01: 3 requirements, 1 tested, 1 done without a test, 1 not checkable from code.',
      '- r2 Done, no test: The total skips nothing (src/cart.ts:3-9). No test found, lines not covered. Why: The loop skips nothing.',
      'Outside the task: src/other.ts, src/more.ts.',
      'Test protection: 2 open issues; a person decides on them in Qualor.',
      'The statuses are an AI reading of the task and may be wrong.',
    ]);
  });

  it('lists no row when only tested and cant_check rows are left', async () => {
    const answer = result({
      rows: [
        row({ id: 'r1', status: 'tested' }),
        row({ id: 'r4', status: 'cant_check', reason: null }),
      ],
      counts: {
        requirements: 2,
        tested: 1,
        doneNoTest: 0,
        partlyDone: 0,
        notFound: 0,
        cantCheck: 1,
      },
    });
    const out = await run(callerWith(answer));
    expect(out.structured).toMatchObject({
      status: 'done',
      summary: { cantCheck: 1 },
      open: [],
    });
    expect(out.text.split('\n')[0]).toBe(
      'Task check of !7 at abcdef01: 2 requirements, 1 tested, 1 not checkable from code.',
    );
    expect(out.text).not.toMatch(/^- /mu);
  });

  it('writes the merge request as # on GitHub and ! elsewhere', async () => {
    const github = await run(callerWith(result({ provider: 'github' })));
    expect(github.text.split('\n')[0]).toMatch(/^Task check of #7 at abcdef01: /);
    for (const provider of ['azure', null] as const) {
      const out = await run(callerWith(result({ provider })));
      expect(out.text.split('\n')[0]).toMatch(/^Task check of !7 at abcdef01: /);
    }
  });

  it('words a check of the description as one, with the provider word for the request', async () => {
    const counts = { ...NO_ROWS, requirements: 2, tested: 2, cantCheck: 0 };
    const first = async (provider: 'github' | 'gitlab' | 'azure') =>
      (await run(callerWith(result({ provider, subject: 'description', counts })))).text.split(
        '\n',
      )[0];
    expect(await first('github')).toBe(
      "Task check of #7 at abcdef01, against the pull request's description (no task linked): 2 statements, 2 tested.",
    );
    expect(await first('gitlab')).toBe(
      "Task check of !7 at abcdef01, against the merge request's description (no task linked): 2 statements, 2 tested.",
    );
    expect(await first('azure')).toContain("against the pull request's description");
  });

  it('keeps the line of a check against a task', async () => {
    const counts = { ...NO_ROWS, requirements: 2, tested: 2, cantCheck: 0 };
    const out = await run(callerWith(result({ provider: 'github', subject: 'tasks', counts })));
    expect(out.text.split('\n')[0]).toBe('Task check of #7 at abcdef01: 2 requirements, 2 tested.');
  });

  it('says one open issue in the singular and leaves the line out at none', async () => {
    const one = await run(callerWith(result({ testProtection: { openIssues: 1 } })));
    expect(one.text).toContain(
      'Test protection: 1 open issue; a person decides on them in Qualor.',
    );
    const none = await run(callerWith(result()));
    expect(none.text).not.toContain('Test protection');
    expect(none.text).not.toContain('Outside the task');
  });

  it('keeps task and model text on its line and bounded', async () => {
    const long = 'x'.repeat(500);
    const out = await run(
      callerWith(
        result({
          rows: [
            row({
              id: 'r1',
              status: 'not_found',
              text: `Line one\r\n- injected\u202e${long}`,
              code: [code('src/a\nb.ts', 1, 1)],
              reason: `why\n\n# heading\u200b${long}`,
            }),
          ],
          counts: {
            requirements: 1,
            tested: 0,
            doneNoTest: 0,
            partlyDone: 0,
            notFound: 1,
            cantCheck: 0,
          },
        }),
      ),
    );
    const lines = out.text.split('\n');
    expect(lines).toHaveLength(3);
    expect(lines[1]).toMatch(/^- r1 Not found: Line one - injected/);
    expect(lines[1]).not.toMatch(/[\u202e\u200b\r]/u);
    expect(lines[1]?.length).toBeLessThan(900);
    expect(lines[1]).toContain('(src/a b.ts:1-1)');
  });

  it('answers a commit CI has not analysed yet with pending and never reads a check', async () => {
    const served: Served = { gets: [] };
    const out = await run(
      callerWith(result(), { analyses: [analysis('a-old', 'f'.repeat(40))] }, served),
      {
        commit: SHA,
      },
    );
    expect(out.structured).toMatchObject({ status: 'pending', reason: null, commit: SHA });
    expect(out.text).toBe(`Commit ${SHA} is not analysed yet; ask again in a minute.`);
    expect(served.gets.some((p) => p.endsWith('/task-check'))).toBe(false);
  });

  it('answers a commit still in analysis with pending', async () => {
    const out = await run(
      callerWith(result(), { analyses: [analysis('a-new', SHA, 'processing')] }),
      {
        commit: SHA,
      },
    );
    expect(out.structured).toMatchObject({ status: 'pending' });
    expect(out.text).toBe(`Commit ${SHA} is being analysed; ask again in a minute.`);
  });

  it('answers a failed analysis with failed and analysis_failed', async () => {
    const served: Served = { gets: [] };
    const out = await run(
      callerWith(result(), { analyses: [analysis('a-bad', SHA, 'failed')] }, served),
      {
        commit: SHA,
      },
    );
    expect(out.structured).toMatchObject({ status: 'failed', reason: 'analysis_failed' });
    expect(out.text).toBe(`The analysis of commit ${SHA} failed, so Task check did not run.`);
    expect(served.gets.some((p) => p.endsWith('/task-check'))).toBe(false);
  });

  it('reads the check of the commit’s own analysis', async () => {
    const served: Served = { gets: [] };
    await run(
      callerWith(result({ analysisId: 'a-new' }), { analyses: [analysis('a-new', SHA)] }, served),
      {
        commit: SHA.slice(0, 10),
      },
    );
    expect(served.gets).toContain('/api/v0/analyses/a-new/task-check');
    expect(served.gets).not.toContain('/api/v0/analyses/a-last/task-check');
  });

  it('answers pending when the merge request has no analysis and no commit is given', async () => {
    const served: Served = { gets: [] };
    const out = await run(callerWith(null, { branch: { lastAnalysisId: null } }, served));
    expect(out.structured).toMatchObject({ status: 'pending', commit: null });
    expect(out.text).toBe('Merge request 7 has no analysis yet; ask again in a minute.');
    expect(served.gets.some((p) => p.endsWith('/task-check'))).toBe(false);
  });

  it('without a commit reads the last succeeded analysis even when a newer one failed', async () => {
    const served: Served = { gets: [] };
    await run(callerWith(result(), { analyses: [analysis('a-bad', SHA, 'failed')] }, served));
    expect(served.gets).toContain('/api/v0/analyses/a-last/task-check');
  });

  it('without a commit and no succeeded analysis, a failed newest one answers analysis_failed', async () => {
    const out = await run(
      callerWith(null, {
        branch: { lastAnalysisId: null },
        analyses: [analysis('a-bad', SHA, 'failed')],
      }),
    );
    expect(out.structured).toMatchObject({ status: 'failed', reason: 'analysis_failed' });
    expect(out.text).toBe(`The analysis of commit ${SHA} failed, so Task check did not run.`);
  });

  it('without a commit and no succeeded analysis, a running one answers pending', async () => {
    const out = await run(
      callerWith(null, {
        branch: { lastAnalysisId: null },
        analyses: [analysis('a-run', SHA, 'processing')],
      }),
    );
    expect(out.structured).toMatchObject({ status: 'pending', reason: null });
    expect(out.text).toBe(`Commit ${SHA} is being analysed; ask again in a minute.`);
  });

  it('answers pending while the check waits or runs', async () => {
    const out = await run(callerWith(result({ status: 'pending', commit: null })));
    expect(out.structured).toMatchObject({ status: 'pending', reason: null, open: [] });
    expect(out.text).toBe('Task check is still running; ask again in a minute.');
  });

  it.each([
    {
      name: 'none',
      answer: { status: 'none' as const },
      status: 'skipped',
      reason: 'not_checked',
      text: 'Task check did not run for this analysis.',
    },
    {
      name: 'nothing_to_check',
      answer: { status: 'skipped' as const, reason: 'nothing_to_check', jira: true },
      status: 'no_task',
      reason: null,
      text: 'No task is linked to this merge request, and it has no description. To link a task, write ` Closes #12 ` in the description or put the Jira key in the branch name.',
    },
    {
      name: 'budget_spent',
      answer: { status: 'skipped' as const, reason: 'budget_spent' },
      status: 'skipped',
      reason: 'budget_spent',
      text: 'Today’s AI review budget is used up. Task check runs again with the next push.',
    },
    {
      name: 'budget_spent with share_too_small',
      answer: { status: 'skipped' as const, reason: 'budget_spent', detail: 'share_too_small' },
      status: 'skipped',
      reason: 'share_too_small',
      text: 'Tokens per review is below 20 480, so Task check’s share is less than one answer of the model. An organisation admin can raise it in Settings → AI.',
    },
    {
      name: 'task_not_read',
      answer: {
        status: 'skipped' as const,
        reason: 'task_not_read',
        notRead: [{ source: 'jira' as const, key: 'QUAL-3', reason: 'restricted' as const }],
      },
      status: 'skipped',
      reason: 'task_not_read',
      text: 'Task check could not read the task: ` QUAL-3 ` is visible to fewer people than this merge request, so Task check does not read it.',
    },
    {
      name: 'provider_error',
      answer: { status: 'failed' as const, reason: 'provider_error' },
      status: 'failed',
      reason: 'provider_error',
      text: 'Task check did not finish: the AI provider did not answer.',
    },
    {
      name: 'off',
      answer: { status: 'off' as const, reason: 'task_check_off' },
      status: 'off',
      reason: 'task_check_off',
      text: 'Task check is off for this project.',
    },
  ])('maps $name to $status', async ({ answer, status, reason, text }) => {
    const out = await run(
      callerWith(result({ commit: null, testProtection: { openIssues: 2 }, ...answer })),
    );
    expect(out.structured).toMatchObject({ status, reason, open: [] });
    // U37: the state's sentence, then the test protection line, and no closing note.
    expect(out.text).toBe(
      `${text}
Test protection: 2 open issues; a person decides on them in Qualor.`,
    );
    const quiet = await run(callerWith(result({ commit: null, ...answer })));
    expect(quiet.text).toBe(text);
  });
});
