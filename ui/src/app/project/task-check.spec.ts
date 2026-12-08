import type { TaskCheckResult } from '../api/types';
import { taskCheckResult } from '../../testing/fake-server';
import {
  headline,
  measuredText,
  notReadText,
  rowNumber,
  skippedText,
  failedText,
  cardState,
  stateText,
  stateWord,
  switchOnLink,
} from './task-check';

type Row = TaskCheckResult['rows'][number];

const counts = (given: Partial<TaskCheckResult['counts']>): TaskCheckResult['counts'] => ({
  requirements: 0,
  tested: 0,
  doneNoTest: 0,
  partlyDone: 0,
  notFound: 0,
  cantCheck: 0,
  ...given,
});

function row(given: Partial<Row['measured']> = {}, notes: Row['notes'] = []): Row {
  return {
    id: 'r1',
    status: 'tested',
    text: 'x',
    quote: 'x',
    code: [],
    tests: [],
    measured: { testFound: null, coverage: null, ...given },
    notes,
    reason: null,
  };
}

describe('task-check helpers', () => {
  it('headline counts and plurals for requirements and statements', () => {
    expect(
      headline(
        taskCheckResult({
          counts: counts({ requirements: 5, tested: 3, doneNoTest: 1, notFound: 1 }),
        }),
      ),
    ).toEqual({
      main: '3 of 5 requirements are tested',
      rest: '1 is done without a test · 1 is not in this change',
    });
    expect(headline(taskCheckResult({ counts: counts({ requirements: 1, tested: 1 }) }))).toEqual({
      main: '1 of 1 requirement is tested',
      rest: '',
    });
    expect(
      headline(
        taskCheckResult({
          counts: counts({
            requirements: 9,
            tested: 2,
            doneNoTest: 2,
            partlyDone: 3,
            cantCheck: 2,
          }),
        }),
      ),
    ).toEqual({
      main: '2 of 9 requirements are tested',
      rest: "2 are done without a test · 3 are partly done · 2 can't be checked from code",
    });
    expect(
      headline(
        taskCheckResult({
          subject: 'description',
          counts: counts({ requirements: 1, tested: 0, notFound: 1 }),
        }),
      ),
    ).toEqual({ main: '0 of 1 statement is tested', rest: '1 is not in this change' });
    expect(
      headline(
        taskCheckResult({
          subject: 'description',
          counts: counts({ requirements: 4, tested: 3, partlyDone: 1 }),
        }),
      ),
    ).toEqual({ main: '3 of 4 statements are tested', rest: '1 is partly done' });
  });

  it('measuredText for each row kind', () => {
    expect(measuredText(row({ testFound: true, coverage: 'covered' }), true)).toBe(
      'Test exists · lines covered',
    );
    expect(
      measuredText(row({ testFound: false, coverage: 'uncovered' }, ['test_not_found']), true),
    ).toBe('Test not found · lines not covered');
    expect(
      measuredText(row({ testFound: false, coverage: 'partly' }, ['test_not_readable']), true),
    ).toBe('Test file not readable · lines partly covered');
    expect(measuredText(row({ testFound: true, coverage: 'unknown' }), true)).toBe(
      'Test exists · coverage unknown',
    );
    expect(measuredText(row({ coverage: 'uncovered' }), true)).toBe('Lines not covered');
    expect(measuredText(row({ coverage: 'covered' }), false)).toBe('Coverage unknown');
    expect(measuredText(row(), true)).toBe('—');
  });

  it('rowNumber', () => {
    expect(rowNumber('r4')).toBe('4');
    expect(rowNumber('r12')).toBe('12');
  });

  it('notReadText takes the first entry, else the first problem that is not unsupported', () => {
    const base = taskCheckResult({ provider: 'github' });
    expect(
      notReadText({
        ...base,
        notRead: [{ source: 'jira', key: 'QUAL-3', reason: 'no_permission' }],
      }),
    ).toBe(
      'Jira does not show QUAL-3 to the account Qualor uses. Give that account access to the Jira project, then push again or press Check again.',
    );
    expect(
      notReadText({ ...base, notRead: [{ source: 'github', key: '#7', reason: 'restricted' }] }),
    ).toBe('#7 is visible to fewer people than this pull request, so Task check does not read it.');
    expect(
      notReadText({ ...base, notRead: [{ source: 'github', key: '#7', reason: 'over_limit' }] }),
    ).toBe('#7 is over the limit of 3 tasks, so Task check does not read it.');
    expect(
      notReadText({
        ...base,
        problems: [
          { source: 'github', reason: 'unsupported' },
          { source: 'github', reason: 'no_permission' },
        ],
      }),
    ).toBe(
      'The GitHub App cannot read issues. Give it the Issues: read-only permission, then press Check again.',
    );
    expect(
      notReadText({
        ...base,
        provider: 'gitlab',
        notRead: [{ source: 'jira', key: 'QUAL-3', reason: 'no_jira_connection' }],
      }),
    ).toBe('This merge request names a Jira key, but the organisation has no Jira connection.');
    expect(notReadText(base)).toBe('');
  });

  it('the skip and failure sentences use the provider and the stored detail', () => {
    const gitlab = taskCheckResult({ status: 'skipped', provider: null });
    expect(skippedText({ ...gitlab, reason: 'draft' })).toBe(
      'This merge request is a draft. Task check runs when it is marked ready.',
    );
    expect(
      skippedText({ ...gitlab, provider: 'azure', reason: 'nothing_to_check', jira: true }),
    ).toBe(
      'No task is linked to this pull request, and it has no description. To link a task, link a work item to the pull request or put the Jira key in the branch name.',
    );
    expect(skippedText({ ...gitlab, provider: 'github', reason: 'nothing_to_check' })).toBe(
      'No task is linked to this pull request, and it has no description. To link a task, write “Closes #12” in the description.',
    );
    expect(skippedText({ ...gitlab, reason: 'budget_spent' })).toBe(
      "Today's AI review budget is used up. Task check runs again with the next push.",
    );
    expect(skippedText({ ...gitlab, reason: 'budget_spent', detail: 'share_too_small' })).toBe(
      "Tokens per review is below 20 480, so Task check's share is less than one answer of the model. An organisation admin can raise it in Settings → AI.",
    );
    expect(
      skippedText({
        ...gitlab,
        reason: 'task_names_nothing',
        tasks: [
          { source: 'jira', key: 'QUAL-1', title: 't', url: null, edited: false, cut: false },
        ],
      }),
    ).toBe('The task QUAL-1 names nothing Qualor can check in code.');
    expect(failedText({ ...gitlab, status: 'failed', reason: 'provider_error' })).toBe(
      'The AI provider did not answer. Task check runs again with the next push.',
    );
    expect(
      failedText({
        ...gitlab,
        status: 'failed',
        provider: 'github',
        reason: 'merge_request_unreadable',
      }),
    ).toBe('Qualor could not read the pull request. Task check runs again with the next push.');
  });

  it('cardState maps every answer to the card a person sees', () => {
    const state = (given: Partial<TaskCheckResult>) => cardState(taskCheckResult(given));
    expect(state({ status: 'done' })).toBe('done');
    expect(state({ status: 'pending' })).toBe('running');
    expect(state({ status: 'none' })).toBe('none');
    expect(state({ status: 'off', reason: 'task_check_off', adminHint: true })).toBe('off');
    expect(state({ status: 'off', reason: 'task_check_off' })).toBe('hidden');
    expect(state({ status: 'off', reason: 'task_check_consent', adminHint: true })).toBe('paused');
    expect(state({ status: 'off', reason: 'task_check_consent' })).toBe('hidden');
    expect(state({ status: 'skipped', reason: 'inactive' })).toBe('hidden');
    expect(state({ status: 'skipped', reason: 'closed' })).toBe('hidden');
    expect(state({ status: 'skipped', reason: 'task_not_read' })).toBe('not_read');
    expect(state({ status: 'skipped', reason: 'nothing_to_check' })).toBe('nothing');
    expect(state({ status: 'skipped', reason: 'task_names_nothing' })).toBe('nothing');
    for (const reason of ['draft', 'budget_spent', 'no_snapshot', 'snapshot_rejected']) {
      expect(state({ status: 'skipped', reason })).toBe('skipped');
    }
    expect(state({ status: 'failed', reason: 'bad_answer' })).toBe('not_finished');
  });

  it('a lapsed consent reads Paused, with the paused text and the Confirm link, and a switched-off check keeps its own', () => {
    const paused = taskCheckResult({
      status: 'off',
      reason: 'task_check_consent',
      adminHint: true,
    });
    expect(cardState(paused)).toBe('paused');
    // The word Settings → AI shows for the same state.
    expect(stateWord('paused')).toBe('Paused');
    expect(stateText(paused, 'paused')).toBe(
      'Task check is paused: the AI provider or its models changed since it was switched on.',
    );
    expect(switchOnLink(paused)).toEqual({
      kind: 'route',
      path: '/settings/ai-review',
      fragment: 'task-check',
      label: 'Confirm in Settings → AI',
    });
    const off = taskCheckResult({ status: 'off', reason: 'task_check_off', adminHint: true });
    expect(stateWord('off')).toBe('Off');
    expect(stateText(off, 'off')).toBe(
      'Task check shows which requirements of the task this change implements and tests.',
    );
    expect(switchOnLink(off)).toMatchObject({ label: 'Switch on in Settings → AI' });
  });
});
