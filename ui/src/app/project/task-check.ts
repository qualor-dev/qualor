import type { TaskCheckResult } from '../api/types';
import type { ScmProvider } from '../shared/scm-provider';

/*
 * What the Task check card says, as pure functions of the REST answer. The words match the ones the
 * summary comment uses (server/src/taskcheck/render.ts), with U+0027 apostrophes as the UI's other
 * messages have. $localize has no ICU plural, so each plural here is two ids (`.one` and `.many`).
 */

type Row = TaskCheckResult['rows'][number];
type Source = TaskCheckResult['tasks'][number]['source'];

/** The card a person sees for an answer; `hidden` leaves the test protection panel alone. */
export type CardState =
  | 'done'
  | 'running'
  | 'nothing'
  | 'not_read'
  | 'skipped'
  | 'not_finished'
  | 'off'
  | 'paused'
  | 'none'
  | 'hidden';

export function cardState(a: TaskCheckResult): CardState {
  switch (a.status) {
    case 'done':
      return 'done';
    case 'pending':
      return 'running';
    case 'none':
      return 'none';
    case 'off':
      if (!a.adminHint) return 'hidden';
      // A lapsed consent: Settings → AI says Paused for it too.
      return a.reason === 'task_check_consent' ? 'paused' : 'off';
    case 'failed':
      return 'not_finished';
    case 'skipped':
      switch (a.reason) {
        case 'inactive':
        case 'closed':
          return 'hidden';
        case 'task_not_read':
          return 'not_read';
        case 'nothing_to_check':
        case 'task_names_nothing':
          return 'nothing';
        default:
          return 'skipped';
      }
  }
}

/** The state word after "Task check ·" in the head; null where the head is "Task check" alone. */
export function stateWord(state: CardState): string | null {
  switch (state) {
    case 'running':
      return $localize`:@@taskCheck.card.state.running:Running`;
    case 'nothing':
      return $localize`:@@taskCheck.card.state.nothing:Nothing to check`;
    case 'not_read':
      return $localize`:@@taskCheck.card.state.notRead:Task not read`;
    case 'skipped':
      return $localize`:@@taskCheck.card.state.skipped:Skipped`;
    case 'not_finished':
      return $localize`:@@taskCheck.card.state.notFinished:Not finished`;
    case 'off':
      return $localize`:@@taskCheck.card.state.off:Off`;
    case 'paused':
      return $localize`:@@taskCheck.card.state.paused:Paused`;
    default:
      return null;
  }
}

/** "pull request" on GitHub and Azure DevOps, "merge request" on GitLab and while unknown (U27). */
export function requestWord(a: TaskCheckResult): string {
  const words: Record<ScmProvider, () => string> = {
    gitlab: () => $localize`:@@taskCheck.card.request.merge:merge request`,
    github: () => $localize`:@@taskCheck.card.request.pull:pull request`,
    azure: () => $localize`:@@taskCheck.card.request.pull:pull request`,
    forgejo: () => $localize`:@@taskCheck.card.request.pull:pull request`,
  };
  return (a.provider === null ? words.gitlab : words[a.provider])();
}

/** How a task is linked to the request, with Jira's branch-name key when Jira was ticked (U27). */
function linkHint(a: TaskCheckResult): string {
  const hint =
    a.provider === 'azure'
      ? $localize`:@@taskCheck.card.hint.azure:link a work item to the pull request`
      : $localize`:@@taskCheck.card.hint.closes:write “Closes #12” in the description`;
  return a.jira
    ? $localize`:@@taskCheck.card.hint.jira:${hint}:hint: or put the Jira key in the branch name`
    : hint;
}

function sourceName(source: Source): string {
  switch (source) {
    case 'github':
      return 'GitHub';
    case 'gitlab':
      return 'GitLab';
    case 'azure':
      return 'Azure DevOps';
    case 'jira':
      return 'Jira';
  }
}

/** The name of the place a task page is opened in ("Open in Azure Boards"). */
export function openIn(source: Source): string {
  const place = source === 'azure' ? 'Azure Boards' : sourceName(source);
  return $localize`:@@taskCheck.card.openIn:Open in ${place}:place:`;
}

/** The first line of the headline: how many requirements (or statements) are tested. */
function headlineMain(total: number, tested: number, description: boolean): string {
  if (description) {
    return total === 1
      ? $localize`:@@taskCheck.card.headline.statement.one:${tested}:tested: of 1 statement is tested`
      : $localize`:@@taskCheck.card.headline.statement.many:${tested}:tested: of ${total}:total: statements are tested`;
  }
  return total === 1
    ? $localize`:@@taskCheck.card.headline.requirement.one:${tested}:tested: of 1 requirement is tested`
    : $localize`:@@taskCheck.card.headline.requirement.many:${tested}:tested: of ${total}:total: requirements are tested`;
}

/** The parts of the second line: what is not tested, each part only when its count is above 0. */
function headlineRest(c: TaskCheckResult['counts']): string[] {
  const { doneNoTest, partlyDone, notFound, cantCheck } = c;
  const rest: string[] = [];
  if (doneNoTest > 0) {
    rest.push(
      doneNoTest === 1
        ? $localize`:@@taskCheck.card.rest.doneNoTest.one:1 is done without a test`
        : $localize`:@@taskCheck.card.rest.doneNoTest.many:${doneNoTest}:count: are done without a test`,
    );
  }
  if (partlyDone > 0) {
    rest.push(
      partlyDone === 1
        ? $localize`:@@taskCheck.card.rest.partlyDone.one:1 is partly done`
        : $localize`:@@taskCheck.card.rest.partlyDone.many:${partlyDone}:count: are partly done`,
    );
  }
  if (notFound > 0) {
    rest.push(
      notFound === 1
        ? $localize`:@@taskCheck.card.rest.notFound.one:1 is not in this change`
        : $localize`:@@taskCheck.card.rest.notFound.many:${notFound}:count: are not in this change`,
    );
  }
  if (cantCheck > 0) {
    rest.push(
      $localize`:@@taskCheck.card.rest.cantCheck:${cantCheck}:count: can't be checked from code`,
    );
  }
  return rest;
}

/** The two lines of the headline: how many requirements are tested, then what is left. */
export function headline(a: TaskCheckResult): { main: string; rest: string } {
  const main = headlineMain(a.counts.requirements, a.counts.tested, a.subject === 'description');
  return { main, rest: headlineRest(a.counts).join(' · ') };
}

/** The label of a row's status. */
export function statusLabel(status: Row['status']): string {
  switch (status) {
    case 'tested':
      return $localize`:@@taskCheck.card.status.tested:Tested`;
    case 'done_no_test':
      return $localize`:@@taskCheck.card.status.doneNoTest:Done, no test`;
    case 'partly_done':
      return $localize`:@@taskCheck.card.status.partlyDone:Partly done`;
    case 'not_found':
      return $localize`:@@taskCheck.card.status.notFound:Not found`;
    case 'cant_check':
      return $localize`:@@taskCheck.card.status.cantCheck:Can't check from code`;
  }
}

/** The badge class of a status. */
export function statusBadge(status: Row['status']): string {
  switch (status) {
    case 'tested':
      return 'badge badge-passed';
    case 'done_no_test':
    case 'partly_done':
      return 'badge badge-medium';
    case 'not_found':
      return 'badge badge-failed';
    case 'cant_check':
      return 'badge';
  }
}

/** The number a row shows: the requirement id's number (`r4` shows as `4`, R6). */
export function rowNumber(id: string): string {
  return id.replace(/^r/, '');
}

function upperFirst(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** What Qualor measured for a row: a test exists or not, and whether its lines are covered. */
export function measuredText(row: Row, coverageKnown: boolean): string {
  const parts: string[] = [];
  if (row.measured.testFound === true) {
    parts.push($localize`:@@taskCheck.card.measured.testExists:test exists`);
  } else if (row.measured.testFound === false) {
    parts.push(
      row.notes.includes('test_not_readable')
        ? $localize`:@@taskCheck.card.measured.testUnreadable:test file not readable`
        : $localize`:@@taskCheck.card.measured.testMissing:test not found`,
    );
  }
  const coverage = row.measured.coverage;
  if (coverage !== null) {
    if (!coverageKnown || coverage === 'unknown') {
      parts.push($localize`:@@taskCheck.card.measured.unknown:coverage unknown`);
    } else if (coverage === 'covered') {
      parts.push($localize`:@@taskCheck.card.measured.covered:lines covered`);
    } else if (coverage === 'uncovered') {
      parts.push($localize`:@@taskCheck.card.measured.uncovered:lines not covered`);
    } else {
      parts.push($localize`:@@taskCheck.card.measured.partly:lines partly covered`);
    }
  }
  return parts.length === 0 ? '—' : upperFirst(parts.join(' · '));
}

/** The reason words of the "Not read" note (the words the comment uses). */
export function notReadReasonWords(reason: TaskCheckResult['notRead'][number]['reason']): string {
  switch (reason) {
    case 'outside_repository':
      return $localize`:@@taskCheck.card.notReadWords.outside:outside this repository`;
    case 'confidential':
      return $localize`:@@taskCheck.card.notReadWords.confidential:confidential`;
    case 'restricted':
      return $localize`:@@taskCheck.card.notReadWords.restricted:visible to fewer people`;
    case 'jira_not_allowed':
      return $localize`:@@taskCheck.card.notReadWords.jiraNotAllowed:not an allowed Jira project`;
    case 'no_jira_connection':
      return $localize`:@@taskCheck.card.notReadWords.noJira:no Jira connection`;
    case 'over_limit':
      return $localize`:@@taskCheck.card.notReadWords.overLimit:over the limit of 3 tasks`;
    case 'no_permission':
      return $localize`:@@taskCheck.card.notReadWords.noPermission:no access`;
    case 'not_found':
      return $localize`:@@taskCheck.card.notReadWords.notFound:not found`;
    case 'timeout':
      return $localize`:@@taskCheck.card.notReadWords.timeout:no answer in time`;
    case 'unavailable':
      return $localize`:@@taskCheck.card.notReadWords.unavailable:could not be reached`;
  }
}

function notReadEntryText(a: TaskCheckResult, entry: TaskCheckResult['notRead'][number]): string {
  const key = entry.key;
  const source = sourceName(entry.source);
  const request = requestWord(a);
  switch (entry.reason) {
    case 'no_permission':
      return entry.source === 'jira'
        ? $localize`:@@taskCheck.card.notRead.jiraNoPermission:Jira does not show ${key}:key: to the account Qualor uses. Give that account access to the Jira project, then push again or press Check again.`
        : $localize`:@@taskCheck.card.notRead.noPermission:${source}:source: does not show ${key}:key: to the account Qualor uses. Give that account access, then push again or press Check again.`;
    case 'outside_repository':
      return $localize`:@@taskCheck.card.notRead.outside:${key}:key: belongs to another repository, so Task check does not read it.`;
    case 'confidential':
      return $localize`:@@taskCheck.card.notRead.confidential:${key}:key: is confidential, so Task check does not read it.`;
    case 'restricted':
      return $localize`:@@taskCheck.card.notRead.restricted:${key}:key: is visible to fewer people than this ${request}:request:, so Task check does not read it.`;
    case 'over_limit':
      return $localize`:@@taskCheck.card.notRead.overLimit:${key}:key: is over the limit of 3 tasks, so Task check does not read it.`;
    case 'jira_not_allowed':
      return $localize`:@@taskCheck.card.notRead.jiraNotAllowed:${key}:key: is in a Jira project Task check may not read. An organisation admin can add the project in Settings → AI.`;
    case 'no_jira_connection':
      return $localize`:@@taskCheck.card.notRead.noJira:This ${request}:request: names a Jira key, but the organisation has no Jira connection.`;
    case 'not_found':
      return $localize`:@@taskCheck.card.notRead.notFound:${source}:source: has no task ${key}:key:. Correct the key, then push again.`;
    case 'timeout':
      return $localize`:@@taskCheck.card.notRead.timeout:${source}:source: did not answer in time. Press Check again.`;
    case 'unavailable':
      return $localize`:@@taskCheck.card.notRead.unavailable:Qualor could not reach ${source}:source:. Press Check again.`;
  }
}

function problemText(a: TaskCheckResult, problem: TaskCheckResult['problems'][number]): string {
  const source = sourceName(problem.source);
  const request = requestWord(a);
  switch (problem.reason) {
    case 'no_permission':
      return problem.source === 'github' // provider-guard: only the GitHub App has an Issues permission
        ? $localize`:@@taskCheck.card.problem.githubNoPermission:The GitHub App cannot read issues. Give it the Issues: read-only permission, then press Check again.`
        : $localize`:@@taskCheck.card.problem.noPermission:${source}:source: does not let Qualor read the linked tasks. Check the connection's permissions, then press Check again.`;
    case 'no_jira_connection':
      return $localize`:@@taskCheck.card.problem.noJira:This ${request}:request: names a Jira key, but the organisation has no Jira connection.`;
    case 'timeout':
      return $localize`:@@taskCheck.card.problem.timeout:${source}:source: did not answer in time. Press Check again.`;
    case 'unavailable':
      return $localize`:@@taskCheck.card.problem.unavailable:Qualor could not reach ${source}:source:. Press Check again.`;
    case 'unsupported':
      return '';
  }
}

/**
 * Why no task was read: the first task that was not read, otherwise the first source problem that
 * is not `unsupported` (U10). Empty when there is none.
 */
export function notReadText(a: TaskCheckResult): string {
  const entry = a.notRead[0];
  if (entry !== undefined) return notReadEntryText(a, entry);
  const problem = a.problems.find((p) => p.reason !== 'unsupported');
  return problem === undefined ? '' : problemText(a, problem);
}

/** A link a state offers: a page of the app, or documentation. */
export type TaskCheckLink =
  | { kind: 'route'; path: string; fragment: string | null; label: string }
  | { kind: 'external'; href: string; label: string };

/** The link of an admin who may switch Task check on, or confirm it after the provider changed. */
export function switchOnLink(a: TaskCheckResult): TaskCheckLink {
  return {
    kind: 'route',
    path: '/settings/ai-review',
    fragment: 'task-check',
    label:
      a.reason === 'task_check_consent'
        ? $localize`:@@taskCheck.card.link.confirm:Confirm in Settings → AI`
        : $localize`:@@taskCheck.card.link.switchOn:Switch on in Settings → AI`,
  };
}

/** Where a "Task not read" answer sends the person, if anywhere. */
export function notReadLink(a: TaskCheckResult): TaskCheckLink | null {
  const entry = a.notRead[0];
  const problem =
    entry === undefined ? a.problems.find((p) => p.reason !== 'unsupported') : undefined;
  if (entry?.reason === 'jira_not_allowed') {
    return {
      kind: 'route',
      path: '/settings/ai-review',
      fragment: 'task-check',
      label: $localize`:@@taskCheck.card.link.ai:Settings → AI`,
    };
  }
  const source = entry?.source ?? problem?.source;
  if (source === 'jira') {
    return {
      kind: 'route',
      path: '/settings/jira',
      fragment: null,
      label: $localize`:@@taskCheck.card.link.jira:Settings → Jira`,
    };
  }
  const githubApp = problem?.source === 'github'; // provider-guard: only the GitHub App has an Issues permission
  if (githubApp && problem?.reason === 'no_permission') {
    return {
      kind: 'external',
      href: 'https://qualor.dev/docs/github',
      label: $localize`:@@taskCheck.card.link.githubApp:GitHub App permissions`,
    };
  }
  return null;
}

/** The sentence of a skipped check. */
export function skippedText(a: TaskCheckResult): string {
  const request = requestWord(a);
  switch (a.reason) {
    case 'draft':
      return $localize`:@@taskCheck.card.skip.draft:This ${request}:request: is a draft. Task check runs when it is marked ready.`;
    case 'budget_spent':
      return a.detail === 'share_too_small'
        ? $localize`:@@taskCheck.card.skip.shareTooSmall:Tokens per review is below 20 480, so Task check's share is less than one answer of the model. An organisation admin can raise it in Settings → AI.`
        : $localize`:@@taskCheck.card.skip.budget:Today's AI review budget is used up. Task check runs again with the next push.`;
    case 'no_snapshot':
      return $localize`:@@taskCheck.card.skip.noSnapshot:No code came with this analysis for AI review, so Task check could not run. It runs again with the next push.`;
    case 'snapshot_rejected':
      return $localize`:@@taskCheck.card.skip.snapshotRejected:Qualor refused the code the scanner sent for AI review, so Task check could not run. It runs again with the next push.`;
    case 'nothing_to_check': {
      const hint = linkHint(a);
      return $localize`:@@taskCheck.card.skip.nothing:No task is linked to this ${request}:request:, and it has no description. To link a task, ${hint}:hint:.`;
    }
    case 'task_names_nothing': {
      const keys = a.tasks.map((task) => task.key).join(', ');
      return keys === ''
        ? $localize`:@@taskCheck.card.skip.namesNothingNoKey:The task names nothing Qualor can check in code.`
        : $localize`:@@taskCheck.card.skip.namesNothing:The task ${keys}:keys: names nothing Qualor can check in code.`;
    }
    case 'task_not_read': {
      const why = notReadText(a);
      return why === ''
        ? $localize`:@@taskCheck.card.skip.notReadFallback:Task check could not read the task.`
        : why;
    }
    default:
      return $localize`:@@taskCheck.card.skip.default:Task check did not run.`;
  }
}

/** Why a check did not finish, as the sentence's lead; the unknown reasons read as internal. */
function failedWhy(a: TaskCheckResult): string {
  const request = requestWord(a);
  switch (a.reason) {
    case 'provider_error':
      return $localize`:@@taskCheck.card.why.providerError:the AI provider did not answer`;
    case 'bad_answer':
      return $localize`:@@taskCheck.card.why.badAnswer:the AI's answer could not be read`;
    case 'time_limit':
      return $localize`:@@taskCheck.card.why.timeLimit:it ran out of time`;
    case 'masking_failed':
      return $localize`:@@taskCheck.card.why.maskingFailed:secrets in the task could not be masked in time`;
    case 'no_connection':
      return $localize`:@@taskCheck.card.why.noConnection:the project has no connection to its repository host`;
    case 'merge_request_unreadable':
      return $localize`:@@taskCheck.card.why.unreadable:Qualor could not read the ${request}:request:`;
    default:
      return $localize`:@@taskCheck.card.why.internal:an internal error stopped it`;
  }
}

/** The sentence of a check that did not finish. */
export function failedText(a: TaskCheckResult): string {
  const why = upperFirst(failedWhy(a));
  return $localize`:@@taskCheck.card.failed:${why}:why:. Task check runs again with the next push.`;
}

/** The sentence under the state word, for every state but a done check. */
export function stateText(a: TaskCheckResult, state: CardState): string {
  switch (state) {
    case 'running':
      return $localize`:@@taskCheck.card.running:Qualor is reading the task and the change. It usually takes a minute or two. The quality gate does not wait for it.`;
    case 'paused':
      return $localize`:@@taskCheck.card.consent:Task check is paused: the AI provider or its models changed since it was switched on.`;
    case 'off':
      return $localize`:@@taskCheck.card.off:Task check shows which requirements of the task this change implements and tests.`;
    case 'none':
      return $localize`:@@taskCheck.card.none:Task check did not run for this analysis.`;
    case 'not_finished':
      return failedText(a);
    case 'nothing':
    case 'not_read':
    case 'skipped':
      return skippedText(a);
    default:
      return '';
  }
}

/** The "No task linked" line's request, and the note under a description check. */
export function descriptionLine(a: TaskCheckResult): string {
  const request = requestWord(a);
  return $localize`:@@taskCheck.card.description.line:No task linked · Checked against the ${request}:request:'s description`;
}

export function descriptionNote(a: TaskCheckResult): string {
  const hint = linkHint(a);
  return $localize`:@@taskCheck.card.description.note:The description is the author's own words, so this check is weaker than a check against a task. To link a task, ${hint}:hint:.`;
}

function lineRange(start: number, end: number): string {
  return `${start}–${end}`;
}

/** "src/a.ts, lines 18–20", or "src/a.ts, line 18" for one line. */
export function codePlace(path: string, start: number, end: number): string {
  if (start === end)
    return $localize`:@@taskCheck.card.place.line:${path}:path:, line ${start}:line:`;
  const range = lineRange(start, end);
  return $localize`:@@taskCheck.card.place.lines:${path}:path:, lines ${range}:range:`;
}

/** "No test runs lines 18–20." or "No test runs line 18." */
export function noTestRuns(start: number, end: number): string {
  if (start === end)
    return $localize`:@@taskCheck.card.noTestRuns.line:No test runs line ${start}:line:.`;
  const range = lineRange(start, end);
  return $localize`:@@taskCheck.card.noTestRuns.lines:No test runs lines ${range}:range:.`;
}

/** Whether `line` is in one of the `[start, end]` ranges. */
export function inRanges(ranges: readonly (readonly [number, number])[], line: number): boolean {
  return ranges.some(([start, end]) => line >= start && line <= end);
}

/** The last path segment. */
export function basename(path: string): string {
  const cut = path.lastIndexOf('/');
  return cut < 0 ? path : path.slice(cut + 1);
}

/**
 * What the card says when Check again is refused for pressing it too often (U31). `retryAfter` is
 * the answer's seconds; without a readable one only the limit is said.
 */
export function limitedText(a: TaskCheckResult, retryAfter: number | null): string {
  const request = requestWord(a);
  if (retryAfter === null) {
    return $localize`:@@taskCheck.card.limited:Check again is limited per ${request}:request:.`;
  }
  const minutes = Math.max(1, Math.ceil(retryAfter / 60));
  return minutes === 1
    ? $localize`:@@taskCheck.card.limited.one:Check again is limited per ${request}:request:. Try again in 1 minute.`
    : $localize`:@@taskCheck.card.limited.many:Check again is limited per ${request}:request:. Try again in ${minutes}:minutes: minutes.`;
}

/** The line that stays when the card could no longer read a running check (R7). */
export function pollFailedText(): string {
  return $localize`:@@taskCheck.card.pollFailed:Qualor could not read the check. Reload the page to try again.`;
}

/** The line that stays when the card has polled as often as it may and the check still runs (U39). */
export function pollCappedText(): string {
  return $localize`:@@taskCheck.card.pollCapped:Task check is taking longer than usual. Reload the page to see the result.`;
}
