import type { ScmProvider } from '@qualor/shared';
import type { TaskCheckFailureReason, TaskCheckSkipReason } from '../db/schema';
import { inlineProse } from '../review/render';
import { codeSpan, MAX_PATH_CHARS, MAX_VALUE_CHARS, qualorLink } from '../scm/markdown';
import {
  MAX_REQUIREMENT_TEXT,
  MAX_REQUIREMENTS,
  OPEN_STATUSES,
  rowCounts,
  type RowStatus,
  type StoredRequirements,
  type StoredRow,
  type StoredSources,
} from './stored';
import type { NotReadReason, TaskSourceKind } from './types';

/*
 * The Task check section of the summary comment, for GitLab, GitHub and Azure DevOps alike: what the
 * check of the merge request's task found, as lines of Markdown. Everything in it is Qualor's fixed
 * text, a number, a code in a code span, Qualor's own link, or an untrusted word of the task or the
 * model through `safeProse` (a task's title, a requirement's text). Paths, task keys and test names
 * are code spans. The comment never links a task's own page: its only link is Qualor's, and it is
 * left out when the branch has no URL. Nothing a task or the model wrote is more than a word to the
 * provider.
 *
 * Bounds of the untrusted words: a requirement's text is 160 characters (MAX_REQUIREMENT_TEXT, the
 * bound the prompt gives it); a task's title is 120 (a task stored by TC-3 has up to 255, which would
 * crowd the section); a path 200 and a key or a test name 100 characters (the helpers' own). The
 * stored reasons and the "outside" texts are not shown: only the places of the latter.
 *
 * The section has its own bound and gives way by whole lines: the tested list from its end and then
 * its <details>, the "Outside the task" line, then the open rows from the end, counted in a line of
 * their own. It never drops below the heading, the task line, the counts, the note with its link and
 * the commit, and shows nothing when even that does not fit.
 */

/** The heading of the section. */
export const TASK_CHECK_HEADING = '#### Task check';
/** The most bytes of the section; the summary comment as a whole has 16 KiB. */
export const TASK_CHECK_SECTION_MAX_BYTES = 3 * 1024;

/** What the section says: the state of the Task check of the analysis' merge request. */
export type TaskCheckSummaryState =
  | { kind: 'pending' }
  | {
      kind: 'skipped';
      reason: Exclude<TaskCheckSkipReason, 'inactive' | 'closed'>;
      /** The stored detail of the skip: `share_too_small` for a Tokens per review that is too small. */
      detail: string | null;
      sources: StoredSources | null;
    }
  | { kind: 'failed'; reason: TaskCheckFailureReason }
  | {
      kind: 'done';
      /** False when a newer analysis exists for the branch; the section reads the same. */
      latest: boolean;
      headSha: string;
      sources: StoredSources;
      requirements: StoredRequirements;
      rows: StoredRow[];
      outside: { path: string; text: string }[];
      /** A coverage report came with the analysis. */
      coverageKnown: boolean;
    };
type Done = Extract<TaskCheckSummaryState, { kind: 'done' }>;

/** The most characters of what a task or the model wrote, in the section. */
const TITLE_CHARS = 120;
const REQUIREMENT_CHARS = MAX_REQUIREMENT_TEXT;
/** The most "not read" tasks named in their line; the rest are counted. */
const NOT_READ_LISTED = 5;
/** How much of a commit shows. */
const COMMIT_CHARS = 12;

// ─── Qualor's fixed text ─────────────────────────────────────────────────────

interface Words {
  request: string;
  /** How a task is linked to the request, as a hint. */
  hint: string;
}
/** The example of a link, in a code span: a provider reads no reference inside one. */
const CLOSES = codeSpan('Closes #12');
const WORDS: Record<ScmProvider, Words> = {
  gitlab: { request: 'merge request', hint: `write ${CLOSES} in the description` },
  github: { request: 'pull request', hint: `write ${CLOSES} in the description` },
  azure: { request: 'pull request', hint: 'link a work item to the pull request' },
  forgejo: { request: 'pull request', hint: `write ${CLOSES} in the description` },
};

/** The provider's word for a merge request: "merge request" on GitLab, "pull request" elsewhere. */
export const requestWord = (provider: ScmProvider): string => WORDS[provider].request;

const SOURCE_NAME: Record<TaskSourceKind, string> = {
  github: 'GitHub',
  gitlab: 'GitLab',
  azure: 'Azure DevOps',
  jira: 'Jira',
};

const PENDING =
  'Task check is reading the task and the change. This comment is updated when it is done.';
const LINK_LABEL = 'Task check in Qualor →';
const SEPARATOR = ' · ';
const BREAK = '\\';
const OPEN_LABEL = '**Open:**';
const DETAILS_CLOSE = '</details>';

/** The fixed lines that hold markup, each written whole on a line of its own. */
export const TASK_CHECK_MARKUP_LINES: readonly string[] = [
  TASK_CHECK_HEADING,
  OPEN_LABEL,
  DETAILS_CLOSE,
];

/** The label of each status, as the section and the prompt for an agent write it. */
export const STATUS_LABEL: Record<RowStatus, string> = {
  tested: 'Tested',
  done_no_test: 'Done, no test',
  partly_done: 'Partly done',
  not_found: 'Not found',
  cant_check: 'Can’t check from code',
};

/** The reason words of the "Not read" line. */
const NOT_READ_WORDS: Record<NotReadReason, string> = {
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
};

const FAILED_WHY: Record<TaskCheckFailureReason, (words: Words) => string> = {
  provider_error: () => 'the AI provider did not answer',
  bad_answer: () => 'the AI’s answer could not be read',
  time_limit: () => 'it ran out of time',
  masking_failed: () => 'secrets in the task could not be masked in time',
  no_connection: () => 'the project has no connection to its repository host',
  merge_request_unreadable: (words) => `Qualor could not read the ${words.request}`,
  internal: () => 'an internal error stopped it',
};
const FAILED_OTHER = 'an internal error stopped it';

const SHARE_TOO_SMALL =
  'Tokens per review is below 20 480, so Task check’s share is less than one answer of the model. An organisation admin can raise it in Settings → AI.';

const NOTE_STATUSES = 'The statuses are an AI reading of the task and may be wrong.';
const NOTE_COVERED = 'Qualor measured that each named test exists and that the lines are covered.';
const NOTE_UNKNOWN =
  'Qualor measured that each named test exists. No coverage report came with this analysis, so whether the tests run these lines is unknown.';

// ─── Pieces ──────────────────────────────────────────────────────────────────

const bytesOf = (lines: readonly string[]): number => Buffer.byteLength(lines.join('\n'), 'utf8');

const location = (path: string, line: number): string =>
  Number.isSafeInteger(line) && line > 0 ? `${path}:${line}` : path;

const place = (path: string, line: number): string =>
  codeSpan(location(path, line), MAX_PATH_CHARS);

const key = (value: string): string => codeSpan(value, MAX_VALUE_CHARS);

/** Every line but the last ends in a hard line break, so the lines show one under the other. */
function broken(lines: readonly string[]): string[] {
  return lines.map((line, index) => (index < lines.length - 1 ? `${line}${BREAK}` : line));
}

function sourceName(source: TaskSourceKind): string {
  return Object.hasOwn(SOURCE_NAME, source) ? SOURCE_NAME[source] : 'The task tracker';
}

/** Why a task or a source was not read: the sentences the comment and the card share. */
function notReadEntrySentence(entry: StoredSources['notRead'][number], words: Words): string {
  const name = key(entry.key);
  const source = sourceName(entry.source);
  switch (entry.reason) {
    case 'no_permission':
      return entry.source === 'jira'
        ? `Jira does not show ${name} to the account Qualor uses. Give that account access to the Jira project, then push again or press Check again.`
        : `${source} does not show ${name} to the account Qualor uses. Give that account access, then push again or press Check again.`;
    case 'outside_repository':
      return `${name} belongs to another repository, so Task check does not read it.`;
    case 'confidential':
      return `${name} is confidential, so Task check does not read it.`;
    case 'restricted':
      return `${name} is visible to fewer people than this ${words.request}, so Task check does not read it.`;
    case 'over_limit':
      return `${name} is over the limit of 3 tasks, so Task check does not read it.`;
    case 'jira_not_allowed':
      return `${name} is in a Jira project Task check may not read. An organisation admin can add the project in Settings → AI.`;
    case 'no_jira_connection':
      return `This ${words.request} names a Jira key, but the organisation has no Jira connection.`;
    case 'not_found':
      return `${source} has no task ${name}. Correct the key, then push again.`;
    case 'timeout':
      return `${source} did not answer in time. Press Check again.`;
    case 'unavailable':
      return `Qualor could not reach ${source}. Press Check again.`;
    default:
      return '';
  }
}

function problemSentence(problem: StoredSources['problems'][number], words: Words): string {
  const source = sourceName(problem.source);
  switch (problem.reason) {
    case 'no_permission':
      return problem.source === 'github' // provider-guard: only the GitHub App has an Issues permission
        ? 'The GitHub App cannot read issues. Give it the Issues: read-only permission, then press Check again.'
        : `${source} does not let Qualor read the linked tasks. Check the connection’s permissions, then press Check again.`;
    case 'no_jira_connection':
      return `This ${words.request} names a Jira key, but the organisation has no Jira connection.`;
    case 'timeout':
      return `${source} did not answer in time. Press Check again.`;
    case 'unavailable':
      return `Qualor could not reach ${source}. Press Check again.`;
    default:
      return '';
  }
}

/**
 * Why no task was read, in Qualor's words: the first task that was not read, otherwise the first
 * source problem that is not `unsupported` (a field an older server lacks, which is no failure and
 * needs no sentence). Empty when there is none.
 */
export function notReadSentence(
  sources: Pick<StoredSources, 'notRead' | 'problems'>,
  provider: ScmProvider,
): string {
  const words = WORDS[provider];
  const entry = sources.notRead[0];
  if (entry !== undefined) return notReadEntrySentence(entry, words);
  const problem = sources.problems.find((p) => p.reason !== 'unsupported');
  return problem === undefined ? '' : problemSentence(problem, words);
}

/** What the skip sentences read of the stored sources: the MCP tool has these from the REST answer. */
export type SentenceSources = Pick<StoredSources, 'notRead' | 'problems' | 'jira'> & {
  tasks: readonly { key: string }[];
};

function nothingToCheck(sources: SentenceSources | null, words: Words): string {
  const jiraHint = sources?.jira === true ? ' or put the Jira key in the branch name' : '';
  return `No task is linked to this ${words.request}, and it has no description. To link a task, ${words.hint}${jiraHint}.`;
}

interface SkipFacts {
  reason: TaskCheckSkipReason;
  detail: string | null;
  sources: SentenceSources | null;
}

function skippedText(state: SkipFacts, provider: ScmProvider, words: Words): string {
  switch (state.reason) {
    case 'draft':
      return `This ${words.request} is a draft. Task check runs when it is marked ready.`;
    case 'budget_spent':
      return state.detail === 'share_too_small'
        ? SHARE_TOO_SMALL
        : 'Today’s AI review budget is used up. Task check runs again with the next push.';
    case 'no_snapshot':
      return 'No code came with this analysis for AI review, so Task check could not run. It runs again with the next push.';
    case 'snapshot_rejected':
      return 'Qualor refused the code the scanner sent for AI review, so Task check could not run. It runs again with the next push.';
    case 'nothing_to_check':
      return nothingToCheck(state.sources, words);
    case 'task_names_nothing': {
      const keys = (state.sources?.tasks ?? []).map((task) => key(task.key)).join(', ');
      const listed = keys === '' ? '' : ` ${keys}`;
      return `The task${listed} names nothing Qualor can check in code.`;
    }
    case 'task_not_read': {
      const why = state.sources === null ? '' : notReadSentence(state.sources, provider);
      return why === ''
        ? 'Task check could not read the task.'
        : `Task check could not read the task: ${why}`;
    }
    default:
      return 'Task check did not run.';
  }
}

/** The sentence for a skipped check, in Qualor's words: the comment and the MCP tool share it; the card has its own copy. */
export function skipSentence(facts: SkipFacts, provider: ScmProvider): string {
  return skippedText(facts, provider, WORDS[provider]);
}

/** Why a check did not finish (`${why}`), in Qualor's words; an unknown reason reads as an internal error. */
export function failedWhy(reason: string, provider: ScmProvider): string {
  return Object.hasOwn(FAILED_WHY, reason)
    ? FAILED_WHY[reason as TaskCheckFailureReason](WORDS[provider])
    : FAILED_OTHER;
}

// ─── The done section ────────────────────────────────────────────────────────

function taskLines(state: Done, words: Words): string[] {
  const { sources } = state;
  const lines: string[] = [];
  if (sources.subject === 'description') {
    lines.push(
      `No task linked: checked against the ${words.request}’s description, the author’s own words.`,
    );
  } else if (sources.tasks.length > 0) {
    const tasks = sources.tasks.map((task) => {
      const title = inlineProse(task.title, TITLE_CHARS);
      const edited = task.edited ? ' (edited since the previous check)' : '';
      const titled = title === '' ? '' : ` ${title}`;
      return `${key(task.key)}${titled}${edited}`;
    });
    lines.push(`${sources.tasks.length > 1 ? 'Tasks' : 'Task'}: ${tasks.join(SEPARATOR)}`);
  }
  if (sources.notRead.length > 0) {
    const listed = sources.notRead.slice(0, NOT_READ_LISTED).map((entry) => {
      const reason = Object.hasOwn(NOT_READ_WORDS, entry.reason)
        ? NOT_READ_WORDS[entry.reason]
        : 'not read';
      return `${key(entry.key)} (${reason})`;
    });
    const more = sources.notRead.length - listed.length;
    const rest = more > 0 ? ` and ${more} more` : '';
    lines.push(`Not read: ${listed.join(', ')}${rest}`);
  }
  return lines;
}

function countsLine(state: Done): string {
  const counts = rowCounts(state.rows);
  const parts: string[] = [];
  if (counts.tested > 0) parts.push(`${counts.tested} tested`);
  if (counts.doneNoTest > 0) parts.push(`${counts.doneNoTest} done without a test`);
  if (counts.partlyDone > 0) parts.push(`${counts.partlyDone} partly done`);
  if (counts.notFound > 0) parts.push(`${counts.notFound} not found`);
  if (counts.cantCheck > 0) parts.push(`${counts.cantCheck} not checkable from code`);
  const label = state.sources.subject === 'description' ? 'Statements' : 'Requirements';
  return `${label}: ${parts.length === 0 ? 'none checked' : parts.join(SEPARATOR)}`;
}

function requirementText(state: Done, row: StoredRow): string {
  const item = state.requirements.items.find((candidate) => candidate.id === row.id);
  const text = item === undefined ? '' : inlineProse(item.text, REQUIREMENT_CHARS);
  return text === '' ? row.id : text;
}

function openItem(state: Done, row: StoredRow): string {
  const label = Object.hasOwn(STATUS_LABEL, row.status) ? STATUS_LABEL[row.status] : row.status;
  const parts = [`**${label}**`, requirementText(state, row)];
  const code = row.code[0];
  if (code !== undefined) parts.push(place(code.path, code.startLine));
  return `- ${parts.join(SEPARATOR)}`;
}

function testedItem(state: Done, row: StoredRow): string {
  const parts = [requirementText(state, row)];
  const code = row.code[0];
  if (code !== undefined) parts.push(place(code.path, code.startLine));
  const test = row.tests[0];
  if (test !== undefined) parts.push(`test ${key(test.name)}`);
  return `- ${parts.join(SEPARATOR)}`;
}

function outsideLine(outside: Done['outside']): string | null {
  const paths = [...new Set(outside.map((entry) => entry.path))];
  if (paths.length === 0) return null;
  return `Outside the task: ${paths.map((path) => codeSpan(path, MAX_PATH_CHARS)).join(', ')}`;
}

function doneSection(
  state: Done,
  provider: ScmProvider,
  branchUrl: string | null,
  maxBytes: number,
): string[] {
  const words = WORDS[provider];
  const header = broken([
    ...taskLines(state, words),
    countsLine(state),
    ...(state.requirements.more
      ? [`The task lists more requirements; Qualor checked the first ${MAX_REQUIREMENTS}.`]
      : []),
  ]);
  const open = state.rows
    .filter((row) => OPEN_STATUSES.has(row.status))
    .map((row) => openItem(state, row));
  const tested = state.rows.filter((row) => row.status === 'tested');
  const testedItems = tested.map((row) => testedItem(state, row));
  const outside = outsideLine(state.outside);
  const link = qualorLink(LINK_LABEL, branchUrl);
  // Only a row that names a test has a measured test to claim.
  const namesTest = state.rows.some((row) => row.tests.length > 0);
  const measured = state.coverageKnown ? NOTE_COVERED : NOTE_UNKNOWN;
  const note = namesTest ? `${NOTE_STATUSES} ${measured}` : NOTE_STATUSES;
  const footer = broken([
    link === null ? note : `${note}${SEPARATOR}${link}`,
    ...(state.headSha === ''
      ? []
      : [`Checked commit: ${codeSpan(state.headSha.slice(0, COMMIT_CHARS))}`]),
  ]);

  const assemble = (testedShown: number, withOutside: boolean, openShown: number): string[] => {
    const blocks: string[][] = [header];
    if (openShown > 0) blocks.push([OPEN_LABEL, '', ...open.slice(0, openShown)]);
    if (openShown < open.length) {
      blocks.push([`…and ${open.length - openShown} more open in Qualor`]);
    }
    if (testedShown > 0) {
      blocks.push([
        `<details><summary>${tested.length} tested</summary>`,
        '',
        ...testedItems.slice(0, testedShown),
        '',
        DETAILS_CLOSE,
      ]);
    }
    if (withOutside && outside !== null) blocks.push([outside]);
    blocks.push(footer);
    return [TASK_CHECK_HEADING, ...blocks.flatMap((block) => ['', ...block])];
  };

  // In the order space gives way: the tested lines from the end, then their <details>, the
  // "Outside the task" line, the open rows from the end.
  for (let shown = testedItems.length; shown >= 0; shown -= 1) {
    const lines = assemble(shown, true, open.length);
    if (bytesOf(lines) <= maxBytes) return lines;
  }
  for (let listed = open.length; listed >= 0; listed -= 1) {
    const lines = assemble(0, false, listed);
    if (bytesOf(lines) <= maxBytes) return lines;
  }
  return [];
}

// ─── The section ─────────────────────────────────────────────────────────────

/**
 * The Task check section for the summary comment, as lines: its heading and the state of the check
 * in Qualor's words, at most `maxBytes` (no lines at all when not even its smallest form fits). A
 * state this code does not know shows nothing. `branchUrl` is Qualor's page of the branch, or null
 * when the server has no public URL: the link is then left out.
 */
export function taskCheckSection(
  state: TaskCheckSummaryState,
  provider: ScmProvider,
  branchUrl: string | null,
  maxBytes: number,
): string[] {
  const words = WORDS[provider];
  const link = qualorLink(LINK_LABEL, branchUrl);
  const withLink = (text: string): string => (link === null ? text : `${text}${SEPARATOR}${link}`);
  let lines: string[];
  switch (state.kind) {
    case 'pending':
      lines = [TASK_CHECK_HEADING, '', PENDING];
      break;
    case 'skipped': {
      const text = skippedText(state, provider, words);
      lines = [TASK_CHECK_HEADING, '', state.reason === 'task_not_read' ? withLink(text) : text];
      break;
    }
    case 'failed': {
      const why = failedWhy(state.reason, provider);
      lines = [
        TASK_CHECK_HEADING,
        '',
        withLink(`Task check did not finish: ${why}. It runs again with the next push.`),
      ];
      break;
    }
    case 'done':
      return doneSection(state, provider, branchUrl, maxBytes);
    default:
      return [];
  }
  return bytesOf(lines) <= maxBytes ? lines : [];
}
