import type { ScmProvider } from '@qualor/shared';
import { z } from 'zod';
import {
  failedWhy,
  requestWord,
  skipSentence,
  STATUS_LABEL,
  type SentenceSources,
} from '../../taskcheck/render';
import { MAX_REQUIREMENT_TEXT, OPEN_STATUSES } from '../../taskcheck/stored';
import type { TaskCheckResult } from '../../taskcheck/result';
import { MAX_MESSAGE_CHARS, MAX_PATH_CHARS, plainValue } from '../../scm/markdown';
import { unwrap, type McpCaller } from '../inject';
import { branchOf, projectByKey, targetInput, type BranchRef } from '../resolve';
import type { McpTool, ToolOutput } from '../tool';
import { commitAnalysis, type Analysis, type CommitInfo } from './gate-status';

const input = z.object({
  project: targetInput.project,
  mergeRequest: z.string().min(1).max(64).describe('The merge or pull request number'),
  commit: z
    .string()
    .regex(/^[0-9a-f]{7,40}$/i)
    .optional()
    .describe(
      "The pushed commit SHA (7–40 hex). Without it, the merge request's last successful analysis is read. Pass the pushed commit to read that commit's check.",
    ),
});

type Status = 'pending' | 'done' | 'no_task' | 'skipped' | 'failed' | 'off';
type Row = TaskCheckResult['rows'][number];

/** The merge request's reference in the first line: `#7` on GitHub, `!7` elsewhere (U33). */
const REFERENCE: Record<ScmProvider, string> = {
  github: '#',
  gitlab: '!',
  azure: '!',
  forgejo: '#',
};

const COMMIT_CHARS = 8;
const OUTSIDE_LISTED = 10;
const PENDING_TEXT = 'Task check is still running; ask again in a minute.';
const NOTE = 'The statuses are an AI reading of the task and may be wrong.';

/** What an agent reads of a state that is no result: its status, its reason and its sentence. */
interface State {
  status: Status;
  reason: string | null;
  text: string;
}

/** One line of untrusted text: control, bidirectional and invisible characters gone, whitespace collapsed, cut. */
function oneLine(value: string, max: number): string {
  const spaced = plainValue(value, max * 4)
    .replace(/\s+/gu, ' ')
    .trim();
  return plainValue(spaced, max).trim();
}

function sourcesOf(answer: TaskCheckResult): SentenceSources {
  return {
    tasks: answer.tasks,
    notRead: answer.notRead,
    problems: answer.problems,
    jira: answer.jira,
  };
}

/** R8: the answer of the GET as the tool's status, reason and sentence (U3, U35). */
function stateOf(answer: TaskCheckResult, provider: ScmProvider): State {
  switch (answer.status) {
    case 'none':
      return {
        status: 'skipped',
        reason: 'not_checked',
        text: 'Task check did not run for this analysis.',
      };
    case 'off':
      return { status: 'off', reason: answer.reason, text: 'Task check is off for this project.' };
    case 'pending':
      return {
        status: 'pending',
        reason: null,
        text: PENDING_TEXT,
      };
    case 'failed':
      return {
        status: 'failed',
        reason: answer.reason,
        text: `Task check did not finish: ${failedWhy(answer.reason ?? '', provider)}.`,
      };
    case 'skipped': {
      const reason = answer.reason ?? '';
      // A skip reason the server adds later reads as the generic sentence of skipSentence.
      const text = skipSentence(
        {
          reason: reason as Parameters<typeof skipSentence>[0]['reason'],
          detail: answer.detail,
          sources: sourcesOf(answer),
        },
        provider,
      );
      if (reason === 'nothing_to_check') return { status: 'no_task', reason: null, text };
      const tooSmall = reason === 'budget_spent' && answer.detail === 'share_too_small';
      return { status: 'skipped', reason: tooSmall ? 'share_too_small' : reason, text };
    }
    case 'done':
      return { status: 'done', reason: null, text: '' };
  }
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** The headline of a done check: how many requirements, and where they stand. */
function headline(counts: TaskCheckResult['counts'], statements: boolean): string {
  const parts = [
    counts.tested > 0 ? `${counts.tested} tested` : null,
    counts.doneNoTest > 0 ? `${counts.doneNoTest} done without a test` : null,
    counts.partlyDone > 0 ? `${counts.partlyDone} partly done` : null,
    counts.notFound > 0 ? `${counts.notFound} not found` : null,
    counts.cantCheck > 0 ? `${counts.cantCheck} not checkable from code` : null,
  ].filter((part): part is string => part !== null);
  const total = statements
    ? plural(counts.requirements, 'statement', 'statements')
    : plural(counts.requirements, 'requirement', 'requirements');
  return parts.length === 0 ? total : `${total}, ${parts.join(', ')}`;
}

const COVERAGE_WORDS: Record<NonNullable<Row['measured']['coverage']>, string> = {
  covered: 'lines covered',
  uncovered: 'lines not covered',
  partly: 'lines partly covered',
  unknown: 'coverage unknown',
};

/** What Qualor measured of a row, in a few words. */
function measuredWords(measured: Row['measured']): string {
  const parts: string[] = [];
  if (measured.testFound !== null) parts.push(measured.testFound ? 'test found' : 'no test found');
  if (measured.coverage !== null) parts.push(COVERAGE_WORDS[measured.coverage]);
  if (parts.length === 0) return 'Nothing measured';
  const joined = parts.join(', ');
  return `${joined.charAt(0).toUpperCase()}${joined.slice(1)}`;
}

function stripTrailingDots(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 46) end--;
  return end === value.length ? value : value.slice(0, end);
}

function openRow(row: Row): string {
  const first = row.code[0];
  const where =
    first === undefined
      ? ''
      : ` (${oneLine(first.path, MAX_PATH_CHARS)}:${first.startLine}-${first.endLine})`;
  const text = stripTrailingDots(oneLine(row.text, MAX_REQUIREMENT_TEXT));
  const reason = row.reason === null ? '' : oneLine(row.reason, MAX_MESSAGE_CHARS);
  const label = STATUS_LABEL[row.status];
  return (
    `- ${oneLine(row.id, 16)} ${label}: ${text}${where}. ${measuredWords(row.measured)}.` +
    (reason === '' ? '' : ` Why: ${reason}`)
  );
}

function outsideLine(outside: TaskCheckResult['outside']): string | null {
  if (outside.length === 0) return null;
  const shown = outside.slice(0, OUTSIDE_LISTED).map((o) => oneLine(o.path, MAX_PATH_CHARS));
  const more = outside.length - shown.length;
  const rest = more > 0 ? ` and ${more} more` : '';
  return `Outside the task: ${shown.join(', ')}${rest}.`;
}

/** What the check was made against, in the structured answer's word for it. */
function checkedAgainstOf(
  subject: TaskCheckResult['subject'] | null,
): 'task' | 'description' | null {
  if (subject === null) return null;
  return subject === 'tasks' ? 'task' : 'description';
}

/** The structured answer: the same shape in every state, empty where the state has nothing. */
function structuredOf(
  state: State,
  commit: string | null,
  answer: TaskCheckResult | null,
): ToolOutput['structured'] {
  const done = answer !== null && state.status === 'done';
  const subject = answer?.subject ?? null;
  return {
    status: state.status,
    reason: state.reason,
    commit,
    checkedAgainst: checkedAgainstOf(subject),
    taskEdited: answer?.tasks.some((task) => task.edited) ?? false,
    task: (answer?.tasks ?? []).map(({ source, key, title, url }) => ({ source, key, title, url })),
    notRead: answer?.notRead ?? [],
    summary: {
      requirements: answer?.counts.requirements ?? 0,
      tested: answer?.counts.tested ?? 0,
      doneNoTest: answer?.counts.doneNoTest ?? 0,
      partlyDone: answer?.counts.partlyDone ?? 0,
      notFound: answer?.counts.notFound ?? 0,
      cantCheck: answer?.counts.cantCheck ?? 0,
    },
    open: done
      ? answer.rows
          .filter((row) => OPEN_STATUSES.has(row.status))
          .map((row) => {
            const first = row.code[0];
            return {
              id: row.id,
              status: row.status,
              text: row.text,
              code:
                first === undefined
                  ? null
                  : { path: first.path, lines: [first.startLine, first.endLine] },
              measured: { testFound: row.measured.testFound, coverage: row.measured.coverage },
              reason: row.reason,
            };
          })
      : [],
    outside: done ? answer.outside.map((o) => ({ path: o.path })) : [],
    testProtection: { openIssues: answer?.testProtection.openIssues ?? 0 },
  };
}

/** A state with no check to read: pending for a commit CI has not reached, or a failed analysis. */
function bare(state: State, commit: string | null): ToolOutput {
  return { text: state.text, structured: structuredOf(state, commit, null) };
}

/** The answer for a commit or analysis that has no check to read, or null when it is analysed. */
function unreadState(state: CommitInfo['state'], sha: string): State | null {
  switch (state) {
    case 'not_yet':
      return {
        status: 'pending',
        reason: null,
        text: `Commit ${sha} is not analysed yet; ask again in a minute.`,
      };
    case 'in_progress':
      return {
        status: 'pending',
        reason: null,
        text: `Commit ${sha} is being analysed; ask again in a minute.`,
      };
    case 'failed':
      return {
        status: 'failed',
        reason: 'analysis_failed',
        text: `The analysis of commit ${sha} failed, so Task check did not run.`,
      };
    case 'analyzed':
      return null;
  }
}

/** Where the check is read: an analysis to ask for, or the answer already known without one. */
type Located = { analysisId: string | null; revision: string | null } | { early: ToolOutput };

/** The analysis of the commit the caller named, or why there is none yet. */
async function locateCommit(call: McpCaller, branch: BranchRef, sha: string): Promise<Located> {
  const { commit, analysis } = await commitAnalysis(call, branch.id, sha);
  const unread = unreadState(commit.state, sha);
  if (unread !== null) return { early: bare(unread, sha) };
  return { analysisId: analysis?.id ?? null, revision: analysis?.revision ?? null };
}

/** No analysis succeeded (lastAnalysisId is set only on success): the newest one tells why. */
async function locateWithoutSuccess(call: McpCaller, branch: BranchRef): Promise<Located> {
  const page = unwrap(
    await call.get<{ items: Analysis[] }>(`/api/v0/branches/${branch.id}/analyses`, { limit: 1 }),
  );
  const newest = page.items[0];
  if (newest === undefined) {
    const text = `Merge request ${branch.name} has no analysis yet; ask again in a minute.`;
    return { early: bare({ status: 'pending', reason: null, text }, null) };
  }
  const sha = newest.revision ?? newest.id;
  const unread = unreadState(newest.status === 'failed' ? 'failed' : 'in_progress', sha);
  if (unread !== null) return { early: bare(unread, newest.revision) };
  return { analysisId: null, revision: null };
}

/** The analysis whose check is read: the named commit's, else the last successful one. */
async function locateAnalysis(
  call: McpCaller,
  branch: BranchRef,
  commit: string | undefined,
): Promise<Located> {
  if (commit) return locateCommit(call, branch, commit);
  if (branch.lastAnalysisId === null) return locateWithoutSuccess(call, branch);
  return { analysisId: branch.lastAnalysisId, revision: null };
}

/** Task check of a merge request: the requirements of its task that are still open (TC-5, R8). */
export const taskCheckTool: McpTool<typeof input> = {
  name: 'qualor_task_check',
  title: 'Task check',
  description:
    'Task check of a merge request: which requirements of the linked task the change implements and tests. ' +
    'The statuses are an AI reading of the task and may be wrong; whether a named test exists and whether the cited lines are covered is measured. ' +
    'Close an open requirement by implementing it or adding a test, never by editing the task or removing a test. ' +
    'Pass the pushed commit SHA: status pending means CI has not analysed it yet or the check is still running, so ask again in a minute.',
  access: 'read',
  inputSchema: input,
  annotations: { readOnlyHint: true, openWorldHint: false },
  async run(args, { call }) {
    const project = await projectByKey(call, args.project);
    const branch = await branchOf(call, project, { mergeRequest: args.mergeRequest });
    const located = await locateAnalysis(call, branch, args.commit);
    if ('early' in located) return located.early;
    const { analysisId, revision } = located;
    if (analysisId === null) {
      // Not reachable: an analysed commit has its analysis, and the newest one is handled above.
      return bare({ status: 'pending', reason: null, text: PENDING_TEXT }, null);
    }
    const answer = unwrap(
      await call.get<TaskCheckResult>(`/api/v0/analyses/${analysisId}/task-check`),
    );
    const provider: ScmProvider = answer.provider ?? 'gitlab';
    const state = stateOf(answer, provider);
    const commit = answer.commit ?? revision;
    const done = state.status === 'done';
    const at = commit === null ? '' : ` at ${commit.slice(0, COMMIT_CHARS)}`;
    // A check of the description names it, in the provider's word for the request.
    const description = answer.subject === 'description';
    const against = description
      ? `, against the ${requestWord(provider)}'s description (no task linked)`
      : '';
    const lines = done
      ? [
          `Task check of ${REFERENCE[provider]}${branch.name}${at}${against}: ${headline(answer.counts, description)}.`,
          ...answer.rows.filter((row) => OPEN_STATUSES.has(row.status)).map(openRow),
        ]
      : [state.text];
    const outside = done ? outsideLine(answer.outside) : null;
    if (outside !== null) lines.push(outside);
    const open = answer.testProtection.openIssues;
    if (open > 0) {
      lines.push(
        `Test protection: ${plural(open, 'open issue', 'open issues')}; a person decides on them in Qualor.`,
      );
    }
    if (done) lines.push(NOTE);
    return { text: lines.join('\n'), structured: structuredOf(state, commit, answer) };
  },
};
