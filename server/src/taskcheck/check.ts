import { createHash } from 'node:crypto';
import type { ReviewContext } from '../review/context';
import { REVIEW_OUTPUT_TOKENS } from '../review/pipeline';
import type { FileFacts } from './facts';
import { listRequirements, type Converse, type TaskText } from './requirements';
import type { CitedFile, StoredRequirements, StoredRow, StoredSources } from './stored';
import { traceData, traceRequirements, type TraceClaim } from './trace';
import type { TaskSources } from './types';
import { sha256Of, verifyClaims, type VerifyInput } from './verify';
import type { TaskCheckView } from './view';

/** What the check needs of the world to judge the claims: the snapshot, the changes and the scan. */
export interface VerifyIo {
  snapshotText: VerifyInput['snapshotText'];
  /** The head file's text as the snapshot stores it, never masked or sent; null when it has none. */
  storedText(path: string): Promise<string | null>;
  changedLines: VerifyInput['changedLines'];
  excluded: VerifyInput['excluded'];
  /** Asked once, for the cited code and test paths. */
  facts(paths: readonly string[]): Promise<ReadonlyMap<string, FileFacts>>;
  coverageKnown: boolean;
}

export interface CheckInput {
  sources: TaskSources;
  /** Jira projects were ticked; stored as `sources.jira`. */
  jiraTicked: boolean;
  /** The merge request's previous check that is done, if any. */
  previous: TaskCheckView | null;
  /** The newest listing of the merge request, whatever its check's status: where ids come from (K49). */
  ids: StoredRequirements | null;
  /** The check's own context (`checkContext`). */
  context: ReviewContext;
  diffDigest: string;
  verify: VerifyIo;
  converse: Converse;
  /** The check's share of Tokens per review (`taskCheckAllowance`), before the day's budget caps it. */
  share: number;
  /** What the check may spend: its share, no more than the day has left. */
  tokenBudget: number;
  providerKey: string | null;
  deadline: number;
  /**
   * Trace again even when the previous check asked the same of the same diff: "Check again"
   * (taskcheck/job.ts). The requirements of an unchanged task are still reused (R5).
   */
  freshTrace: boolean;
}

export type CheckOutcome =
  | {
      kind: 'done';
      sources: StoredSources;
      requirements: StoredRequirements;
      rows: StoredRow[];
      outside: { path: string; text: string }[];
      carriedFrom: string | null;
      /** The digest of the checked changes and whether coverage was known: the next check compares them. */
      diffDigest: string;
      coverageKnown: boolean;
    }
  | {
      kind: 'skipped';
      reason: 'nothing_to_check' | 'task_names_nothing' | 'task_not_read' | 'budget_spent';
      detail: string | null;
      sources: StoredSources | null;
    }
  | {
      kind: 'failed';
      reason:
        | 'provider_error'
        | 'bad_answer'
        | 'time_limit'
        | 'masking_failed'
        | 'no_connection'
        | 'merge_request_unreadable';
      sources: StoredSources | null;
    }
  /** The server is stopping: the check is neither done nor failed. */
  | { kind: 'stopped' };

const MAX_STORED_NOT_READ = 20;
const MAX_STORED_PROBLEMS = 4;

/** The hash of a task as the sources are read: its title and its text. */
const hashOf = (title: string, text: string): string =>
  createHash('sha256').update(`${title}\n${text}`, 'utf8').digest('hex');

/** The hash of each text the previous check read, by key ('' for the description). */
function previousShas(previous: TaskCheckView | null): Map<string, string> {
  const shas = new Map<string, string>();
  const sources = previous?.sources ?? null;
  if (sources === null) return shas;
  for (const task of sources.tasks) shas.set(task.key, task.sha256);
  if (sources.subject === 'description' && sources.description !== null) {
    shas.set('', sources.description.sha256);
  }
  return shas;
}

/** The sha256 of a head file's stored text, by path; null for a file with none. */
type FileSha = (path: string) => Promise<string | null>;

/** The sha256 of each head file's stored text, read once a path. */
function fileShas(io: VerifyIo): FileSha {
  const shas = new Map<string, Promise<string | null>>();
  return (path) => {
    let sha = shas.get(path);
    if (sha === undefined) {
      sha = io.storedText(path).then((text) => (text === null ? null : sha256Of(text)));
      shas.set(path, sha);
    }
    return sha;
  };
}

/** The files a claim cites: its code, then its named tests, each once. */
function claimPaths(claim: Pick<TraceClaim, 'code' | 'tests'>): string[] {
  return [...new Set([...claim.code.map((c) => c.path), ...claim.tests.map((t) => t.path)])];
}

/** Every file the row's claim cites has the content now that it had when the row was verified. */
async function unchangedFiles(row: StoredRow, shaOf: FileSha): Promise<boolean> {
  if (row.cited === undefined) return false;
  const verified = new Map(row.cited.map((file) => [file.path, file.sha256]));
  for (const path of claimPaths(row.claim)) {
    if (!verified.has(path) || verified.get(path) !== (await shaOf(path))) return false;
  }
  return true;
}

/**
 * The previous check's claims, rebuilt from its rows, when this check asks the same of the same
 * diff and every file they cite is unchanged since they were verified (N7): a rebase can move or
 * change a file outside the diff.
 */
async function reusableTrace(
  previous: TaskCheckView | null,
  requirements: StoredRequirements,
  diffDigest: string,
  shaOf: FileSha,
): Promise<{ claims: TraceClaim[]; outside: { path: string; text: string }[] } | null> {
  const before = previous?.requirements ?? null;
  if (previous === null || previous.status !== 'done' || before === null) return null;
  if (previous.diffDigest !== diffDigest) return null;
  const same =
    before.items.length === requirements.items.length &&
    before.items.every(
      (item, i) =>
        item.id === requirements.items[i]?.id && item.quote === requirements.items[i]?.quote,
    );
  if (!same) return null;
  const claims: TraceClaim[] = [];
  for (const item of requirements.items) {
    const row = previous.rows.find((candidate) => candidate.id === item.id);
    if (row === undefined || !(await unchangedFiles(row, shaOf))) return null;
    claims.push({
      id: row.id,
      status: row.claim.status,
      code: row.claim.code,
      tests: row.claim.tests,
      reason: row.claim.reason,
      answered: !row.notes.includes('not_answered'),
    });
  }
  return { claims, outside: previous.outside };
}

/** The paths a verification reads facts of: the cited code and the named tests. */
function citedPaths(claims: readonly TraceClaim[]): string[] {
  return [...new Set(claims.flatMap(claimPaths))];
}

/** The files the claim cites, with the content they have now (a row's `cited`). */
function citedFiles(
  claim: Pick<TraceClaim, 'code' | 'tests'>,
  shaOf: FileSha,
): Promise<CitedFile[]> {
  return Promise.all(claimPaths(claim).map(async (path) => ({ path, sha256: await shaOf(path) })));
}

/** What the first steps of a check need, which make no call. */
export type CheckStart = Pick<
  CheckInput,
  'sources' | 'jiraTicked' | 'previous' | 'ids' | 'share' | 'tokenBudget'
>;

/** What a check that goes on to its calls checks: the sources it stores, the texts, the earlier hashes. */
interface Subject {
  kept: StoredSources;
  texts: TaskText[];
  shas: Map<string, string>;
}

/**
 * The first steps of a check, which make no call. In order: a failed read fails; the subject is the
 * read tasks, else (no task was read, and either a linked task is named as not read or a source
 * reported a problem other than `unsupported`) a skip, because falling back to the description
 * would hide a broken connection (R11), else the description, else nothing to check; a budget too
 * small for one answer skips, `share_too_small` when even the share of Tokens per review is (a
 * spent day has no detail). Answers the outcome when the check ends here, else what it checks.
 */
function startOf(
  input: CheckStart,
): { kind: 'ended'; outcome: CheckOutcome } | { kind: 'subject'; subject: Subject } {
  const { sources, previous } = input;
  const ended = (outcome: CheckOutcome) => ({ kind: 'ended' as const, outcome });
  if (sources.kind === 'failed') {
    return ended({ kind: 'failed', reason: sources.code, sources: null });
  }

  const shas = previousShas(previous);
  const { mergeRequest } = sources;
  const stored = (subject: StoredSources['subject'], described: boolean): StoredSources => ({
    subject,
    tasks:
      subject === 'tasks'
        ? sources.tasks.map((task) => ({
            source: task.source,
            key: task.key,
            title: task.title,
            url: task.url,
            sha256: task.sha256,
            cut: task.cut,
            edited: shas.has(task.key) && shas.get(task.key) !== task.sha256,
          }))
        : [],
    notRead: sources.notRead.slice(0, MAX_STORED_NOT_READ),
    problems: sources.problems.slice(0, MAX_STORED_PROBLEMS),
    description: described
      ? { sha256: hashOf(mergeRequest.title, mergeRequest.description), cut: mergeRequest.cut }
      : null,
    jira: input.jiraTicked,
  });

  let subject: StoredSources['subject'];
  let texts: TaskText[];
  if (sources.tasks.length > 0) {
    subject = 'tasks';
    texts = sources.tasks.map((task) => ({
      key: task.key,
      title: task.title,
      text: task.text,
      sha256: task.sha256,
      source: 'task',
    }));
  } else {
    const broken = sources.problems.find((problem) => problem.reason !== 'unsupported');
    if (sources.notRead.length > 0 || broken !== undefined) {
      return ended({
        kind: 'skipped',
        reason: 'task_not_read',
        detail: sources.notRead[0]?.reason ?? broken?.reason ?? null,
        sources: stored('tasks', false),
      });
    }
    if (mergeRequest.description.trim() === '') {
      return ended({
        kind: 'skipped',
        reason: 'nothing_to_check',
        detail: null,
        sources: stored('description', false),
      });
    }
    subject = 'description';
    texts = [
      {
        key: '',
        title: mergeRequest.title,
        text: mergeRequest.description,
        sha256: hashOf(mergeRequest.title, mergeRequest.description),
        source: 'description',
      },
    ];
  }
  const described = subject === 'description';
  const kept = stored(subject, described);

  const oneAnswer = REVIEW_OUTPUT_TOKENS['task-requirements'];
  if (input.tokenBudget < oneAnswer) {
    // Tokens per review too small for the check's share is not a spent day: it never runs.
    const detail = input.share < oneAnswer ? 'share_too_small' : null;
    return ended({ kind: 'skipped', reason: 'budget_spent', detail, sources: kept });
  }
  return { kind: 'subject', subject: { kept, texts, shas } };
}

/**
 * The outcome of a check that ends before its first call (`startOf`), else null: the step builds
 * no context for it.
 */
export function outcomeBeforeCalls(input: CheckStart): CheckOutcome | null {
  const start = startOf(input);
  return start.kind === 'ended' ? start.outcome : null;
}

/**
 * A task check from the sources read to its outcome: its first steps, which make no call
 * (`startOf`); then the requirements are listed with a quarter of the budget and the trace gets the
 * rest, unless the previous check's is reused (N7, never for `freshTrace`, and only while the files
 * it cites are unchanged); then the claims are verified, and each row keeps the content of the files
 * its claim cites.
 */
export async function runTaskCheck(input: CheckInput): Promise<CheckOutcome> {
  const start = startOf(input);
  if (start.kind === 'ended') return start.outcome;
  const { kept, texts, shas } = start.subject;
  const { previous } = input;

  const listingBudget = Math.floor(input.tokenBudget / 4);
  const listed = await listRequirements({
    tasks: texts,
    previous: previous?.requirements ?? null,
    ids: input.ids,
    previousShas: shas,
    converse: input.converse,
    tokenBudget: listingBudget,
    providerKey: input.providerKey,
    deadline: input.deadline,
  });
  if (listed.kind === 'stopped') return { kind: 'stopped' };
  if (listed.kind === 'failed') return { kind: 'failed', reason: listed.reason, sources: kept };
  const { requirements } = listed;
  if (requirements.items.length === 0) {
    return { kind: 'skipped', reason: 'task_names_nothing', detail: null, sources: kept };
  }

  const { verify } = input;
  const shaOf = fileShas(verify);
  const reused = input.freshTrace
    ? null
    : await reusableTrace(previous, requirements, input.diffDigest, shaOf);
  let claims: TraceClaim[];
  let outside: { path: string; text: string }[];
  if (reused !== null) {
    ({ claims, outside } = reused);
  } else {
    const traced = await traceRequirements({
      data: traceData(input.context, requirements),
      converse: input.converse,
      tokenBudget: input.tokenBudget - listingBudget,
      providerKey: input.providerKey,
      deadline: input.deadline,
    });
    if (traced.kind === 'stopped') return { kind: 'stopped' };
    if (traced.kind === 'failed') return { kind: 'failed', reason: traced.reason, sources: kept };
    ({ claims, outside } = traced);
  }

  const facts = await verify.facts(citedPaths(claims));
  const verified = await verifyClaims({
    claims,
    snapshotText: verify.snapshotText,
    changedLines: verify.changedLines,
    excluded: verify.excluded,
    facts,
    coverageKnown: verify.coverageKnown,
  });
  const rows = await Promise.all(
    verified.map(async (row) => ({ ...row, cited: await citedFiles(row.claim, shaOf) })),
  );
  return {
    kind: 'done',
    sources: kept,
    requirements,
    rows,
    outside,
    carriedFrom: reused !== null && previous !== null ? previous.id : null,
    diffDigest: input.diffDigest,
    coverageKnown: verify.coverageKnown,
  };
}
