import { deleteBranchSnapshots } from '../../review/lifecycle';
import type { DecorationDeps, DecorationOutcome } from '../decorate';
import {
  branchUrl,
  comparable,
  issueUrl,
  recordMergeRequest,
  summaryData,
  type Loaded,
} from '../decoration-data';
import { attempt, Failures } from '../failures';
import { markerOf } from '../markdown';
import { ScmError } from '../provider';
import type { DecorationPayload } from '../queue';
import { commitStatusFor, statusName, summaryBody, type SummaryInput } from '../render';
import { pullRequestSlotKey } from '../runtime';
import type { ForgejoClient, ForgejoPullRequest } from './client';
import { forgejoClientFor } from './connections';
import { addedLinesByPath } from './diff';
import { FORGEJO_TEXT } from './errors';
import { forgejoStatusState } from './render';
import {
  applyReviewThreads,
  planReviewThreads,
  type ReviewThreadContext,
  type ThreadPlan,
} from './threads';
import { FORGEJO_PR_NUMBER, parseRepoRef, type ForgejoRepoRef } from './url';

/** Pages of the pull request's comments one job reads to find the summary, 50 a page. */
export const MAX_COMMENT_PAGES = 20;
/** Pages of one commit's statuses one job reads. */
export const MAX_STATUS_PAGES = 4;

type Inline = SummaryInput['inline'];
/** Nothing to say about inline comments: the pull request is not open, or could not be read. */
const NO_INLINE: Inline = { commented: 0, unplaced: 0, skipped: null };
/** Reading or changing the threads failed: the summary says they could not be updated this time. */
const NOT_UPDATED: Inline = { commented: 0, unplaced: 0, skipped: 'failed' };

/** The plan of Qualor's threads and the context it is applied in. */
interface PlannedThreads {
  ctx: ReviewThreadContext;
  plan: ThreadPlan;
}

/** What the pull request part found before anything is written to it. */
interface PullRequestPart {
  /** Null when the pull request could not be read. */
  pull: ForgejoPullRequest | null;
  inline: Inline;
  planned: PlannedThreads | null;
}

/**
 * The commit status of the analysed revision, posted only when it differs from the newest status
 * of its context: Forgejo adds a row for every post, so re-running a decoration must read before
 * it writes to change nothing.
 */
async function reconcileCommitStatus(
  deps: DecorationDeps,
  client: ForgejoClient,
  repo: ForgejoRepoRef,
  loaded: Loaded,
): Promise<void> {
  const { state, description } = commitStatusFor(loaded.gate);
  const desired = forgejoStatusState(state);
  const targetUrl = branchUrl(deps.publicUrl, loaded);
  const context = statusName(loaded.project.key);
  const listed = await client.latestStatuses(repo, loaded.revision, MAX_STATUS_PAGES);
  const current = listed.items.find((status) => status.context === context);
  if (
    current !== undefined &&
    current.status === desired &&
    (current.description ?? '') === description &&
    (current.target_url ?? '') === (targetUrl ?? '')
  ) {
    return;
  }
  await client.createCommitStatus(repo, loaded.revision, {
    state: desired,
    context,
    description,
    targetUrl,
  });
}

/** Why the analyzers' threads are skipped, or null: the workflow's checkout, or a newer head. */
function threadsSkipped(
  payload: DecorationPayload,
  pull: ForgejoPullRequest,
  revision: string,
): Inline['skipped'] {
  if (payload.forgejo?.checkout !== 'head') return 'checkout_other';
  return pull.head.sha === revision ? null : 'stale';
}

/**
 * The plan of Qualor's threads on an open pull request whose head is the analysed revision: the
 * diff's added lines (a diff too large to read places nothing) and what the threads need. Reads
 * only.
 */
async function planThreads(
  deps: DecorationDeps,
  client: ForgejoClient,
  repo: ForgejoRepoRef,
  loaded: Loaded,
  pull: ForgejoPullRequest,
  botId: number,
): Promise<PlannedThreads> {
  const number = loaded.branch.name;
  const diff = await client.pullRequestDiff(repo, number);
  const ctx: ReviewThreadContext = {
    db: deps.db,
    client,
    repo,
    number,
    projectId: loaded.project.id,
    branchId: loaded.branch.id,
    headSha: pull.head.sha,
    added: diff === null ? null : addedLinesByPath(diff),
    botId,
    issueUrl: (issueId) => issueUrl(deps.publicUrl, loaded.project.id, issueId),
  };
  return { ctx, plan: await planReviewThreads(ctx) };
}

/**
 * The pull request, its title and link recorded on the branch, and for an open one the plan of its
 * threads. Nothing is written to Forgejo. A failure goes to `failures`: a pull request that cannot
 * be read is left as it is, with nothing said about inline comments; a plan that cannot be made
 * leaves `pull` as it is, so the summary is still written, and says the inline comments could not
 * be updated.
 */
async function readPullRequest(
  deps: DecorationDeps,
  client: ForgejoClient,
  repo: ForgejoRepoRef,
  loaded: Loaded,
  payload: DecorationPayload,
  botId: number,
  failures: Failures,
): Promise<PullRequestPart> {
  let pull: ForgejoPullRequest;
  try {
    pull = await client.pullRequest(repo, loaded.branch.name);
    await recordMergeRequest(
      deps.db,
      loaded,
      { title: pull.title, url: pull.html_url },
      loaded.connection.baseUrl,
    );
  } catch (err) {
    failures.add(err);
    return { pull: null, inline: NO_INLINE, planned: null };
  }
  if (pull.state !== 'open') {
    await deleteBranchSnapshots(deps.db, loaded.branch.id);
    return { pull, inline: NO_INLINE, planned: null };
  }
  const skipped = threadsSkipped(payload, pull, loaded.revision);
  if (skipped !== null) return { pull, inline: { ...NO_INLINE, skipped }, planned: null };
  try {
    const planned = await planThreads(deps, client, repo, loaded, pull, botId);
    const { commented, unplaced, held } = planned.plan;
    if (held) return { pull, inline: { ...NO_INLINE, skipped: 'pending_review' }, planned: null };
    return { pull, inline: { commented, unplaced, skipped: null }, planned };
  } catch (err) {
    failures.add(err);
    return { pull, inline: NOT_UPDATED, planned: null };
  }
}

/** The summary comment's body with `inline` as its sentence on inline comments. */
async function summaryFor(
  deps: DecorationDeps,
  loaded: Loaded,
  pull: ForgejoPullRequest | null,
  inline: Inline,
): Promise<string> {
  const data = await summaryData(deps.db, loaded, deps.publicUrl);
  return summaryBody({
    projectId: loaded.project.id,
    revision: loaded.revision,
    gate: loaded.gate,
    newIssues: data.newIssues,
    topIssues: data.top,
    topIssuesTotal: data.total,
    inline,
    branchUrl: branchUrl(deps.publicUrl, loaded),
    mergeRequestHead: pull !== null && pull.head.sha !== loaded.revision ? pull.head.sha : null,
    vocabulary: 'forgejo',
    smallChangesetLines: data.smallChangesetLines,
    testProtection: data.testProtection,
  });
}

/**
 * The summary comment, recognised by the token user and the marker: edited in place when it says
 * something else, created when there is none, never created beside one that may exist unseen.
 */
async function reconcileComment(
  deps: DecorationDeps,
  client: ForgejoClient,
  repo: ForgejoRepoRef,
  loaded: Loaded,
  botId: number,
  body: string,
): Promise<void> {
  const number = loaded.branch.name;
  const listed = await client.issueComments(repo, number, MAX_COMMENT_PAGES);
  const own = listed.items.find((c) => {
    if (c.user?.id !== botId) return false;
    const marker = markerOf(c.body);
    return marker?.kind === 'summary' && marker.projectId === loaded.project.id;
  });
  if (own) {
    if (comparable(own.body) !== comparable(body)) {
      await client.updateIssueComment(repo, own.id, body);
    }
  } else if (listed.complete) {
    await client.createIssueComment(repo, number, body);
  } else {
    // Beyond the page bound the summary may exist unseen: never post a second one.
    deps.logger?.warn(
      { analysisId: loaded.analysis.id, connectionId: loaded.connection.id },
      'Forgejo pull request has too many comments to find the Qualor summary; not posting one',
    );
  }
}

/**
 * The pull request part, in this order: the threads (new comments as one review, then the notes of
 * fixed issues), then the summary comment, saying what came of them. A stop ends the job at once.
 * Returns the error the job fails with, or null.
 */
async function writePullRequest(
  deps: DecorationDeps,
  client: ForgejoClient,
  repo: ForgejoRepoRef,
  loaded: Loaded,
  part: PullRequestPart,
  botId: number,
  failures: Failures,
): Promise<ScmError | null> {
  let inline = part.inline;
  const planned = part.planned;
  if (planned !== null) {
    const applied = await attempt(failures, () => applyReviewThreads(planned.ctx, planned.plan));
    inline = applied === null ? NOT_UPDATED : { ...applied, skipped: null };
    if (failures.stop !== null) return failures.stop;
  }
  if (part.pull?.state === 'open') {
    const body = await summaryFor(deps, loaded, part.pull, inline);
    await attempt(failures, () => reconcileComment(deps, client, repo, loaded, botId, body));
  }
  return failures.decisive();
}

/**
 * One Forgejo decoration: the commit status of the revision (read before it is written), then, for
 * the branch's latest analysis of a pull request, the plan of its review threads (which only
 * reads), the threads, and the summary comment with what came of them. A rate limit or the
 * exhausted budget ends the job; any other failure of a part lets the rest go on. Only a transient
 * failure or a rate limit is retried (by the caller, through `failed`).
 */
export async function decorateForgejo(
  deps: DecorationDeps,
  payload: DecorationPayload,
  loaded: Loaded,
  failed: (error: ScmError) => DecorationOutcome,
): Promise<DecorationOutcome> {
  const { connection, branch, project, analysis } = loaded;
  // The token is decrypted and the base URL checked against the current rules (scm.md §2.1)
  // before any request.
  const found = forgejoClientFor(connection, deps.scm);
  if ('problem' in found) return failed(new ScmError('refused', found.problem));
  const repo = parseRepoRef(project.scmProjectRef ?? '');
  if (repo === null) {
    return failed(new ScmError('refused', FORGEJO_TEXT.notFound, { reason: 'invalid_input' }));
  }
  const client = found.client;
  try {
    const failures = new Failures();
    await attempt(failures, () => reconcileCommitStatus(deps, client, repo, loaded));
    if (failures.stop !== null) return failed(failures.stop);
    // An analysis that is no longer the branch's latest leaves the threads and the summary as
    // they are, and says nothing about them.
    const latest =
      branch.kind === 'merge_request' &&
      FORGEJO_PR_NUMBER.test(branch.name) &&
      branch.lastAnalysisId === analysis.id;
    if (latest) {
      // One decoration of a pull request at a time, from its first read to its last write: the
      // other projects of the repository write with the same account. The slot is this process's
      // only, like the GitHub installation slot. A busy pull request is asked again soon.
      const slot = pullRequestSlotKey(
        connection.baseUrl,
        `${repo.owner}/${repo.repo}`,
        branch.name,
      );
      if (!deps.runtime.pullRequestSlots.tryTake(slot)) {
        return { kind: 'busy', branchId: branch.id };
      }
      try {
        const bot = await attempt(failures, () => client.currentUser());
        if (failures.stop !== null) return failed(failures.stop);
        if (bot !== null) {
          const part = await readPullRequest(deps, client, repo, loaded, payload, bot.id, failures);
          const error = await writePullRequest(deps, client, repo, loaded, part, bot.id, failures);
          return error === null ? { kind: 'done', connectionId: connection.id } : failed(error);
        }
      } finally {
        deps.runtime.pullRequestSlots.release(slot);
      }
    }
    const error = failures.decisive();
    return error === null ? { kind: 'done', connectionId: connection.id } : failed(error);
  } catch (err) {
    if (err instanceof ScmError) return failed(err);
    throw err;
  }
}
