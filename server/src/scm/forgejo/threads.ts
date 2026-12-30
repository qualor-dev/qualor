import type { Quality, Severity } from '@qualor/shared';
import { and, eq, inArray } from 'drizzle-orm';
import type { Db } from '../../db/client';
import { issues } from '../../db/schema';
import { closingRevisions, desiredInlineIssues } from '../decoration-data';
import { MAX_FIXED_NOTES, MAX_INLINE_THREADS, type InlineResult } from '../inline';
import { firstLineOf, isFullSha, markerOf, notedIssue, reviewMarker } from '../markdown';
import { ScmError } from '../provider';
import { fixedNote, inlineBody, reopenedNote, resolvedNote } from '../render';
import type { ForgejoClient, ForgejoReview, ForgejoReviewComment } from './client';
import { notesReviewBody, reviewBody } from './render';
import type { ForgejoRepoRef } from './url';

/** Pages of reviews one job reads, 50 a page. */
export const MAX_REVIEW_PAGES = 10;
/** Reviews of Qualor's own whose comments one job reads: one request each. */
export const MAX_OWN_REVIEWS = 50;
/** Reviews of other people whose comments one job reads, to see who replied in a thread. */
export const MAX_OTHER_REVIEWS = 20;

/** A new thread: Qualor's review comment on an added line, its body the issue's (marker first). */
export interface ThreadCreation {
  path: string;
  line: number;
  body: string;
}

/**
 * Qualor's note beside the thread of an issue that is no longer open, or that is open again: a new
 * review comment on the thread's own line (Forgejo shows the comments of one line together). It is
 * made on `commitId`, the commit the thread was made on: the line may have changed or gone since,
 * and Forgejo anchors a review comment to the commit it is posted on.
 */
export interface ThreadNote {
  issueId: string;
  /**
   * `resolved` says the issue is no longer open (where a thread would be resolved on GitHub),
   * `fixed` says it was fixed in a thread a person replied in, `reopened` that it came back.
   */
  kind: 'resolved' | 'fixed' | 'reopened';
  /** The full revision the note names: the one that found the issue fixed, or the analysed one. */
  sha: string;
  path: string;
  line: number;
  commitId: string;
}

/**
 * What a decoration does to Qualor's threads, worked out from the listings, the diff and the
 * database before anything is written. Forgejo has no way to resolve or reopen a conversation, so
 * a thread is only ever created, and an issue that leaves the analysis or comes back gets a note
 * beside its thread.
 */
export interface ThreadPlan {
  creations: readonly ThreadCreation[];
  notes: readonly ThreadNote[];
  /** The analyzers' open issues with a thread once every creation is made. */
  commented: number;
  /** Desired issues the diff has no place for. */
  unplaced: number;
  /**
   * Unsubmitted reviews an interrupted decoration left, to delete before anything is written, and
   * also when there is nothing to write.
   */
  leftovers: readonly number[];
  /**
   * True when there was something to write, but the token user has an unsubmitted review that
   * Qualor did not leave: nothing is written, because Forgejo would publish it.
   */
  held: boolean;
}

/** The part of a {@link ThreadPlan} worked out from the issues alone. */
type ThreadWrites = Omit<ThreadPlan, 'leftovers' | 'held'>;

export interface ReviewThreadContext {
  db: Db;
  client: ForgejoClient;
  repo: ForgejoRepoRef;
  /** The pull request's number. */
  number: string;
  /** The Qualor project: only threads of its own issues are touched (a monorepo). */
  projectId: string;
  branchId: string;
  /** The pull request's head: new comments are made on it. */
  headSha: string;
  /** The added lines of each file the pull request changes; null when its diff was too large. */
  added: ReadonlyMap<string, ReadonlyMap<number, string>> | null;
  /** The token user's id: a comment is Qualor's only when it is by this user. */
  botId: number;
  issueUrl: (issueId: string) => string | null;
}

/** Qualor's thread of one issue, as the pull request's reviews hold it. */
interface OwnThread {
  path: string;
  line: number;
  /**
   * The commit Forgejo keeps the thread on: the one that last wrote its line when the thread was
   * made, so one other than the head does not mean that the thread is outdated.
   */
  commitId: string;
  /** The revisions Qualor's notes beside the thread say its issue was fixed at. */
  notedFixes: Set<string>;
  /** The newest of Qualor's notes in the thread: its first comment, a fixed note or a reopened one. */
  lastNote: 'issue' | 'fixed' | 'reopened';
}

/** What reading the pull request's reviews found. */
interface OwnThreads {
  threads: ReadonlyMap<string, OwnThread>;
  /** The reviews of people (and bots) other than the token user, whose comments may be replies. */
  others: readonly ForgejoReview[];
  /**
   * The places of the comments others left inside Qualor's own reviews, where Forgejo files a reply
   * made to a comment from its web page.
   */
  repliedPlaces: ReadonlySet<string>;
  /** The token user's reviews that were never submitted. */
  drafts: readonly ForgejoReview[];
  /** False when a page bound cut a listing: a thread may exist unseen. */
  complete: boolean;
}

/**
 * A line of a file as a commit has it. Forgejo keeps a comment at the commit and line `git blame`
 * answers, so the same path and line on two commits are two places.
 */
const placeKey = (comment: { path: string; position: number; commit_id: string }): string =>
  `${comment.path}\n${comment.position}\n${comment.commit_id}`;

/** A review its author has not submitted yet. Forgejo lists it for that author only. */
const isDraft = (review: ForgejoReview): boolean => review.state === 'PENDING';

/** A review is a decoration's own when it is the token user's and starts with the project's marker. */
function isOwnReview(review: ForgejoReview, botId: number, projectId: string): boolean {
  return (
    review.user?.id === botId &&
    !isDraft(review) &&
    review.comments_count > 0 &&
    firstLineOf(review.body) === reviewMarker(projectId)
  );
}

/**
 * Qualor's threads by issue id: the first comment of each issue marker among the comments of the
 * token user's reviews of this project, the oldest first, with its notes in the order they were
 * written. A marker in a comment by anyone else is ignored.
 */
async function ownThreads(ctx: ReviewThreadContext): Promise<OwnThreads> {
  const listed = await ctx.client.reviews(ctx.repo, ctx.number, MAX_REVIEW_PAGES);
  const own = listed.items.filter((r) => isOwnReview(r, ctx.botId, ctx.projectId));
  const others = listed.items.filter(
    (r) => r.user?.id !== ctx.botId && !isDraft(r) && r.comments_count > 0,
  );
  const drafts = listed.items.filter((r) => r.user?.id === ctx.botId && isDraft(r));
  const complete = listed.complete && own.length <= MAX_OWN_REVIEWS;
  const comments: ForgejoReviewComment[] = [];
  const repliedPlaces = new Set<string>();
  for (const review of own.slice(0, MAX_OWN_REVIEWS)) {
    for (const c of await ctx.client.reviewComments(ctx.repo, ctx.number, review.id)) {
      if (c.user?.id === ctx.botId) comments.push(c);
      else repliedPlaces.add(placeKey(c));
    }
  }
  const threads = new Map<string, OwnThread>();
  for (const comment of comments.sort((a, b) => a.id - b.id)) {
    const marker = markerOf(comment.body);
    if (marker?.kind === 'issue') {
      if (!threads.has(marker.issueId)) {
        threads.set(marker.issueId, {
          path: comment.path,
          line: comment.position,
          commitId: comment.commit_id,
          notedFixes: new Set(),
          lastNote: 'issue',
        });
      }
    } else if (marker?.kind === 'fixed') {
      const thread = threads.get(marker.issueId);
      if (thread !== undefined) {
        thread.notedFixes.add(marker.sha);
        thread.lastNote = 'fixed';
      }
    } else {
      // What is left that names an issue is a reopened note.
      const issueId = notedIssue(comment.body);
      const thread = issueId === null ? undefined : threads.get(issueId);
      if (thread !== undefined) thread.lastNote = 'reopened';
    }
  }
  return { threads, others, repliedPlaces, drafts, complete };
}

/** The issues of this project that Qualor's threads are for, by id (another project's are left out). */
async function threadIssues(ctx: ReviewThreadContext, ids: string[]) {
  const rows =
    ids.length === 0
      ? []
      : await ctx.db
          .select({
            id: issues.id,
            branchId: issues.branchId,
            status: issues.status,
            duplicateOf: issues.duplicateOfIssueId,
          })
          .from(issues)
          .where(and(inArray(issues.id, ids), eq(issues.projectId, ctx.projectId)));
  return new Map(rows.map((row) => [row.id, row]));
}

/** No added line at all: a diff too large to read has no place for a comment. */
const NO_LINES: ReadonlyMap<string, ReadonlyMap<number, string>> = new Map();

/**
 * The places where someone but the token user commented, in Qualor's reviews or in the reviews of
 * other people: a person who replied in a thread is already there. Null when there are too many
 * reviews to read, so that the absence of a reply is not known.
 */
async function humanPlaces(
  ctx: ReviewThreadContext,
  { others, repliedPlaces }: OwnThreads,
): Promise<ReadonlySet<string> | null> {
  if (others.length > MAX_OTHER_REVIEWS) return null;
  const places = new Set(repliedPlaces);
  for (const review of others) {
    for (const c of await ctx.client.reviewComments(ctx.repo, ctx.number, review.id)) {
      if (c.user?.id !== ctx.botId) places.add(placeKey(c));
    }
  }
  return places;
}

/**
 * Where a note beside a thread goes: the commit to post it on, or null when there is none. A thread
 * Forgejo keeps on the pull request's head is noted on the head, and only while its line is still
 * an added line of the diff. A thread kept on an earlier commit (its line was written there, and a
 * later commit may have changed or removed it) is noted on that commit and line: Forgejo accepts a
 * review comment on it, and it joins the thread there.
 */
function noteCommit(ctx: ReviewThreadContext, thread: OwnThread): string | null {
  if (thread.line < 1) return null;
  const head = ctx.headSha.toLowerCase();
  const earlier = thread.commitId !== '' && thread.commitId.toLowerCase() !== head;
  if (earlier) return isFullSha(thread.commitId) ? thread.commitId : null;
  return ctx.added?.get(thread.path)?.has(thread.line) === true ? head : null;
}

/**
 * How many of the branch's open analyzer issues have a thread, and the notes the threads still lack
 * (at most {@link MAX_FIXED_NOTES}, the oldest thread first), by the rule of the GitHub and Azure
 * DevOps providers, with a note where they resolve a thread:
 * - an issue that is open again after Qualor noted its fix gets a reopened note;
 * - an issue found fixed gets one note naming the revision that closed it, once for each fix: a
 *   `resolvedNote`, or a `fixedNote` when a person replied in its thread;
 * - an issue a person decided on (false positive, won't fix, resolved) gets one `resolvedNote`
 *   naming the analysed revision, unless a person replied in its thread: they are already there.
 * A note may sit among comments a page bound cut, and a reply may be unseen: no note that depends
 * on either is written then.
 */
async function planNotes(
  ctx: ReviewThreadContext,
  found: OwnThreads,
): Promise<{ commented: number; notes: ThreadNote[] }> {
  const { threads: own, complete } = found;
  const known = await threadIssues(ctx, [...own.keys()]);
  let commented = 0;
  const reopened = new Set<string>();
  const fixed: string[] = [];
  const decided = new Set<string>();
  for (const [issueId, thread] of own) {
    const issue = known.get(issueId);
    if (!issue || issue.branchId !== ctx.branchId) continue;
    if (issue.status === 'open') {
      if (issue.duplicateOf !== null) continue;
      commented += 1;
      if (thread.lastNote === 'fixed') reopened.add(issueId);
    } else if (issue.status === 'closed') {
      fixed.push(issueId);
    } else if (thread.lastNote !== 'fixed') {
      decided.add(issueId);
    }
  }
  if (!complete) return { commented, notes: [] };
  const head = ctx.headSha.toLowerCase();
  const revisions = await closingRevisions(ctx.db, fixed);
  // The issues whose note depends on whether a person replied: the revision they name, and whether
  // the issue was fixed (a decided one is noted only without a reply).
  const pending = new Map<string, { fixed: boolean; sha: string }>();
  for (const issueId of fixed) {
    const sha = revisions.get(issueId);
    if (sha !== undefined && !own.get(issueId)?.notedFixes.has(sha)) {
      pending.set(issueId, { fixed: true, sha });
    }
  }
  for (const issueId of decided) pending.set(issueId, { fixed: false, sha: head });
  const replied = pending.size === 0 ? null : await humanPlaces(ctx, found);
  const notes: ThreadNote[] = [];
  for (const [issueId, thread] of own) {
    if (notes.length === MAX_FIXED_NOTES) break;
    let kind: ThreadNote['kind'] = 'reopened';
    let sha = head;
    if (!reopened.has(issueId)) {
      const wanted = pending.get(issueId);
      // Without the list of replies (a bound cut it) a note would be a guess.
      if (wanted === undefined || replied === null) continue;
      const human = replied.has(
        placeKey({ path: thread.path, position: thread.line, commit_id: thread.commitId }),
      );
      if (!wanted.fixed && human) continue;
      kind = wanted.fixed && human ? 'fixed' : 'resolved';
      sha = wanted.sha;
    }
    const commitId = noteCommit(ctx, thread);
    if (!isFullSha(sha) || commitId === null) continue;
    notes.push({ issueId, kind, sha, path: thread.path, line: thread.line, commitId });
  }
  return { commented, notes };
}

/**
 * What an unsubmitted review of the token user is:
 * - `leftover`: an interrupted decoration of this project left it. It has no text but the project's
 *   marker, and each of its comments is a note of Qualor's about an issue of this project;
 * - `empty`: it has neither text nor comment, so nothing tells who made it and submitting it
 *   publishes nothing: it is neither deleted nor in the way;
 * - `foreign`: any other, such as one a person began with the account or one that holds another
 *   project's comments.
 */
async function draftKind(
  ctx: ReviewThreadContext,
  draft: ForgejoReview,
): Promise<'leftover' | 'empty' | 'foreign'> {
  if (draft.body !== '' && firstLineOf(draft.body) !== reviewMarker(ctx.projectId)) {
    return 'foreign';
  }
  const comments = await ctx.client.reviewComments(ctx.repo, ctx.number, draft.id);
  if (draft.body === '' && comments.length === 0) return 'empty';
  const noted = comments.map((c) => notedIssue(c.body));
  const ids = noted.filter((id): id is string => id !== null);
  if (ids.length < noted.length) return 'foreign';
  const known = await threadIssues(ctx, [...new Set(ids)]);
  return ids.every((id) => known.has(id)) ? 'leftover' : 'foreign';
}

/** The plan with nothing left to write: the counts keep only the threads there already are. */
function withoutWrites(writes: ThreadWrites): ThreadWrites {
  const commented = writes.commented - writes.creations.length;
  return { ...writes, creations: [], notes: [], commented };
}

/**
 * The plan with what the token user's unsubmitted reviews change in it. They are listed again here,
 * as close to the writes as can be: the first listing is many requests old by now, and a person may
 * have started or added to a review since. The time between this listing and the writes is shorter,
 * not gone, as Forgejo has no way to write only while no review is pending. An incomplete listing
 * may hide one, so nothing is written or deleted then. Leftovers are deleted even when there is
 * nothing to write, so that they neither stay in view nor hold back another project; any other
 * review holds the writes, if there are some, and then nothing is touched.
 */
async function withDrafts(ctx: ReviewThreadContext, writes: ThreadWrites): Promise<ThreadPlan> {
  const listed = await ctx.client.reviews(ctx.repo, ctx.number, MAX_REVIEW_PAGES);
  if (!listed.complete) return { ...withoutWrites(writes), leftovers: [], held: false };
  const leftovers: number[] = [];
  let foreign = false;
  for (const draft of listed.items.filter((r) => r.user?.id === ctx.botId && isDraft(r))) {
    const kind = await draftKind(ctx, draft);
    if (kind === 'foreign') foreign = true;
    else if (kind === 'leftover') leftovers.push(draft.id);
  }
  if (!foreign) return { ...writes, leftovers, held: false };
  const held = writes.creations.length > 0 || writes.notes.length > 0;
  return { ...withoutWrites(writes), leftovers: [], held };
}

/** The new threads of the most severe open new issues without one, and the issues with no place. */
async function planCreations(
  ctx: ReviewThreadContext,
  own: ReadonlyMap<string, OwnThread>,
  added: ReadonlyMap<string, ReadonlyMap<number, string>>,
): Promise<{ creations: ThreadCreation[]; unplaced: number }> {
  const desired = await desiredInlineIssues(ctx.db, ctx.branchId, MAX_INLINE_THREADS);
  const creations: ThreadCreation[] = [];
  let unplaced = 0;
  for (const issue of desired) {
    if (own.has(issue.id)) continue;
    const { path, line } = issue;
    if (path === null || line === null || !added.get(path)?.has(line)) {
      unplaced += 1;
      continue;
    }
    creations.push({
      path,
      line,
      body: inlineBody({
        issueId: issue.id,
        severity: issue.severity as Severity,
        quality: issue.quality as Quality,
        ruleKey: issue.ruleKey,
        helpUri: issue.helpUri,
        message: issue.message,
        confidence: issue.confidence,
        url: ctx.issueUrl(issue.id),
      }),
    });
  }
  return { creations, unplaced };
}

/**
 * The counterpart of GitLab's `reconcileInline` for an open pull request whose head is the analysed
 * revision, its first half: reads the pull request's reviews and the issues and works out what to
 * write, writing nothing. Each of the (at most {@link MAX_INLINE_THREADS}) most severe open new
 * issues without a thread gets one on an added line of the diff; an issue that is no longer open
 * or is open again gets one note beside its thread ({@link planNotes}). A thread is never deleted
 * and its comment never edited, and a comment by anyone else is never touched. Beyond a page bound
 * a thread may exist unseen: none is created then, so a second one is never made. Forgejo would
 * publish an unsubmitted review of the token user with Qualor's: one that Qualor left is deleted
 * first, and any other holds the plan back ({@link withDrafts}).
 */
export async function planReviewThreads(ctx: ReviewThreadContext): Promise<ThreadPlan> {
  const found = await ownThreads(ctx);
  const writes = await planWrites(ctx, found);
  const idle = writes.creations.length === 0 && writes.notes.length === 0;
  if (idle && found.drafts.length === 0) return { ...writes, leftovers: [], held: false };
  return withDrafts(ctx, writes);
}

/** What the issues ask to be written, whatever unsubmitted reviews there are. */
async function planWrites(ctx: ReviewThreadContext, found: OwnThreads): Promise<ThreadWrites> {
  const { commented, notes } = await planNotes(ctx, found);
  if (!found.complete) return { creations: [], notes, commented, unplaced: 0 };
  if (ctx.added === null) {
    // A diff too large to read places nothing: every desired issue without a thread is unplaced.
    const desired = await desiredInlineIssues(ctx.db, ctx.branchId, MAX_INLINE_THREADS);
    const unplaced = desired.filter((issue) => !found.threads.has(issue.id)).length;
    return { creations: [], notes, commented, unplaced };
  }
  const { creations, unplaced } = await planCreations(ctx, found.threads, ctx.added);
  return { creations, notes, commented: commented + creations.length, unplaced };
}

/** The lines a comment may go on, by path: the ones the comments themselves name. */
function placesOf(items: readonly { path: string; line: number }[]): Map<string, Set<number>> {
  const places = new Map<string, Set<number>>();
  for (const { path, line } of items) {
    const lines = places.get(path) ?? new Set<number>();
    lines.add(line);
    places.set(path, lines);
  }
  return places;
}

/**
 * The comments as one review (`event: COMMENT`) on `commitId`: one request, one notification and
 * one timeline entry for them all. Forgejo never refuses a position (it places a comment on any
 * line, even one that is not in the diff), so each comment is checked against `placeable` first, and
 * only the ones that have a place are sent. Returns the ones that have none.
 */
async function postComments<T extends { path: string; line: number }>(
  ctx: ReviewThreadContext,
  commitId: string,
  placeable: ReadonlyMap<string, { has(line: number): boolean }>,
  items: readonly T[],
  bodyOf: (item: T) => string,
  reviewText: (count: number) => string,
): Promise<T[]> {
  const fits = items.filter((item) => placeable.get(item.path)?.has(item.line) === true);
  const refused = items.filter((item) => !fits.includes(item));
  if (fits.length === 0) return refused;
  const review = await ctx.client.createReview(ctx.repo, ctx.number, {
    commitId,
    body: reviewText(fits.length),
    comments: fits.map((item) => ({ path: item.path, line: item.line, body: bodyOf(item) })),
    placeable,
  });
  return review === 'position_rejected' ? [...items] : refused;
}

/** The text of a note: the shared wording of `scm/render.ts` for its kind. */
function noteBody(note: ThreadNote): string {
  switch (note.kind) {
    case 'reopened':
      return reopenedNote(note.issueId, note.sha);
    case 'fixed':
      return fixedNote(note.issueId, note.sha);
    case 'resolved':
      return resolvedNote(note.issueId, note.sha);
  }
}

/** The notes of one commit as a review each: the head's against the diff, an earlier commit's alone. */
async function postNotes(ctx: ReviewThreadContext, notes: readonly ThreadNote[]): Promise<void> {
  const commits = new Set(notes.map((note) => note.commitId));
  for (const commitId of commits) {
    const group = notes.filter((note) => note.commitId === commitId);
    const placeable =
      commitId === ctx.headSha.toLowerCase() ? (ctx.added ?? NO_LINES) : placesOf(group);
    await postComments(ctx, commitId, placeable, group, noteBody, (count) =>
      notesReviewBody(ctx.projectId, count),
    );
  }
}

/** Deletes a leftover review. One that is gone already (HTTP 404) is what was wanted. */
async function deleteLeftover(ctx: ReviewThreadContext, reviewId: number): Promise<void> {
  try {
    await ctx.client.deleteReview(ctx.repo, ctx.number, reviewId);
  } catch (err) {
    if (!(err instanceof ScmError && err.kind === 'not_found')) throw err;
  }
}

/**
 * The second half: the leftover reviews are deleted, then come the new threads, then the notes, and
 * the counts as they are now. A thread with no place on the diff counts as not placed; a note with
 * none is left for the next decoration. Any error (a rate limit, the request budget) stops it where
 * it is: the next decoration plans again from what Forgejo then holds. The notes come last, so that
 * one Forgejo cannot place (the commit it names was removed by a force push) never keeps a new
 * thread from being made.
 */
export async function applyReviewThreads(
  ctx: ReviewThreadContext,
  plan: ThreadPlan,
): Promise<InlineResult> {
  for (const reviewId of plan.leftovers) {
    await deleteLeftover(ctx, reviewId);
  }
  const refused = await postComments(
    ctx,
    ctx.headSha,
    ctx.added ?? NO_LINES,
    plan.creations,
    (creation) => creation.body,
    (count) => reviewBody(ctx.projectId, count),
  );
  await postNotes(ctx, plan.notes);
  return { commented: plan.commented - refused.length, unplaced: plan.unplaced + refused.length };
}
