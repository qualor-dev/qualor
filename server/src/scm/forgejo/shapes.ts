import { z } from 'zod';

/**
 * The fields of Forgejo's answers that Qualor reads (Forgejo 17). Every object is loose: a field
 * Qualor does not name is ignored, never refused. `server/test/forgejo-shapes/` holds answers
 * captured from a Forgejo v17.0.4 instance that `client.test.ts` parses with these.
 */

const user = z.looseObject({ id: z.number().int(), login: z.string() });
export type ForgejoUser = z.infer<typeof user>;

/** A user that may be absent: Forgejo answers `null` for a deleted account. */
const author = user.nullable().optional();

const repository = z.looseObject({
  id: z.number().int(),
  full_name: z.string(),
  html_url: z.string(),
  default_branch: z.string().nullable().optional(),
  archived: z.boolean().optional(),
  /** The token user's own rights in the repository. */
  permissions: z
    .looseObject({ admin: z.boolean(), push: z.boolean(), pull: z.boolean() })
    .nullable()
    .optional(),
});
export type ForgejoRepository = z.infer<typeof repository>;

const sha = z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/);
const branchInfo = z.looseObject({ ref: z.string(), sha });
/** Forgejo answers an empty `base.sha` once the base branch is deleted: read as null. */
const baseInfo = z.looseObject({
  ref: z.string(),
  sha: z.union([sha, z.literal('').transform(() => null)]),
});

/** `state` is `open` or `closed`; `merged` tells a closed pull request that was merged. */
const pullRequest = z.looseObject({
  number: z.number().int(),
  title: z.string(),
  state: z.string(),
  merged: z.boolean().catch(false),
  /** A draft pull request (a `WIP:` title in older Forgejo); a missing flag reads as false. */
  draft: z.boolean().catch(false),
  html_url: z.string(),
  head: branchInfo,
  base: baseInfo,
});
export type ForgejoPullRequest = z.infer<typeof pullRequest>;

const comment = z.looseObject({
  id: z.number().int(),
  body: z.string(),
  user: author,
});
export type ForgejoComment = z.infer<typeof comment>;

const commitStatus = z.looseObject({
  id: z.number().int(),
  /** `pending`, `success`, `error`, `failure`, `warning` or `skipped`. */
  status: z.string(),
  context: z.string(),
  description: z.string().nullable().optional(),
  target_url: z.string().nullable().optional(),
});
export type ForgejoCommitStatus = z.infer<typeof commitStatus>;

/** `GET …/commits/{ref}/status`: the newest status of each context. */
const combinedStatus = z.looseObject({
  state: z.string(),
  statuses: z.array(commitStatus).nullable().catch([]),
});

const review = z.looseObject({
  id: z.number().int(),
  body: z.string().catch(''),
  state: z.string(),
  commit_id: z.string().catch(''),
  user: author,
  comments_count: z.number().int().catch(0),
  dismissed: z.boolean().catch(false),
});
export type ForgejoReview = z.infer<typeof review>;

/**
 * A comment of a review on a line. `commit_id` and `position` are not the ones Qualor sent: Forgejo
 * stores what `git blame` answers for the line, that is the commit that last wrote it and the
 * line's number in the file at that commit. A comment made on the head of a pull request with more
 * than one commit may so name an earlier commit and another line, and a `commit_id` that is not the
 * head does not mean that the comment is outdated. Forgejo 17 answers nothing else to tell it by:
 * `original_position` is 0 and `original_commit_id` is empty. So Qualor must find its own comments
 * by the marker in their body, never by their commit or line.
 */
const reviewComment = z.looseObject({
  id: z.number().int(),
  body: z.string(),
  path: z.string(),
  position: z.number().int().catch(0),
  original_position: z.number().int().catch(0),
  commit_id: z.string().catch(''),
  original_commit_id: z.string().catch(''),
  user: author,
  pull_request_review_id: z.number().int().optional(),
});
export type ForgejoReviewComment = z.infer<typeof reviewComment>;

/** Every recorded shape the client parses, for the shape tests (server/test/forgejo-shapes/). */
export const FORGEJO_SHAPES = {
  user,
  repository,
  pullRequest,
  comment,
  comments: z.array(comment),
  commitStatus,
  combinedStatus,
  review,
  reviews: z.array(review),
  reviewComment,
  reviewComments: z.array(reviewComment),
} as const;

/** The error body Forgejo answers with: `{ "message": "…", "url": "…" }`. */
export const errorBody = z.looseObject({ message: z.unknown().optional() });
