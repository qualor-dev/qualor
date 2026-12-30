import type { CommitState } from '../gitlab/client';
import { reviewMarker } from '../markdown';
import type { CommitStatusPost } from './client';

/**
 * The state Forgejo's commit status API names for a Qualor commit state (`pending`, `success`,
 * `error`, `failure`, `warning` or `skipped`): a running status is pending, a failed gate is a
 * `failure`, and a canceled one an `error`.
 */
export function forgejoStatusState(state: CommitState): CommitStatusPost['state'] {
  switch (state) {
    case 'pending':
    case 'running':
      return 'pending';
    case 'success':
      return 'success';
    case 'failed':
      return 'failure';
    case 'canceled':
      return 'error';
    case 'skipped':
      return 'skipped';
  }
}

/**
 * The body of the review that carries a decoration's new threads: a marker line, then fixed text
 * and a number. Forgejo needs a body to show the review; the marker lets a later decoration find
 * the reviews of this project to read their comments.
 */
export function reviewBody(projectId: string, count: number): string {
  const issues = count === 1 ? '1 new issue' : `${count} new issues`;
  return `${reviewMarker(projectId)}\nQualor: ${issues} on changed lines.`;
}

/** The body of the review that carries the notes in the threads of issues that are no longer open. */
export function notesReviewBody(projectId: string, count: number): string {
  const notes = count === 1 ? '1 note' : `${count} notes`;
  return `${reviewMarker(projectId)}\nQualor: ${notes} on earlier issues.`;
}
