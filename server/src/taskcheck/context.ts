import { excludedPathMatcher } from '../llm/settings';
import { buildReviewContext, type ReviewContext } from '../review/context';
import { diffDigest } from '../review/job-context';
import { lineCountOf, type MaskedFiles } from '../review/masked-files';
import type { Masker } from '../review/masker';
import { reviewLimits } from '../review/pipeline';
import { patchFacts } from '../review/patch';
import type { SnapshotReader } from '../review/snapshot-reader';
import type { ToolPolicy } from '../review/tools';

/** The part of its allowance a check's context may take: what is left is for the answers. */
const CONTEXT_SHARE = 0.75;

/** A check has no analyzer findings to show and no earlier review's findings. */
const NO_FINDINGS = { analyzer: () => Promise.resolve([]), prior: [] };

/**
 * The context a task check is shown (R1), built as a review's is but for its own purpose: it has no
 * analyzer and no prior findings, and it skips nothing. An empty diff, and the same diff as the
 * last check's, are both built (the check decides what an empty or unchanged diff means). The
 * limits are the review's (`reviewLimits`) for three quarters of the check's allowance on the
 * model's window. `reader` is the one `files` reads, with its changes read once
 * (`changesReadOnce`). `diffDigest` is the digest the review job keeps, and `changedLines` the lines
 * a path's change adds: without a usable patch an added file counts every line of its head file and
 * any other file none (`patchFacts`); null for a path the diff does not have. The database is not
 * touched: the evaluation set calls this too.
 */
export async function checkContext(io: {
  reader: SnapshotReader;
  files: MaskedFiles;
  masker: Masker;
  policy: ToolPolicy;
  excludePaths: readonly string[];
  allowance: number;
  window: number;
}): Promise<{
  context: ReviewContext;
  diffDigest: string;
  changedLines(path: string): ReadonlySet<number> | null;
}> {
  const changes = await io.reader.changes();
  const seen = { digest: diffDigest(changes, []) };
  const context = await buildReviewContext(io.files, io.masker, NO_FINDINGS, {
    excluded: excludedPathMatcher(io.excludePaths),
    budget: io.policy.budget,
    limits: (shape) => {
      seen.digest = diffDigest(changes, shape.reviewed);
      return reviewLimits(shape, Math.floor(CONTEXT_SHARE * io.allowance), io.window);
    },
  });

  const heads = await io.reader.files(
    changes.filter((change) => change.status !== 'deleted').map((change) => change.path),
  );
  const added = new Map<string, ReadonlySet<number>>();
  for (const change of changes) {
    const head = heads.get(change.path);
    const lines = head?.kind === 'text' ? lineCountOf(head.text) : null;
    added.set(change.path, patchFacts(change, lines).added);
  }
  return {
    context,
    diffDigest: seen.digest,
    changedLines: (path) => added.get(path) ?? null,
  };
}
