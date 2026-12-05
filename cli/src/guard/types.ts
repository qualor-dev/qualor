/** One changed file of a merge request. `path` is the head path; for `D`, the deleted path. */
export interface GuardChange {
  status: 'A' | 'M' | 'D' | 'R';
  path: string;
  /** The base path of a rename; null otherwise. */
  from: string | null;
}

/** Why a file's text could not be read: `missing` is no skip, the others are. */
export type TextSkip = 'too_large' | 'binary' | 'not_utf8' | 'missing';

/** A file over this size on either side is not read. */
export const GUARD_MAX_FILE_BYTES = 2 * 1024 * 1024;

/** One `@@ -oldStart,oldCount +newStart,newCount @@` header of a `-U0` diff. */
export interface Hunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
}
