/**
 * One changed file of a merge request. `path` is the head path; for `D`, the deleted path. `T` is
 * a type change of one path: a regular file, a symbolic link and a submodule turned into another.
 */
export interface GuardChange {
  status: 'A' | 'M' | 'D' | 'R' | 'T';
  path: string;
  /** The base path of a rename; null otherwise. */
  from: string | null;
  /**
   * Only on `T`: whether the head side is a regular file (git's head mode 100644 or 100755), not a
   * symbolic link or a submodule. From git's modes, never from the head's file type: without
   * symlink support a link is a regular file in the working tree. Absent: the head text decides.
   */
  headRegular?: boolean;
}

/** Why a file's text could not be read: `missing` is no skip, the others are. */
export type TextSkip = 'too_large' | 'binary' | 'not_utf8' | 'missing';

/** A file the readers return no text for, and why. */
export interface NoText {
  readonly skip: TextSkip;
}

const noText = (skip: TextSkip): NoText => Object.freeze({ skip });

/**
 * The one value per reason, which the readers return. Checks read `skip` (`skipOf`), never the
 * object's identity, so an equal value built elsewhere means the same.
 */
export const NO_TEXT: Readonly<Record<TextSkip, NoText>> = Object.freeze({
  too_large: noText('too_large'),
  binary: noText('binary'),
  not_utf8: noText('not_utf8'),
  missing: noText('missing'),
});

/**
 * A file as the readers return it: its text, or why there is none. Both are objects, so a file
 * whose whole text is `binary` or `missing` is never taken for a skip.
 */
export type FileText = { readonly text: string } | NoText;

/** The text of a file read as text; null when it is missing or could not be read. */
export function textOrNull(read: FileText | undefined): string | null {
  return read !== undefined && 'text' in read ? read.text : null;
}

/** Why a file has no text; null when it was read as text, or not read at all. */
export function skipOf(read: FileText | undefined): TextSkip | null {
  return read !== undefined && 'skip' in read ? read.skip : null;
}

/** Whether the readers found no file at the path: not one they found and could not read. */
export const isMissing = (read: FileText | undefined): boolean => skipOf(read) === 'missing';

/** Whether a file is there but could not be read: over 2 MiB, binary or not UTF-8. */
export function isUnreadable(read: FileText | undefined): boolean {
  const skip = skipOf(read);
  return skip !== null && skip !== 'missing';
}

/** The texts of the files read as text, by path; the others are left out. */
export function textsOf(reads: ReadonlyMap<string, FileText>): Map<string, string> {
  const texts = new Map<string, string>();
  for (const [file, read] of reads) {
    if ('text' in read) texts.set(file, read.text);
  }
  return texts;
}

/** The skips that make a file unreadable, in the words the warning and the finding use. */
export const UNREADABLE_WORDS: Readonly<Record<Exclude<TextSkip, 'missing'>, string>> = {
  too_large: 'over 2 MiB',
  binary: 'binary',
  not_utf8: 'not UTF-8',
};

/** A file over this size on either side is not read. */
export const GUARD_MAX_FILE_BYTES = 2 * 1024 * 1024;

/** One `@@ -oldStart,oldCount +newStart,newCount @@` header of a `-U0` diff. */
export interface Hunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
}
