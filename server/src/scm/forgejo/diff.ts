import { addedLineTexts } from '../inline';

/** `@@ -a[,b] +c[,d] @@`: the old and the new line counts of a hunk (1 when a count is left out). */
const HUNK = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/;

/**
 * The text of the hunks that follow `from` (an `@@` line): exactly as many lines as the hunk's
 * counts say, so an added line that reads like a file header (`+++ b/x`) is never taken for one.
 * Returns the hunk's lines and the index of the line after it.
 */
function hunkAt(lines: readonly string[], from: number): { text: string[]; next: number } {
  const header = HUNK.exec(lines[from] ?? '');
  let old = Number(header?.[1] ?? 1);
  let added = Number(header?.[2] ?? 1);
  const text = [lines[from] ?? ''];
  let i = from + 1;
  while (i < lines.length && (old > 0 || added > 0)) {
    const line = lines[i] ?? '';
    if (line.startsWith('+')) added -= 1;
    else if (line.startsWith('-')) old -= 1;
    else if (line.startsWith('\\')) {
      // `\ No newline at end of file` belongs to the line before it and counts for nothing.
    } else {
      old -= 1;
      added -= 1;
    }
    text.push(line);
    i += 1;
  }
  while ((lines[i] ?? '').startsWith('\\')) {
    text.push(lines[i] ?? '');
    i += 1;
  }
  return { text, next: i };
}

/** The new path of a `+++ ` line, or null for a deleted file or a path Git quoted. */
function newPathOf(line: string): string | null {
  const text = line.slice(4).replace(/\t.*$/, '');
  return text.startsWith('b/') ? text.slice(2) : null;
}

/**
 * The added lines (new line number to text) of each file a pull request's unified diff changes
 * (`GET …/pulls/{index}.diff`), by the file's path in the new tree. A file that was deleted, is
 * binary or has a path Git quoted (a name with control characters) is not in the result: it has no
 * place for a comment.
 */
export function addedLinesByPath(diff: string): Map<string, ReadonlyMap<number, string>> {
  const files = new Map<string, ReadonlyMap<number, string>>();
  const lines = diff.split('\n');
  let path: string | null = null;
  let hunks: string[] = [];
  const finish = () => {
    if (path !== null && hunks.length > 0) files.set(path, addedLineTexts(hunks.join('\n')));
    path = null;
    hunks = [];
  };
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? '';
    if (line.startsWith('diff --git ')) {
      finish();
      i += 1;
    } else if (line.startsWith('+++ ')) {
      path = newPathOf(line);
      i += 1;
    } else if (line.startsWith('@@ ')) {
      const hunk = hunkAt(lines, i);
      hunks.push(...hunk.text);
      i = hunk.next;
    } else {
      i += 1;
    }
  }
  finish();
  return files;
}
