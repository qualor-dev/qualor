import { lstatSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { newSidePath, parseNameStatusZ } from '../git/diff';
import { gitText, type Git } from '../git/git';
import { parseLsTreeLong, readObjects } from '../git/objects';
import { GUARD_MAX_FILE_BYTES, NO_TEXT, type FileText, type GuardChange, type Hunk } from './types';

const REGULAR_FILE = /^100(?:644|755)$/;
/** Paths per git call, so a long list stays within the command line limit. */
/** Repository paths are file names, never pathspecs (`:(exclude)x`, `[id].ts`). */
const LITERAL = '--literal-pathspecs';
const PATH_CHUNK = 200;

function chunks<T>(items: readonly T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

/**
 * The changed files between `base` and `head` (null: the working tree), relative to the scan root.
 * The call `diffAgainst` makes, with every status kept: a copy counts as an addition, a type change
 * stays `T` (Ruling P49), and unmerged or unknown entries are dropped.
 */
export async function readGuardChanges(
  git: Git,
  base: string,
  head: string | null,
): Promise<GuardChange[]> {
  const out = await gitText(git, [
    'diff',
    '--name-status',
    '-z',
    '-M',
    '--relative',
    '--no-ext-diff',
    base,
    ...(head === null ? [] : [head]),
    '--',
  ]);
  const entries = parseNameStatusZ(out);
  const headRegular = await headRegularFiles(
    git,
    base,
    head,
    entries.filter((e) => e.status === 'T').map((e) => e.path),
  );
  const changes: GuardChange[] = [];
  for (const entry of entries) {
    if (entry.status === 'R') {
      changes.push({ status: 'R', path: entry.path, from: entry.from ?? null });
    } else if (entry.status === 'A' || entry.status === 'C') {
      changes.push({ status: 'A', path: entry.path, from: null });
    } else if (entry.status === 'T') {
      changes.push({
        status: 'T',
        path: entry.path,
        from: null,
        headRegular: headRegular.get(entry.path) ?? false,
      });
    } else if (entry.status === 'M' || entry.status === 'D') {
      changes.push({ status: entry.status, path: entry.path, from: null });
    }
  }
  return changes;
}

/**
 * Whether each type-changed path is a regular file at the head, from the modes git reports
 * (`diff --raw`: `:<old mode> <new mode> <old oid> <new oid> T<NUL>path<NUL>`). The working tree's own file
 * type says nothing: without symlink support (`core.symlinks=false`) a link is a regular file there.
 */
async function headRegularFiles(
  git: Git,
  base: string,
  head: string | null,
  paths: readonly string[],
): Promise<Map<string, boolean>> {
  const result = new Map<string, boolean>();
  for (const part of chunks([...new Set(paths)], PATH_CHUNK)) {
    const out = await gitText(git, [
      LITERAL,
      'diff',
      '--raw',
      '-z',
      '-M',
      '--relative',
      '--no-ext-diff',
      base,
      ...(head === null ? [] : [head]),
      '--',
      ...part,
    ]);
    const fields = out.split('\u0000');
    for (let i = 0; i + 1 < fields.length; i += 2) {
      const meta = (fields[i] ?? '').split(' ');
      const filePath = fields[i + 1];
      if (meta[4] === 'T' && filePath !== undefined) {
        result.set(filePath, REGULAR_FILE.test(meta[1] ?? ''));
      }
    }
  }
  return result;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });

/** The checks both readers share: size, NUL, UTF-8, then BOM and line endings. */
function decodeText(bytes: Uint8Array): FileText {
  if (bytes.length > GUARD_MAX_FILE_BYTES) return NO_TEXT.too_large;
  if (bytes.includes(0)) return NO_TEXT.binary;
  let text: string;
  try {
    text = UTF8.decode(bytes);
  } catch {
    return NO_TEXT.not_utf8;
  }
  if (text.startsWith('\uFEFF')) text = text.slice(1);
  return { text: text.replace(/\r\n?/g, '\n') };
}

/** The text of each path's blob at `rev`; a path that is no regular file there reads as `missing`. */
export async function readTextsAt(
  git: Git,
  rev: string,
  paths: readonly string[],
): Promise<Map<string, FileText>> {
  const result = new Map<string, FileText>();
  const wanted = [...new Set(paths)];
  const found: { path: string; oid: string }[] = [];
  for (const part of chunks(wanted, PATH_CHUNK)) {
    const listed = parseLsTreeLong(
      await gitText(git, [LITERAL, 'ls-tree', '-z', '--long', rev, '--', ...part]),
    );
    const byPath = new Map(listed.map((e) => [e.path, e]));
    for (const p of part) {
      const entry = byPath.get(p);
      if (entry === undefined || entry.type !== 'blob' || !REGULAR_FILE.test(entry.mode)) {
        result.set(p, NO_TEXT.missing);
      } else if ((entry.size ?? 0) > GUARD_MAX_FILE_BYTES) {
        result.set(p, NO_TEXT.too_large);
      } else {
        found.push({ path: p, oid: entry.oid });
      }
    }
  }
  await readObjects(
    git,
    found.map((f) => f.oid),
    (i, content) => {
      const p = found[i]?.path;
      if (p !== undefined) result.set(p, content === null ? NO_TEXT.missing : decodeText(content));
      return true;
    },
  );
  return result;
}

/** The text of a file of the working tree, with the checks of `readTextsAt`. */
export function readWorkingText(root: string, repoPath: string): FileText {
  const abs = path.join(root, ...repoPath.split('/'));
  try {
    const stat = lstatSync(abs);
    if (!stat.isFile()) return NO_TEXT.missing;
    if (stat.size > GUARD_MAX_FILE_BYTES) return NO_TEXT.too_large;
    return decodeText(readFileSync(abs));
  } catch {
    return NO_TEXT.missing;
  }
}

const HUNK = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/** A hunk header line of a `-U0` diff; null when the line is none. */
function parseHunk(line: string): Hunk | null {
  const m = HUNK.exec(line);
  if (m === null) return null;
  return {
    oldStart: Number(m[1]),
    oldCount: m[2] === undefined ? 1 : Number(m[2]),
    newStart: Number(m[3]),
    newCount: m[4] === undefined ? 1 : Number(m[4]),
  };
}

/** Adds the hunk headers of one `git diff -U0` output to `result`, keyed by the head path. */
function addHunks(diff: string, result: Map<string, Hunk[]>): void {
  let current: string | null = null;
  let inBody = false;
  for (const line of diff.split('\n')) {
    if (line.startsWith('diff --git ')) {
      current = null;
      inBody = false;
    } else if (!inBody && line.startsWith('+++ ')) {
      current = newSidePath(line.slice(4));
    } else if (line.startsWith('@@')) {
      inBody = true;
      const hunk = parseHunk(line);
      if (hunk === null || current === null) continue;
      const list = result.get(current) ?? [];
      list.push(hunk);
      result.set(current, list);
    }
  }
}

/**
 * The hunk headers of `git diff -U0` per file, keyed by the head path (the `+++` side). Pass both
 * paths of a renamed file. A file deleted at the head has no key.
 */
export async function removalHunks(
  git: Git,
  base: string,
  head: string | null,
  paths: readonly string[],
): Promise<Map<string, Hunk[]>> {
  const result = new Map<string, Hunk[]>();
  const wanted = [...new Set(paths)];
  if (wanted.length === 0) return result;
  for (const part of chunks(wanted, PATH_CHUNK)) {
    const out = await gitText(git, [
      LITERAL,
      'diff',
      '-U0',
      '--ignore-cr-at-eol',
      '--no-color',
      '--no-ext-diff',
      '--no-textconv',
      '--inter-hunk-context=0',
      '-M',
      '--relative',
      '--src-prefix=a/',
      '--dst-prefix=b/',
      base,
      ...(head === null ? [] : [head]),
      '--',
      ...part,
    ]);
    addHunks(out, result);
  }
  return result;
}

/** The regular files (modes 100644, 100755) of a revision, or of the index when `rev` is null. */
export async function regularFilesAt(git: Git, rev: string | null): Promise<string[]> {
  if (rev !== null) {
    const out = await gitText(git, ['ls-tree', '-r', '-z', '--long', rev]);
    return parseLsTreeLong(out)
      .filter((e) => e.type === 'blob' && REGULAR_FILE.test(e.mode))
      .map((e) => e.path);
  }
  // `<mode> SP <oid> SP <stage> TAB <path>`
  const out = await gitText(git, ['ls-files', '-z', '-s']);
  const files = new Set<string>();
  for (const record of out.split('\u0000')) {
    const tab = record.indexOf('\t');
    if (tab === -1) continue;
    const [mode, , stage] = record.slice(0, tab).split(' ');
    if (stage === '0' && mode !== undefined && REGULAR_FILE.test(mode)) {
      files.add(record.slice(tab + 1));
    }
  }
  return [...files];
}

/** Whether the change added a head line: it lies in the new lines of one of the file's `-U0` hunks. */
export function addedAtHead(hunks: readonly Hunk[], line: number): boolean {
  return hunks.some((h) => line >= h.newStart && line < h.newStart + h.newCount);
}

/** Whether the change removed a base line: it lies in the old lines of one of the file's hunks. */
export function removedAtBase(hunks: readonly Hunk[], line: number): boolean {
  return hunks.some((h) => line >= h.oldStart && line < h.oldStart + h.oldCount);
}

/**
 * Where a base line lands at the head, from the `-U0` hunks of the file (in order). A line before
 * every hunk keeps its number, one after a hunk shifts by `newCount - oldCount`, and one inside a
 * hunk's removed range goes to `max(1, newStart)`: with no new lines git's `newStart` is the line
 * before the removal.
 */
export function mapBaseLine(hunks: readonly Hunk[], line: number): number {
  let shift = 0;
  for (const h of hunks) {
    // A hunk with no old lines inserts after `oldStart`.
    const first = h.oldCount === 0 ? h.oldStart + 1 : h.oldStart;
    if (line < first) break;
    if (h.oldCount > 0 && line < h.oldStart + h.oldCount) return Math.max(1, h.newStart);
    shift += h.newCount - h.oldCount;
  }
  return line + shift;
}
