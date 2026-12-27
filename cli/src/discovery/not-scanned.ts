import { lstatSync, realpathSync } from 'node:fs';
import path from 'node:path';
import {
  BUILTIN_EXCLUDES,
  compareCodeUnits,
  normalizeRepoPath,
  REPORT_BOUNDS,
  type NotScanned,
  type NotScannedEntry,
  type NotScannedReason,
  type QualorConfig,
} from '@qualor/shared';
import { gitText, type Git } from '../git/git';
import type { Logger } from '../log';
import { Warnings } from '../warnings';
import { globMatcher, isBinaryFile } from './discover';
import { isIgnored, readIgnoreLayer, rootIgnoreLayers, type IgnoreLayer } from './gitignore';

export interface NotScannedOptions {
  git: Git;
  root: string;
  config: QualorConfig;
  /** The scan's scope: normalised paths, relative to `root`. */
  scanned: ReadonlySet<string>;
  log: Logger;
}

export interface LeftOut {
  /** What the report says about them. */
  report: NotScanned;
  /** The hidden files alone, for the secret scan: report path to path on disk, below `root`. */
  hidden: ReadonlyMap<string, string>;
}

interface Cause {
  reason: NotScannedReason;
  pattern?: string;
}

/** A binary file is only counted: no scan reads one. */
const BINARY = { reason: 'binary' } as const;

/** One path of git's index: `mode` tells a symbolic link and a submodule from a file. */
interface Tracked {
  /** As git spells it; a disk that ignores letter case may hold another spelling. */
  raw: string;
  /** The report path; null when the path cannot be reported. */
  path: string | null;
  mode: string;
}

const SYMLINK_MODE = '120000';
const SUBMODULE_MODE = '160000';
/** What git's bytes decode to where a name is not UTF-8. */
const REPLACEMENT_CHARACTER = 0xfffd;
/** How many files of the reason `other` the log names. */
const NAMED_IN_LOG = 10;

/**
 * The committed files the scan left out and why, for the Code tab. Only files git tracks: build
 * output and installed packages would drown the few that matter. It informs and never fails a
 * scan: undefined when it cannot be worked out.
 */
export async function findNotScanned(o: NotScannedOptions): Promise<LeftOut | undefined> {
  try {
    const result = classify(o, await trackedPaths(o.git));
    if (result.files > 0) o.log.info(summary(result));
    if (result.unexplained.length > 0) o.log.info(unexplained(result.unexplained));
    return { report: result.report, hidden: result.hidden };
  } catch (err) {
    o.log.debug(`the files that were not scanned could not be listed: ${String(err)}`);
    return undefined;
  }
}

async function trackedPaths(git: Git): Promise<Tracked[]> {
  // Below the current folder only, and relative to it, which is the scan's root.
  const out = await gitText(git, ['ls-files', '-z', '-s']);
  const found = new Map<string, Tracked>();
  for (const record of out.split('\u0000')) {
    const tab = record.indexOf('\t');
    if (tab === -1) continue;
    const raw = record.slice(tab + 1);
    // An unmerged file has up to three stages, and counts once.
    found.set(raw, { raw, path: reportPath(raw), mode: record.slice(0, record.indexOf(' ')) });
  }
  return [...found.values()];
}

function reportPath(raw: string): string | null {
  // normalizeRepoPath would read a backslash, a legal character on POSIX, as a separator.
  if (raw.includes('\\')) return null;
  try {
    return normalizeRepoPath(raw);
  } catch {
    return null;
  }
}

interface Classified extends LeftOut {
  files: number;
  byReason: Map<NotScannedReason, number>;
  /** The files of the reason `other`: the log names them, as no rule does. */
  unexplained: string[];
}

function classify(o: NotScannedOptions, tracked: readonly Tracked[]): Classified {
  const spelling = diskSpelling(o.root);
  const causeOf = causeFinder(o, spelling);
  const folded = new Set([...o.scanned].map(foldCase));
  const wasScanned = (t: Tracked): boolean => {
    if (t.path === null) return false;
    if (o.scanned.has(t.path)) return true;
    if (!folded.has(foldCase(t.path))) return false;
    return o.scanned.has((spelling(t.raw) ?? t.raw).normalize('NFC'));
  };
  const left = new Map<string, Cause>();
  const byReason = new Map<NotScannedReason, number>();
  const unexplained: string[] = [];
  const hidden = new Map<string, string>();
  let files = 0;
  let binaryFiles = 0;
  for (const t of tracked) {
    if (wasScanned(t)) continue;
    const cause: Cause | typeof BINARY = t.path === null ? { reason: 'other' } : causeOf(t);
    if (cause.reason === 'binary') {
      binaryFiles += 1;
      continue;
    }
    files += 1;
    byReason.set(cause.reason, (byReason.get(cause.reason) ?? 0) + 1);
    if (cause.reason === 'other') unexplained.push(t.path ?? t.raw);
    if (cause.reason === 'hidden') {
      const onDisk = spelling(t.raw) ?? t.raw;
      hidden.set(onDisk.normalize('NFC'), onDisk);
    }
    if (t.path !== null) left.set(t.path, cause);
  }
  const all = tracked.flatMap((t) => (t.path === null ? [] : [t.path]));
  const entries = rollUp(all, left).slice(0, REPORT_BOUNDS.notScannedEntries);
  return { report: { files, binaryFiles, entries }, hidden, files, byReason, unexplained };
}

/** The rule that left a tracked file out, asked in the order the scan's own walk applies them. */
function causeFinder(
  o: NotScannedOptions,
  spelling: (raw: string) => string | null,
): (t: Tracked) => Cause | typeof BINARY {
  const { root, config } = o;
  const patterns = [
    ...BUILTIN_EXCLUDES.map((p) => excludeRule('built-in', p)),
    ...config.sources.exclude.map((p) => excludeRule('config', p)),
  ];
  const include = globMatcher(config.sources.include, false);
  const includeHidden = globMatcher(config.sources.include, true);
  const ignored = ignoreRules(root, config.sources.useGitignore);

  const excludedBy = (p: string): Cause | null => patterns.find((r) => r.matches(p))?.cause ?? null;
  const directories = new Map<string, Cause | null>([['', null]]);
  /** Why the walk never entered a directory, itself or one above it. */
  const directoryCause = (dir: string): Cause | null => {
    const known = directories.get(dir);
    if (known !== undefined) return known;
    const cause =
      directoryCause(parentOf(dir)) ??
      excludedBy(dir) ??
      (ignored(dir, true) ? { reason: 'gitignore' as const } : null);
    directories.set(dir, cause);
    return cause;
  };

  const ruleFor = (raw: string, mode: string): Cause | null => {
    const cause = directoryCause(parentOf(raw)) ?? excludedBy(raw);
    if (cause !== null) return cause;
    if (mode === SUBMODULE_MODE) return { reason: 'submodule' };
    if (mode === SYMLINK_MODE) return { reason: 'symlink' };
    const repoPath = raw.normalize('NFC');
    if (!include(repoPath)) return { reason: includeHidden(repoPath) ? 'hidden' : 'not-included' };
    return excludedBy(repoPath) ?? (ignored(raw, false) ? { reason: 'gitignore' } : null);
  };

  return ({ raw, mode }) => {
    const rule = ruleFor(raw, mode);
    if (rule !== null) return rule;
    const found = diskCause(path.join(root, raw));
    if (found.reason !== 'other') return found;
    const spelled = spelling(raw);
    return (spelled !== null && spelled !== raw ? ruleFor(spelled, mode) : null) ?? found;
  };
}

function excludeRule(reason: 'built-in' | 'config', pattern: string) {
  const cause: Cause = { reason, pattern: cutPattern(pattern) };
  return { matches: globMatcher([pattern], true), cause };
}

/** A pattern within the report's bound; a cut never splits a surrogate pair (jsonb refuses one). */
function cutPattern(pattern: string): string {
  const max = REPORT_BOUNDS.notScannedPatternChars;
  if (pattern.length <= max) return pattern;
  const last = pattern.charCodeAt(max - 1);
  return pattern.slice(0, last >= 0xd800 && last <= 0xdbff ? max - 1 : max);
}

const foldCase = (p: string) => p.normalize('NFC').toLowerCase();

/**
 * A tracked path as the disk spells it: git's index keeps the letter case of the commit, and
 * Windows and macOS open the file under another. Null when it is not on disk, or when the path
 * leads somewhere else, such as below a linked directory.
 */
function diskSpelling(root: string): (raw: string) => string | null {
  let realRoot: string | undefined;
  return (raw) => {
    try {
      realRoot ??= realpathSync.native(root);
      const real = path.relative(realRoot, realpathSync.native(path.join(root, raw)));
      const spelled = real.split(path.sep).join('/');
      return foldCase(spelled) === foldCase(raw) ? spelled : null;
    } catch {
      return null;
    }
  };
}

/** What the disk says of a file no rule left out. */
function diskCause(abs: string): Cause | typeof BINARY {
  try {
    const stat = lstatSync(abs, { throwIfNoEntry: false });
    if (stat === undefined) {
      // A name that is not UTF-8 cannot be looked up, which does not make it missing.
      const unreadable = abs.includes(String.fromCodePoint(REPLACEMENT_CHARACTER));
      return { reason: unreadable ? 'other' : 'missing' };
    }
    if (stat.isSymbolicLink()) return { reason: 'symlink' };
    return stat.isFile() && isBinaryFile(abs) ? BINARY : { reason: 'other' };
  } catch {
    return { reason: 'other' };
  }
}

/** `.gitignore` as the walk applies it: each directory's file over those above it. */
function ignoreRules(root: string, enabled: boolean): (p: string, directory: boolean) => boolean {
  if (!enabled) return () => false;
  // The walk has already warned about an unreadable .gitignore.
  const warnings = new Warnings();
  const cache = new Map<string, readonly IgnoreLayer[]>([['', rootIgnoreLayers(root, warnings)]]);
  const layersIn = (dir: string): readonly IgnoreLayer[] => {
    const known = cache.get(dir);
    if (known !== undefined) return known;
    const above = layersIn(parentOf(dir));
    const own = readIgnoreLayer(path.join(root, dir, '.gitignore'), dir, warnings);
    const layers = own === null ? above : [...above, own];
    cache.set(dir, layers);
    return layers;
  };
  return (p, directory) => isIgnored(layersIn(parentOf(p)), p, directory);
}

/** The directory of a repository path; '' for one at the root. */
function parentOf(p: string): string {
  const slash = p.lastIndexOf('/');
  return slash === -1 ? '' : p.slice(0, slash);
}

/** `a/b/c` → `a`, `a/b`: from the top. */
function parentsOf(p: string): string[] {
  const parents: string[] = [];
  for (let i = p.indexOf('/'); i !== -1; i = p.indexOf('/', i + 1)) parents.push(p.slice(0, i));
  return parents;
}

const increment = (counts: Map<string, number>, key: string) =>
  counts.set(key, (counts.get(key) ?? 0) + 1);

/**
 * The rows: the topmost directory whose tracked files (`all`), two or more, were all left out by
 * the same rule is one row, and any other file its own. The largest come first, then by path.
 */
export function rollUp(
  all: readonly string[],
  left: ReadonlyMap<string, Cause>,
): NotScannedEntry[] {
  const totals = new Map<string, number>();
  for (const p of all) for (const dir of parentsOf(p)) increment(totals, dir);
  const keyOf = (dir: string, c: Cause) => `${dir}\u0000${c.reason}\u0000${c.pattern ?? ''}`;
  const sameCause = new Map<string, number>();
  for (const [p, cause] of left) {
    for (const dir of parentsOf(p)) increment(sameCause, keyOf(dir, cause));
  }
  const rows = new Map<string, NotScannedEntry>();
  for (const [p, cause] of left) {
    const whole = parentsOf(p).find((dir) => {
      const total = totals.get(dir) ?? 0;
      return total > 1 && sameCause.get(keyOf(dir, cause)) === total;
    });
    if (whole === undefined) rows.set(p, { path: p, directory: false, files: 1, ...cause });
    else if (!rows.has(whole)) {
      rows.set(whole, { path: whole, directory: true, files: totals.get(whole) ?? 0, ...cause });
    }
  }
  return [...rows.values()].sort((a, b) => b.files - a.files || compareCodeUnits(a.path, b.path));
}

function summary({ files, byReason }: Classified): string {
  const reasons = [...byReason]
    .sort(([a, m], [b, n]) => n - m || compareCodeUnits(a, b))
    .map(([reason, n]) => `${reason} ${n}`);
  const what = files === 1 ? '1 committed file' : `${files} committed files`;
  return `${what} not scanned: ${reasons.join(', ')}`;
}

/** Quoted as JSON, so that a line break in a name cannot start a line of the log. */
function unexplained(paths: readonly string[]): string {
  const shown = [...paths].sort(compareCodeUnits).slice(0, NAMED_IN_LOG);
  const more = paths.length > shown.length ? ` and ${paths.length - shown.length} more` : '';
  return `could not be scanned: ${shown.map((p) => JSON.stringify(p)).join(', ')}${more}`;
}
