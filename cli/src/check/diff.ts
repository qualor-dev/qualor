import { lstatSync, realpathSync } from 'node:fs';
import path from 'node:path';
import {
  BUILTIN_EXCLUDES,
  compareCodeUnits,
  normalizeRepoPath,
  type LineRange,
} from '@qualor/shared';
import { staysInside, within } from '../analyzers/binary';
import { globMatcher, isBinaryFile } from '../discovery/discover';
import { detectLanguage } from '../discovery/languages';
import { readSource } from '../discovery/source';
import { CliError, EXIT } from '../errors';
import { REVISION } from '../git/baseline';
import { parseBinaryPaths, parseUnifiedDiff } from '../git/diff';
import { createGit, gitText, type Git } from '../git/git';
import { readGuardChanges } from '../guard/git';
import type { GuardChange } from '../guard/types';

export const MAX_CHECK_FILES = 100;

const REGULAR_FILE = /^100(?:644|755)$/;
const GUARD_PRIORITY_PATH =
  /(?:^|\/)(?:qualor\.ya?ml|\.gitignore|\.trivyignore|\.gitleaks\.toml|\.gitleaksignore|eslint\.config\.[^/]+|\.eslintrc(?:\.[^/]+)?|\.stylelintrc(?:\.[^/]+)?|\.stylelintignore|\.htmlhintrc|\.swiftlint\.ya?ml|\.clang-tidy|\.editorconfig|\.globalconfig|staticcheck\.conf|\.semgrepignore|detekt(?:-config)?\.ya?ml|package\.json)$/;
const EXCLUDED_PATH = globMatcher(BUILTIN_EXCLUDES, true);

export interface CheckDiff {
  root: string;
  git: Git | null;
  baseRevision: string | null;
  changes: GuardChange[];
  changedLines: Map<string, LineRange[]>;
  untrackedPaths: string[];
  explicitFiles: boolean;
  truncatedCount: number;
  empty: boolean;
}

type Env = Readonly<Record<string, string | undefined>>;

function canonicalPath(dir: string): string {
  const abs = path.resolve(dir);
  try {
    return realpathSync.native(abs);
  } catch {
    return abs;
  }
}

function safeRepoPath(raw: string, repoRoot?: string): string | null {
  try {
    return normalizeRepoPath(raw, repoRoot);
  } catch {
    return null;
  }
}

/** Rejects symlinks anywhere along `repoPath` and anything other than a regular file inside `root`. */
function isSafeRegularFile(root: string, repoPath: string): boolean {
  const abs = path.join(root, ...repoPath.split('/'));
  if (!within(path.resolve(root), path.resolve(abs)) || !staysInside(root, abs)) return false;
  let current = root;
  let stat: ReturnType<typeof lstatSync> | undefined;
  for (const segment of repoPath.split('/')) {
    current = path.join(current, segment);
    try {
      stat = lstatSync(current);
    } catch {
      return false;
    }
    if (stat.isSymbolicLink()) return false;
  }
  return stat !== undefined && stat.isFile();
}

function fullFileRanges(absPath: string): LineRange[] {
  try {
    if (isBinaryFile(absPath)) return [];
    const { lines } = readSource(absPath);
    return lines > 0 ? [[1, lines]] : [];
  } catch {
    return [];
  }
}

async function probeGitRoot(
  cwd: string,
  env: Env,
): Promise<{ root: string; git: Git } | { detail: string }> {
  const probe = createGit(cwd, env);
  const inside = await probe(['rev-parse', '--is-inside-work-tree']);
  if (inside.code !== 0 || inside.stdout.trim() !== 'true') {
    return { detail: inside.stderr.trim() };
  }
  const top = await probe(['rev-parse', '--show-toplevel']);
  const rawTop = top.stdout.trim();
  if (top.code !== 0 || rawTop === '') {
    return { detail: top.stderr.trim() };
  }
  const root = canonicalPath(rawTop);
  return { root, git: createGit(root, env) };
}

async function resolveBaseRevision(git: Git, base: string | undefined): Promise<string | null> {
  if (base !== undefined) {
    if (base.trim() === '' || base.startsWith('-')) {
      throw new CliError(EXIT.USAGE, `invalid --base revision: ${JSON.stringify(base)}`);
    }
    const target = await git(['rev-parse', '--verify', '--quiet', `${base}^{commit}`]);
    const targetSha = target.stdout.trim();
    if (target.code !== 0 || !REVISION.test(targetSha)) {
      throw new CliError(EXIT.USAGE, `unknown --base revision: ${base}`);
    }
    const head = await git(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']);
    if (head.code !== 0 || !REVISION.test(head.stdout.trim())) {
      return targetSha;
    }
    const mb = await git(['merge-base', targetSha, 'HEAD']);
    const mbSha = mb.stdout.trim();
    return mb.code === 0 && REVISION.test(mbSha) ? mbSha : targetSha;
  }
  const head = await git(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']);
  const headSha = head.stdout.trim();
  return head.code === 0 && REVISION.test(headSha) ? headSha : null;
}

function changePriority(change: GuardChange): number {
  if (
    GUARD_PRIORITY_PATH.test(change.path) ||
    (change.from !== null && GUARD_PRIORITY_PATH.test(change.from))
  ) {
    return 0;
  }
  if (change.status === 'D') return 4;
  if (EXCLUDED_PATH(change.path)) return 3;
  return detectLanguage(change.path, 'auto').language !== 'other' ? 1 : 2;
}

function capChanges(
  changes: readonly GuardChange[],
  changedLines: ReadonlyMap<string, LineRange[]>,
  untrackedPaths: readonly string[],
): {
  changes: GuardChange[];
  changedLines: Map<string, LineRange[]>;
  untrackedPaths: string[];
  truncatedCount: number;
} {
  const sorted = [...changes].sort(
    (a, b) => changePriority(a) - changePriority(b) || compareCodeUnits(a.path, b.path),
  );
  const truncatedCount = Math.max(0, sorted.length - MAX_CHECK_FILES);
  const kept = sorted.slice(0, MAX_CHECK_FILES);
  const keptPaths = new Set(kept.map((c) => c.path));

  const nextLines = new Map<string, LineRange[]>();
  for (const [p, ranges] of changedLines) {
    if (keptPaths.has(p)) nextLines.set(p, ranges);
  }
  const nextUntracked = untrackedPaths.filter((p) => keptPaths.has(p)).sort(compareCodeUnits);

  return {
    changes: kept,
    changedLines: nextLines,
    untrackedPaths: nextUntracked,
    truncatedCount,
  };
}

async function listUntrackedFiles(git: Git, root: string): Promise<string[]> {
  const out = await gitText(git, ['ls-files', '--others', '--exclude-standard', '-z']);
  const found: string[] = [];
  for (const raw of out.split('\u0000')) {
    if (raw === '') continue;
    const p = safeRepoPath(raw);
    if (p === null || !isSafeRegularFile(root, p)) continue;
    found.push(p);
  }
  return [...new Set(found)].sort(compareCodeUnits);
}

async function listStagedRegularFiles(git: Git, root: string): Promise<string[]> {
  const out = await gitText(git, ['ls-files', '-z', '-s']);
  const found: string[] = [];
  for (const record of out.split('\u0000')) {
    const tab = record.indexOf('\t');
    if (tab === -1) continue;
    const [mode, , stage] = record.slice(0, tab).split(' ');
    if (stage !== '0' || mode === undefined || !REGULAR_FILE.test(mode)) continue;
    const p = safeRepoPath(record.slice(tab + 1));
    if (p === null || !isSafeRegularFile(root, p)) continue;
    found.push(p);
  }
  return [...new Set(found)].sort(compareCodeUnits);
}

async function discoverExplicitFiles(o: {
  cwd: string;
  env: Env;
  base?: string;
  files: readonly string[];
}): Promise<CheckDiff> {
  let root = canonicalPath(o.cwd);
  let git: Git | null = null;
  let baseRevision: string | null = null;

  try {
    const probed = await probeGitRoot(o.cwd, o.env);
    if ('git' in probed) {
      root = probed.root;
      git = probed.git;
      if (o.base !== undefined) {
        baseRevision = await resolveBaseRevision(git, o.base);
      }
    } else if (o.base !== undefined) {
      throw new CliError(
        EXIT.USAGE,
        `${o.cwd} is not inside a git work tree; --base requires a git repository`,
      );
    }
  } catch (err) {
    if (
      err instanceof CliError &&
      o.base === undefined &&
      err.message.includes('git is not installed')
    ) {
      git = null;
    } else {
      throw err;
    }
  }

  const resolvedPaths: string[] = [];
  const seen = new Set<string>();
  for (const raw of o.files) {
    if (raw === '' || raw.includes('\u0000')) {
      throw new CliError(EXIT.USAGE, `invalid file path: ${JSON.stringify(raw)}`);
    }
    const abs = path.resolve(o.cwd, raw);
    if (!within(path.resolve(root), abs) || !staysInside(root, abs)) {
      throw new CliError(EXIT.USAGE, `file path escapes repository root: ${raw}`);
    }
    const repoPath = safeRepoPath(abs, root);
    if (repoPath === null || !isSafeRegularFile(root, repoPath)) {
      throw new CliError(EXIT.USAGE, `file does not exist or is not a regular file: ${raw}`);
    }
    if (!seen.has(repoPath)) {
      seen.add(repoPath);
      resolvedPaths.push(repoPath);
    }
  }

  const gitChangesByPath = new Map<string, GuardChange>();
  let untrackedSet = new Set<string>();
  if (git !== null && baseRevision !== null) {
    const [tracked, untracked] = await Promise.all([
      readGuardChanges(git, baseRevision, null),
      listUntrackedFiles(git, root),
    ]);
    for (const c of tracked) {
      const p = safeRepoPath(c.path);
      if (p === null) continue;
      const from = c.from === null ? null : safeRepoPath(c.from);
      if (c.from !== null && from === null) continue;
      gitChangesByPath.set(p, { ...c, path: p, from });
    }
    untrackedSet = new Set(untracked);
  }

  const untrackedExplicit: string[] = [];
  const allChanges: GuardChange[] = resolvedPaths.map((p) => {
    const tracked = gitChangesByPath.get(p);
    if (tracked !== undefined) return tracked;
    if (untrackedSet.has(p)) {
      untrackedExplicit.push(p);
      return { status: 'A', path: p, from: null };
    }
    return { status: 'M', path: p, from: null };
  });
  const changedLines = new Map<string, LineRange[]>();
  for (const p of resolvedPaths) {
    const abs = path.join(root, ...p.split('/'));
    changedLines.set(p, fullFileRanges(abs));
  }

  const capped = capChanges(allChanges, changedLines, untrackedExplicit);
  return {
    root,
    git,
    baseRevision,
    changes: capped.changes,
    changedLines: capped.changedLines,
    untrackedPaths: capped.untrackedPaths,
    explicitFiles: true,
    truncatedCount: capped.truncatedCount,
    empty: capped.changes.length === 0,
  };
}

async function discoverUnbornDiff(root: string, git: Git): Promise<CheckDiff> {
  const [staged, untracked] = await Promise.all([
    listStagedRegularFiles(git, root),
    listUntrackedFiles(git, root),
  ]);
  const stagedSet = new Set(staged);
  const untrackedOnly = untracked.filter((p) => !stagedSet.has(p));
  const allPaths = [...staged, ...untrackedOnly];
  if (allPaths.length === 0) {
    return {
      root,
      git,
      baseRevision: null,
      changes: [],
      changedLines: new Map(),
      untrackedPaths: [],
      explicitFiles: false,
      truncatedCount: 0,
      empty: true,
    };
  }

  const allChanges: GuardChange[] = allPaths.map((p) => ({ status: 'A', path: p, from: null }));
  const changedLines = new Map<string, LineRange[]>();
  for (const p of allPaths) {
    changedLines.set(p, fullFileRanges(path.join(root, ...p.split('/'))));
  }
  const capped = capChanges(allChanges, changedLines, untrackedOnly);
  return {
    root,
    git,
    baseRevision: null,
    changes: capped.changes,
    changedLines: capped.changedLines,
    untrackedPaths: capped.untrackedPaths,
    explicitFiles: false,
    truncatedCount: capped.truncatedCount,
    empty: false,
  };
}

export async function discoverCheckDiff(o: {
  cwd: string;
  env: Readonly<Record<string, string | undefined>>;
  base?: string;
  files?: readonly string[];
}): Promise<CheckDiff> {
  const cwd = canonicalPath(o.cwd);
  if (o.files !== undefined && o.files.length > 0) {
    return discoverExplicitFiles({ cwd, env: o.env, base: o.base, files: o.files });
  }

  const probed = await probeGitRoot(cwd, o.env);
  if (!('git' in probed)) {
    const suffix = probed.detail === '' ? '' : `: ${probed.detail}`;
    throw new CliError(EXIT.USAGE, `${cwd} is not inside a git work tree${suffix}`);
  }
  const { root, git } = probed;
  const baseRevision = await resolveBaseRevision(git, o.base);
  if (baseRevision === null) {
    return discoverUnbornDiff(root, git);
  }

  const [rawTracked, untracked] = await Promise.all([
    readGuardChanges(git, baseRevision, null),
    listUntrackedFiles(git, root),
  ]);

  const trackedChanges: GuardChange[] = [];
  const trackedPaths = new Set<string>();
  for (const c of rawTracked) {
    const p = safeRepoPath(c.path);
    if (p === null) continue;
    const from = c.from === null ? null : safeRepoPath(c.from);
    if (c.from !== null && from === null) continue;
    trackedChanges.push({ ...c, path: p, from });
    trackedPaths.add(p);
  }

  const untrackedOnly = untracked.filter((p) => !trackedPaths.has(p));
  if (trackedChanges.length === 0 && untrackedOnly.length === 0) {
    return {
      root,
      git,
      baseRevision,
      changes: [],
      changedLines: new Map(),
      untrackedPaths: [],
      explicitFiles: false,
      truncatedCount: 0,
      empty: true,
    };
  }

  const patchText =
    trackedChanges.length === 0
      ? ''
      : await gitText(git, [
          'diff',
          '-U0',
          '--no-color',
          '--no-ext-diff',
          '--no-textconv',
          '--inter-hunk-context=0',
          '-M',
          '--relative',
          '--src-prefix=a/',
          '--dst-prefix=b/',
          baseRevision,
          '--',
        ]);
  const rawPatch = parseUnifiedDiff(patchText);
  const patch = new Map<string, LineRange[]>();
  for (const [rawPath, ranges] of rawPatch) {
    const p = safeRepoPath(rawPath);
    if (p !== null) patch.set(p, ranges);
  }
  const binary = new Set(
    [...parseBinaryPaths(patchText)]
      .map((p) => safeRepoPath(p))
      .filter((p): p is string => p !== null),
  );

  const changedLines = new Map<string, LineRange[]>();
  for (const c of trackedChanges) {
    if (c.status === 'D') continue;
    if ((c.status === 'T' && c.headRegular === false) || binary.has(c.path)) {
      changedLines.set(c.path, []);
    } else {
      changedLines.set(c.path, patch.get(c.path) ?? []);
    }
  }
  for (const p of untrackedOnly) {
    changedLines.set(p, fullFileRanges(path.join(root, ...p.split('/'))));
  }

  const allChanges: GuardChange[] = [
    ...trackedChanges,
    ...untrackedOnly.map((p): GuardChange => ({ status: 'A', path: p, from: null })),
  ];
  const capped = capChanges(allChanges, changedLines, untrackedOnly);

  return {
    root,
    git,
    baseRevision,
    changes: capped.changes,
    changedLines: capped.changedLines,
    untrackedPaths: capped.untrackedPaths,
    explicitFiles: false,
    truncatedCount: capped.truncatedCount,
    empty: capped.changes.length === 0,
  };
}
