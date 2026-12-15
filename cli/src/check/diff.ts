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
const GUARD_PRIORITY_NAMES = new Set([
  'qualor.yml',
  'qualor.yaml',
  '.gitignore',
  '.trivyignore',
  '.gitleaks.toml',
  '.gitleaksignore',
  '.eslintrc',
  '.stylelintrc',
  '.stylelintignore',
  '.htmlhintrc',
  '.swiftlint.yml',
  '.swiftlint.yaml',
  '.clang-tidy',
  '.editorconfig',
  '.globalconfig',
  'staticcheck.conf',
  '.semgrepignore',
  'detekt.yml',
  'detekt.yaml',
  'detekt-config.yml',
  'detekt-config.yaml',
  'package.json',
]);

function isGuardPriorityPath(repoPath: string): boolean {
  const slash = repoPath.lastIndexOf('/');
  const base = slash === -1 ? repoPath : repoPath.slice(slash + 1);
  return (
    GUARD_PRIORITY_NAMES.has(base) ||
    (base.startsWith('eslint.config.') && base.length > 'eslint.config.'.length) ||
    (base.startsWith('.eslintrc.') && base.length > '.eslintrc.'.length) ||
    (base.startsWith('.stylelintrc.') && base.length > '.stylelintrc.'.length)
  );
}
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
    isGuardPriorityPath(change.path) ||
    (change.from !== null && isGuardPriorityPath(change.from))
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

function normalizeGuardChanges(rawTracked: readonly GuardChange[]): GuardChange[] {
  const trackedChanges: GuardChange[] = [];
  for (const c of rawTracked) {
    const p = safeRepoPath(c.path);
    if (p === null) continue;
    const from = c.from === null ? null : safeRepoPath(c.from);
    if (c.from !== null && from === null) continue;
    trackedChanges.push({ ...c, path: p, from });
  }
  return trackedChanges;
}

async function resolveExplicitGitContext(o: {
  cwd: string;
  env: Env;
  base?: string;
}): Promise<{ root: string; git: Git | null; baseRevision: string | null }> {
  try {
    const probed = await probeGitRoot(o.cwd, o.env);
    if ('git' in probed) {
      const baseRevision =
        o.base === undefined ? null : await resolveBaseRevision(probed.git, o.base);
      return { root: probed.root, git: probed.git, baseRevision };
    }
    if (o.base !== undefined) {
      throw new CliError(
        EXIT.USAGE,
        `${o.cwd} is not inside a git work tree; --base requires a git repository`,
      );
    }
    return { root: canonicalPath(o.cwd), git: null, baseRevision: null };
  } catch (err) {
    if (
      err instanceof CliError &&
      o.base === undefined &&
      err.message.includes('git is not installed')
    ) {
      return { root: canonicalPath(o.cwd), git: null, baseRevision: null };
    }
    throw err;
  }
}

function resolveExplicitPaths(root: string, cwd: string, files: readonly string[]): string[] {
  const resolvedPaths: string[] = [];
  const seen = new Set<string>();
  for (const raw of files) {
    if (raw === '' || raw.includes('\u0000')) {
      throw new CliError(EXIT.USAGE, `invalid file path: ${JSON.stringify(raw)}`);
    }
    const abs = path.resolve(cwd, raw);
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
  return resolvedPaths;
}

async function loadExplicitGitStatus(
  git: Git | null,
  root: string,
  baseRevision: string | null,
): Promise<{ gitChangesByPath: Map<string, GuardChange>; untrackedSet: Set<string> }> {
  const gitChangesByPath = new Map<string, GuardChange>();
  if (git === null || baseRevision === null) {
    return { gitChangesByPath, untrackedSet: new Set() };
  }
  const [tracked, untracked] = await Promise.all([
    readGuardChanges(git, baseRevision, null),
    listUntrackedFiles(git, root),
  ]);
  for (const c of normalizeGuardChanges(tracked)) gitChangesByPath.set(c.path, c);
  return { gitChangesByPath, untrackedSet: new Set(untracked) };
}

async function discoverExplicitFiles(o: {
  cwd: string;
  env: Env;
  base?: string;
  files: readonly string[];
}): Promise<CheckDiff> {
  const { root, git, baseRevision } = await resolveExplicitGitContext(o);
  const resolvedPaths = resolveExplicitPaths(root, o.cwd, o.files);
  const { gitChangesByPath, untrackedSet } = await loadExplicitGitStatus(git, root, baseRevision);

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
    changedLines.set(p, fullFileRanges(path.join(root, ...p.split('/'))));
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

async function collectChangedLineRanges(
  git: Git,
  root: string,
  baseRevision: string,
  trackedChanges: readonly GuardChange[],
  untrackedOnly: readonly string[],
): Promise<Map<string, LineRange[]>> {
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
  const patch = new Map<string, LineRange[]>();
  for (const [rawPath, ranges] of parseUnifiedDiff(patchText)) {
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
  return changedLines;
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
  if (baseRevision === null) return discoverUnbornDiff(root, git);

  const [rawTracked, untracked] = await Promise.all([
    readGuardChanges(git, baseRevision, null),
    listUntrackedFiles(git, root),
  ]);
  const trackedChanges = normalizeGuardChanges(rawTracked);
  const trackedPaths = new Set(trackedChanges.map((c) => c.path));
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

  const changedLines = await collectChangedLineRanges(
    git,
    root,
    baseRevision,
    trackedChanges,
    untrackedOnly,
  );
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
