import { closeSync, lstatSync, openSync, readFileSync, readSync, statSync } from 'node:fs';
import path from 'node:path';
import { normalizeRepoPath, type NormalizeWarning, type ReportFinding } from '@qualor/shared';
import { staysInside, within } from '../analyzers/binary';
import { readsEslintrc } from '../analyzers/eslint';
import { gitleaksRepoFiles } from '../analyzers/gitleaks';
import type { Settings } from '../config/settings';
import { discoverFiles, scopeOne } from '../discovery/discover';
import type { Git } from '../git/git';
import {
  ANALYZER_NAMES,
  analyzerConfigFiles,
  CONFIG_FILE_ANALYZERS,
  configurationPaths,
  configurationRead,
  eslintAskedFor,
  filesLeavingTriggered,
  switchOffReads,
  type AnalyzerId,
} from '../guard/analysis-config';
import { guardConfigs, repoConfigPath, type GuardConfigs } from '../guard/config';
import {
  readGuardChanges,
  readTextsAt,
  readWorkingText,
  regularFilesAt,
  removalHunks,
} from '../guard/git';
import { guardFindings, maskGuardFindings, type GuardSides } from '../guard/pass';
import { isUnreadable, NO_TEXT, textOrNull, textsOf, type GuardChange } from '../guard/types';
import { silentLogger } from '../log';
import { loadParsers, type Parsers } from '../parse/grammars';
import { Warnings } from '../warnings';
import type { CheckDiff } from './diff';

export interface CheckGuardResult {
  findings: ReportFinding[];
  warnings: NormalizeWarning[];
  skippedReason: string | null;
  durationMs: number;
}

const GITIGNORE = /(?:^|\/)\.gitignore$/;
const HEAD_SNIFF_BYTES = 8 * 1024;
const ANALYZER_IDS = Object.keys(ANALYZER_NAMES) as AnalyzerId[];

const elapsed = (started: number): number => Math.max(0, Math.round(performance.now() - started));

function safeAbs(root: string, repoPath: string): string | null {
  const abs = path.join(root, ...repoPath.split('/'));
  if (!within(path.resolve(root), path.resolve(abs)) || !staysInside(root, abs)) return null;
  let current = root;
  for (const segment of repoPath.split('/')) {
    current = path.join(current, segment);
    try {
      if (lstatSync(current).isSymbolicLink()) return null;
    } catch {
      return null;
    }
  }
  return abs;
}

function isRegularFileInside(root: string, repoPath: string): boolean {
  const abs = safeAbs(root, repoPath);
  if (abs === null) return false;
  try {
    return lstatSync(abs).isFile();
  } catch {
    return false;
  }
}

function isDirectoryInside(root: string, rel: string): boolean {
  const abs = path.join(root, rel);
  if (!within(path.resolve(root), path.resolve(abs)) || !staysInside(root, abs)) return false;
  try {
    return statSync(abs).isDirectory();
  } catch {
    return false;
  }
}

function binaryAtSafe(root: string, repoPath: string): boolean {
  const abs = safeAbs(root, repoPath);
  if (abs === null) return true;
  let fd: number | null = null;
  try {
    fd = openSync(abs, 'r');
    const buffer = Buffer.alloc(HEAD_SNIFF_BYTES);
    const n = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, n).includes(0);
  } catch {
    return true;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

function readWorkingTextSafe(root: string, repoPath: string) {
  return safeAbs(root, repoPath) === null ? NO_TEXT.missing : readWorkingText(root, repoPath);
}

function readHeadBytes(root: string, repoPath: string): Uint8Array | null {
  const abs = safeAbs(root, repoPath);
  if (abs === null) return null;
  let fd: number | null = null;
  try {
    if (!lstatSync(abs).isFile()) return null;
    fd = openSync(abs, 'r');
    const buffer = Buffer.alloc(HEAD_SNIFF_BYTES);
    const n = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, n);
  } catch {
    return null;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

function entryMatches(entry: string, file: string): boolean {
  if (entry.startsWith('**/')) return path.posix.basename(file) === entry.slice(3);
  return file === entry || file.startsWith(`${entry}/`);
}

function needsFullDiscovery(o: {
  configs: GuardConfigs;
  changes: readonly GuardChange[];
  configPath: string;
  analyzerFiles: ReadonlyMap<string, readonly string[]>;
}): boolean {
  if (filesLeavingTriggered({ configs: o.configs, changed: o.changes })) return true;
  const head = o.configs.head.config;
  const base = o.configs.base?.config ?? head;
  const watchedConfigs = new Set([
    o.configPath,
    ...configurationPaths(base),
    ...configurationPaths(head),
  ]);
  const analyzerEntries = [...o.analyzerFiles.values()].flat();
  return o.changes.some((change) =>
    [change.path, change.from].some(
      (p) =>
        p !== null &&
        (watchedConfigs.has(p) ||
          GITIGNORE.test(p) ||
          analyzerEntries.some((entry) => entryMatches(entry, p))),
    ),
  );
}

async function computeSkippedForConfiguration(o: {
  git: Git;
  root: string;
  baseRevision: string;
  configs: GuardConfigs;
  changes: readonly GuardChange[];
  configPath: string;
  ranEngines: ReadonlySet<string>;
  env: NodeJS.ProcessEnv;
}): Promise<Set<string>> {
  const skipped = new Set<string>();
  const baseSide = o.configs.base;
  if (baseSide === null) return skipped;
  const reads = switchOffReads({
    configs: o.configs,
    changed: o.changes,
    configPath: o.configPath,
  });
  if (reads.head.length === 0) return skipped;

  const basePaths = [...new Set([...reads.base, 'package.json'])];
  const headPaths = [...new Set(reads.head)];
  const [baseTexts, headTexts] = await Promise.all([
    readTextsAt(o.git, o.baseRevision, basePaths),
    Promise.resolve(new Map(headPaths.map((p) => [p, readWorkingTextSafe(o.root, p)] as const))),
  ]);
  const baseEslint = eslintAskedFor(baseTexts.get('package.json'));

  for (const id of CONFIG_FILE_ANALYZERS) {
    if (!o.ranEngines.has(id)) continue;
    const before = configurationRead(id, baseSide.config, (p) => baseTexts.get(p));
    if (before === null) continue;
    const wasRead =
      before.kind === 'reads' ||
      (id === 'eslint' &&
        before.kind === 'legacy' &&
        readsEslintrc(baseEslint?.major ?? null, o.env));
    if (!wasRead) continue;

    const after = configurationRead(id, o.configs.head.config, (p) => headTexts.get(p));
    if (
      after === null ||
      after.kind === 'none' ||
      after.kind === 'legacy' ||
      after.kind === 'refused'
    ) {
      skipped.add(id);
    }
  }
  return skipped;
}

function mergeChangesWithUntracked(diff: CheckDiff): GuardChange[] {
  const seen = new Set(diff.changes.map((c) => c.path));
  const extra: GuardChange[] = [];
  for (const p of diff.untrackedPaths) {
    if (!seen.has(p)) {
      seen.add(p);
      extra.push({ status: 'A', path: p, from: null });
    }
  }
  return extra.length === 0 ? [...diff.changes] : [...diff.changes, ...extra];
}

function normalizeChange(c: GuardChange): GuardChange | null {
  try {
    const p = normalizeRepoPath(c.path);
    const from = c.from === null ? null : normalizeRepoPath(c.from);
    return { ...c, path: p, from };
  } catch {
    return null;
  }
}

async function resolveGuardChanges(diff: CheckDiff): Promise<GuardChange[]> {
  if (!diff.explicitFiles || diff.git === null || diff.baseRevision === null) {
    return mergeChangesWithUntracked(diff);
  }
  const explicitPaths = new Set(diff.changes.map((c) => c.path));
  const tracked = await readGuardChanges(diff.git, diff.baseRevision, null);
  const out: GuardChange[] = [];
  const seen = new Set<string>();
  for (const raw of tracked) {
    const c = normalizeChange(raw);
    if (c === null || !explicitPaths.has(c.path)) continue;
    out.push(c);
    seen.add(c.path);
  }
  for (const p of diff.untrackedPaths) {
    if (explicitPaths.has(p) && !seen.has(p)) {
      seen.add(p);
      out.push({ status: 'A', path: p, from: null });
    }
  }
  return out;
}

function scopedChangedFiles(
  root: string,
  changes: readonly GuardChange[],
  settings: Settings,
): Set<string> {
  const headFiles = new Set<string>();
  for (const c of changes) {
    if (c.status === 'D' || (c.status === 'T' && c.headRegular === false)) continue;
    const content = readHeadBytes(root, c.path);
    if (content === null) continue;
    const scoped = scopeOne({
      root,
      relPath: c.path,
      config: settings.config,
      content,
      log: silentLogger,
    });
    if (scoped.inScope) headFiles.add(scoped.file.path);
  }
  return headFiles;
}

export async function runCheckGuard(o: {
  diff: CheckDiff;
  settings: Settings;
  env: NodeJS.ProcessEnv;
  secrets: { texts: readonly string[]; unknown: boolean };
  parsers?: Parsers;
}): Promise<CheckGuardResult> {
  const started = performance.now();
  const { diff, settings, env } = o;

  if (diff.baseRevision === null || diff.git === null) {
    return {
      findings: [],
      warnings: [],
      skippedReason: 'no base commit available for guard check',
      durationMs: 0,
    };
  }
  const changes = await resolveGuardChanges(diff);
  if (diff.empty || changes.length === 0) {
    return { findings: [], warnings: [], skippedReason: null, durationMs: elapsed(started) };
  }

  const { root, git, baseRevision } = diff;
  const configPath = repoConfigPath(root, settings.configPath);
  let baseText: string | null = null;
  let baseReadable = configPath !== null;
  let headText: string | null = null;

  if (configPath !== null) {
    const read = (await readTextsAt(git, baseRevision, [configPath])).get(configPath);
    baseReadable = !isUnreadable(read);
    baseText = textOrNull(read);
    headText = textOrNull(readWorkingTextSafe(root, configPath));
  } else if (settings.configPath !== null) {
    try {
      headText = readFileSync(settings.configPath, 'utf8');
    } catch {
      headText = null;
    }
  }
  const { configs, warnings: configWarnings } = guardConfigs({
    baseText,
    headText,
    baseReadable,
    env,
  });

  const effectiveConfigPath = configPath ?? 'qualor.yml';
  const ranEngines = new Set<string>(
    ANALYZER_IDS.filter((id) => settings.config.analyzers[id].enabled !== false),
  );
  const [baseFiles, skippedForConfiguration] = await Promise.all([
    regularFilesAt(git, baseRevision).then((list) => new Set(list)),
    computeSkippedForConfiguration({
      git,
      root,
      baseRevision,
      configs,
      changes,
      configPath: effectiveConfigPath,
      ranEngines,
      env,
    }),
  ]);

  const analyzerFiles = analyzerConfigFiles({
    configs,
    ranEngines,
    existsAtBase: (p) => baseFiles.has(p),
    existsAtHead: (p) => isRegularFileInside(root, p),
    gitleaksFiles: gitleaksRepoFiles(root, settings.config, env),
  });

  const headFiles = needsFullDiscovery({
    configs,
    changes,
    configPath: effectiveConfigPath,
    analyzerFiles,
  })
    ? new Set(
        discoverFiles({
          root,
          config: settings.config,
          warnings: new Warnings(),
          log: silentLogger,
        }).map((f) => f.path),
      )
    : scopedChangedFiles(root, changes, settings);

  let tracked: Promise<string[]> | undefined;
  const headTracked = () =>
    (tracked ??= regularFilesAt(git, null).then((all) => {
      const merged = new Set([...all, ...diff.untrackedPaths]);
      return [...merged].filter((p) => isRegularFileInside(root, p));
    }));

  const sides: GuardSides = {
    changes,
    configs,
    configPath: effectiveConfigPath,
    headFiles,
    ranEngines,
    skippedForConfiguration,
    dependenciesInstalled: isDirectoryInside(root, 'node_modules'),
    env,
    texts: async (side, paths) =>
      side === 'base'
        ? readTextsAt(git, baseRevision, paths)
        : new Map(paths.map((p) => [p, readWorkingTextSafe(root, p)] as const)),
    hunks: (paths) => removalHunks(git, baseRevision, null, paths),
    headTracked,
    isBinaryAtHead: (p) => binaryAtSafe(root, p),
    gitignores: async () => {
      const baseIgnores = [...baseFiles].filter((p) => GITIGNORE.test(p));
      const headIgnores = (await headTracked()).filter((p) => GITIGNORE.test(p));
      return {
        base: textsOf(await readTextsAt(git, baseRevision, baseIgnores)),
        head: textsOf(new Map(headIgnores.map((p) => [p, readWorkingTextSafe(root, p)] as const))),
      };
    },
    analyzerFiles,
    reportEdits: true,
  };

  const parsers = o.parsers ?? (await loadParsers());
  try {
    const { findings: rawFindings, warnings: guardWarnings } = await guardFindings(sides, parsers);
    return {
      findings: maskGuardFindings(rawFindings, o.secrets),
      warnings: [...configWarnings, ...guardWarnings],
      skippedReason: null,
      durationMs: elapsed(started),
    };
  } finally {
    if (o.parsers === undefined) parsers.delete();
  }
}
