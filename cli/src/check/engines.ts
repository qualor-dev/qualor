import { readdirSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareCodeUnits } from '@qualor/shared';
import { executable, isInside } from '../analyzers/binary';
import type { Logger } from '../log';
import {
  currentPlatformTarget,
  defaultEngineCacheDir,
  installEngines,
  isCompleteEngineCache,
  type PlatformTarget,
} from './install-engines';
import type { ResolvedEngines } from './types';

export interface DiscoverEnginesInput {
  root: string;
  version: string;
  enginesDir?: string;
  rulesDir?: string;
  node?: string;
  offline: boolean;
  ca?: string[];
  env: Readonly<Record<string, string | undefined>>;
  platform?: NodeJS.Platform;
  arch?: string;
  log: Logger;
  install?: typeof installEngines;
  /** `/opt/qualor` unless set; null: the caller has looked there itself. */
  scannerRoot?: string | null;
  homeDir?: string;
}

const VSCODE_EXTENSION_SUBDIRS = [
  '.vscode',
  '.vscode-insiders',
  '.cursor',
  '.windsurf',
  '.vscode-oss',
] as const;

const KNOWN_VSIX_TARGETS = new Set([
  'win32-x64',
  'darwin-arm64',
  'darwin-x64',
  'linux-x64',
  'linux-arm64',
]);

function nonEmpty(value: string | undefined): string | undefined {
  return value === undefined || value.trim() === '' ? undefined : value.trim();
}

/** Whether a switch such as `QUALOR_OFFLINE` is on: `1` or `true`. */
export function isTruthyEnv(value: string | undefined): boolean {
  if (value === undefined) return false;
  const trimmed = value.trim().toLowerCase();
  return trimmed === '1' || trimmed === 'true';
}

function envCaseInsensitive(
  env: Readonly<Record<string, string | undefined>>,
  name: string,
): string | undefined {
  const direct = nonEmpty(env[name]);
  if (direct !== undefined) return direct;
  const lower = name.toLowerCase();
  const key = Object.keys(env).find((k) => k.toLowerCase() === lower);
  return key === undefined ? undefined : nonEmpty(env[key]);
}

function isDirectoryOutside(dirPath: string, root: string): boolean {
  try {
    return statSync(dirPath).isDirectory() && !isInside(root, dirPath);
  } catch {
    return false;
  }
}

function regularFileOutside(filePath: string, root: string): string | null {
  try {
    return statSync(filePath).isFile() && !isInside(root, filePath) ? filePath : null;
  } catch {
    return null;
  }
}

function executableNames(name: string, platform: NodeJS.Platform): string[] {
  return platform === 'win32' ? [`${name}.exe`, `${name}.com`] : [name];
}

function executableInDir(
  dir: string,
  name: string,
  platform: NodeJS.Platform,
  root: string,
): string | null {
  for (const fileName of executableNames(name, platform)) {
    const candidate = path.join(dir, fileName);
    if (executable(candidate, platform) && !isInside(root, candidate)) return candidate;
  }
  return null;
}

function pathDirectories(
  env: Readonly<Record<string, string | undefined>>,
  platform: NodeJS.Platform,
): string[] {
  const raw = envCaseInsensitive(env, 'PATH');
  if (raw === undefined) return [];
  const sep = platform === 'win32' ? ';' : ':';
  return raw
    .split(sep)
    .filter(
      (entry) =>
        entry !== '' &&
        (platform === 'win32' ? path.win32.isAbsolute(entry) : path.posix.isAbsolute(entry)),
    );
}

function resolveFromPath(
  name: string,
  root: string,
  env: Readonly<Record<string, string | undefined>>,
  platform: NodeJS.Platform,
): string | null {
  for (const dir of pathDirectories(env, platform)) {
    const found = executableInDir(dir, name, platform, root);
    if (found !== null) return found;
  }
  return null;
}

function validateExplicitDir(
  raw: string | undefined,
  flagName: string,
  root: string,
  warnings: string[],
  log: Logger,
): { provided: boolean; dir: string | null } {
  if (raw === undefined) return { provided: false, dir: null };
  if (!path.isAbsolute(raw)) {
    const msg = `${flagName} must be an absolute path (${raw})`;
    log.warn(msg);
    warnings.push(msg);
    return { provided: true, dir: null };
  }
  const abs = path.resolve(raw);
  if (isInside(root, abs)) {
    const msg = `${flagName} lies inside the workspace root and was refused (${abs})`;
    log.warn(msg);
    warnings.push(msg);
    return { provided: true, dir: null };
  }
  if (!isDirectoryOutside(abs, root)) {
    const msg = `${flagName} does not exist or is not a directory (${abs})`;
    log.warn(msg);
    warnings.push(msg);
    return { provided: true, dir: null };
  }
  return { provided: true, dir: abs };
}

function resolveVsixLayout(o: {
  enginesDir: string;
  rulesDir: string | null;
  source: string;
  root: string;
  platform: NodeJS.Platform;
  node: string | null;
  warnings: string[];
}): ResolvedEngines {
  const pmdCandidate = path.join(o.enginesDir, 'pmd');
  const pmdDir =
    isDirectoryOutside(pmdCandidate, o.root) &&
    isDirectoryOutside(path.join(pmdCandidate, 'lib'), o.root)
      ? pmdCandidate
      : null;

  return {
    layout: 'vsix',
    source: o.source,
    opengrep: executableInDir(o.enginesDir, 'opengrep', o.platform, o.root),
    astGrep: executableInDir(o.enginesDir, 'ast-grep', o.platform, o.root),
    gitleaks: executableInDir(o.enginesDir, 'gitleaks', o.platform, o.root),
    ruff: executableInDir(o.enginesDir, 'ruff', o.platform, o.root),
    sonarjsWorker: regularFileOutside(path.join(o.enginesDir, 'sonarjs', 'worker.mjs'), o.root),
    pmdDir,
    pmdBin: null,
    goRunner: regularFileOutside(path.join(o.enginesDir, 'golang', 'run.mjs'), o.root),
    staticcheck: executableInDir(o.enginesDir, 'staticcheck', o.platform, o.root),
    rulesDir: o.rulesDir,
    node: o.node,
    warnings: o.warnings,
  };
}

function safeReadDir(dirPath: string): string[] {
  try {
    return readdirSync(dirPath);
  } catch {
    return [];
  }
}

function findScannerPmdDir(scannerRoot: string, root: string): string | null {
  const libDir = path.join(scannerRoot, 'lib');
  if (!isDirectoryOutside(libDir, root)) return null;
  try {
    const candidates = readdirSync(libDir)
      .filter((name) => name.startsWith('pmd-bin-'))
      .toSorted((a, b) => compareCodeUnits(b, a));
    for (const name of candidates) {
      const candidate = path.join(libDir, name);
      if (isDirectoryOutside(path.join(candidate, 'lib'), root)) return candidate;
    }
  } catch {
    return null;
  }
  return null;
}

function tryScannerLayout(o: {
  scannerRoot: string;
  explicitRulesDir: string | null;
  rulesProvided: boolean;
  root: string;
  platform: NodeJS.Platform;
  node: string | null;
  warnings: string[];
}): ResolvedEngines | null {
  if (!isDirectoryOutside(o.scannerRoot, o.root)) return null;
  const binDir = path.join(o.scannerRoot, 'bin');
  const binOk = isDirectoryOutside(binDir, o.root);

  const opengrep = binOk ? executableInDir(binDir, 'opengrep', o.platform, o.root) : null;
  const astGrep = binOk ? executableInDir(binDir, 'ast-grep', o.platform, o.root) : null;
  const gitleaks = binOk ? executableInDir(binDir, 'gitleaks', o.platform, o.root) : null;
  const ruff = binOk ? executableInDir(binDir, 'ruff', o.platform, o.root) : null;
  const staticcheck = binOk ? executableInDir(binDir, 'staticcheck', o.platform, o.root) : null;
  let pmdBin = binOk ? executableInDir(binDir, 'pmd', o.platform, o.root) : null;
  if (pmdBin === null && binOk && o.platform === 'win32') {
    const plainPmd = path.join(binDir, 'pmd');
    if (executable(plainPmd, 'win32') && !isInside(o.root, plainPmd)) pmdBin = plainPmd;
  }

  const sonarjsWorker = regularFileOutside(
    path.join(o.scannerRoot, 'sonarjs', 'worker.mjs'),
    o.root,
  );
  const goRunner = regularFileOutside(path.join(o.scannerRoot, 'go', 'run.mjs'), o.root);
  const pmdDir = findScannerPmdDir(o.scannerRoot, o.root);
  const defaultRules = path.join(o.scannerRoot, 'rules', 'qualor');
  const rulesDir =
    o.explicitRulesDir ??
    (!o.rulesProvided && isDirectoryOutside(defaultRules, o.root) ? defaultRules : null);

  const hasAny =
    opengrep !== null ||
    astGrep !== null ||
    gitleaks !== null ||
    ruff !== null ||
    staticcheck !== null ||
    pmdBin !== null ||
    pmdDir !== null ||
    sonarjsWorker !== null ||
    goRunner !== null ||
    rulesDir !== null;
  if (!hasAny) return null;

  return {
    layout: 'scanner',
    source: o.scannerRoot,
    opengrep,
    astGrep,
    gitleaks,
    ruff,
    sonarjsWorker,
    pmdDir,
    pmdBin,
    goRunner,
    staticcheck,
    rulesDir,
    node: o.node,
    warnings: o.warnings,
  };
}

interface IdeCandidate {
  dir: string;
  patch: number;
  prerelease: boolean;
  priority: number;
  runtimeNode: string | null;
}

function parseMajorMinor(version: string): { major: number; minor: number } | null {
  const m = /^(\d+)\.(\d+)\./.exec(version);
  if (m === null) return null;
  return { major: Number(m[1]), minor: Number(m[2]) };
}

function parseIdePatchAndTarget(
  rest: string,
  allowTargetSuffix: boolean,
): { patch: number; prerelease: boolean; target: string | null } | null {
  const m = /^(\d+)(?:-(.+))?$/.exec(rest);
  if (m?.[1] === undefined) return null;
  const patch = Number(m[1]);
  const suffix = m[2];
  if (suffix === undefined) return { patch, prerelease: false, target: null };
  if (!allowTargetSuffix) return { patch, prerelease: true, target: null };

  for (const t of KNOWN_VSIX_TARGETS) {
    if (suffix === t) return { patch, prerelease: false, target: t };
    if (suffix.endsWith(`-${t}`)) return { patch, prerelease: true, target: t };
  }
  return { patch, prerelease: true, target: null };
}

function buildVsCandidate(
  vsRoot: string,
  entry: string,
  vsPrefix: string,
  root: string,
  platform: NodeJS.Platform,
): IdeCandidate | null {
  if (!entry.startsWith(vsPrefix)) return null;
  const parsed = parseIdePatchAndTarget(entry.slice(vsPrefix.length), false);
  if (parsed === null) return null;
  const dir = path.join(vsRoot, entry);
  if (!isDirectoryOutside(path.join(dir, 'engines'), root)) return null;
  const nodeExe = path.join(dir, 'node.exe');
  const safeNodeExe =
    regularFileOutside(nodeExe, root) !== null && executable(nodeExe, platform) ? nodeExe : null;
  return {
    dir,
    patch: parsed.patch,
    prerelease: parsed.prerelease,
    priority: 0,
    runtimeNode: safeNodeExe,
  };
}

function scanVisualStudioCandidates(o: {
  mm: { major: number; minor: number };
  root: string;
  env: Readonly<Record<string, string | undefined>>;
  platform: NodeJS.Platform;
  candidates: IdeCandidate[];
}): string | null {
  const localAppData =
    o.platform === 'win32' ? envCaseInsensitive(o.env, 'LOCALAPPDATA') : undefined;
  if (localAppData === undefined) return null;
  const vsRoot = path.join(localAppData, 'Qualor', 'VisualStudio', 'runtime');
  if (!isDirectoryOutside(vsRoot, o.root)) return null;

  const vsPrefix = `${o.mm.major}.${o.mm.minor}.`;
  let bestRuntimeNode: { patch: number; path: string } | null = null;
  for (const entry of safeReadDir(vsRoot)) {
    const candidate = buildVsCandidate(vsRoot, entry, vsPrefix, o.root, o.platform);
    if (candidate === null) continue;
    if (
      candidate.runtimeNode !== null &&
      (bestRuntimeNode === null || candidate.patch > bestRuntimeNode.patch)
    ) {
      bestRuntimeNode = { patch: candidate.patch, path: candidate.runtimeNode };
    }
    o.candidates.push(candidate);
  }
  return bestRuntimeNode?.path ?? null;
}

function scanVscodeCandidates(o: {
  mm: { major: number; minor: number };
  root: string;
  homeDir: string;
  currentTarget: PlatformTarget | null;
  candidates: IdeCandidate[];
}): void {
  const extPrefix = `qualor.qualor-vscode-${o.mm.major}.${o.mm.minor}.`;
  VSCODE_EXTENSION_SUBDIRS.forEach((subdir, idx) => {
    const extRoot = path.join(o.homeDir, subdir, 'extensions');
    if (!isDirectoryOutside(extRoot, o.root)) return;
    for (const entry of safeReadDir(extRoot)) {
      if (!entry.startsWith(extPrefix)) continue;
      const parsed = parseIdePatchAndTarget(entry.slice(extPrefix.length), true);
      if (parsed === null) continue;
      if (parsed.target !== null && o.currentTarget !== null && parsed.target !== o.currentTarget) {
        continue;
      }
      const dir = path.join(extRoot, entry);
      if (!isDirectoryOutside(path.join(dir, 'engines'), o.root)) continue;
      o.candidates.push({
        dir,
        patch: parsed.patch,
        prerelease: parsed.prerelease,
        priority: idx + 1,
        runtimeNode: null,
      });
    }
  });
}

function scanIdeCandidates(o: {
  version: string;
  root: string;
  env: Readonly<Record<string, string | undefined>>;
  platform: NodeJS.Platform;
  arch: string;
  homeDir: string;
}): { best: IdeCandidate | null; runtimeNode: string | null } {
  const mm = parseMajorMinor(o.version);
  if (mm === null) return { best: null, runtimeNode: null };
  const currentTarget = currentPlatformTarget(o.platform, o.arch);
  const candidates: IdeCandidate[] = [];

  const runtimeNode = scanVisualStudioCandidates({
    mm,
    root: o.root,
    env: o.env,
    platform: o.platform,
    candidates,
  });
  scanVscodeCandidates({
    mm,
    root: o.root,
    homeDir: o.homeDir,
    currentTarget,
    candidates,
  });

  candidates.sort(
    (a, b) =>
      b.patch - a.patch || Number(a.prerelease) - Number(b.prerelease) || a.priority - b.priority,
  );
  return { best: candidates[0] ?? null, runtimeNode };
}

export function resolveSafeNode(o: {
  explicit?: string;
  runtimeNode?: string;
  root: string;
  env: Readonly<Record<string, string | undefined>>;
  platform?: NodeJS.Platform;
  execPath?: string;
  isBun?: boolean;
}): string | null {
  const platform = o.platform ?? process.platform;
  if (o.explicit !== undefined) {
    if (
      o.explicit === '' ||
      !path.isAbsolute(o.explicit) ||
      isInside(o.root, o.explicit) ||
      !executable(o.explicit, platform)
    ) {
      return null;
    }
    return path.resolve(o.explicit);
  }

  if (o.runtimeNode !== undefined && o.runtimeNode !== '' && path.isAbsolute(o.runtimeNode)) {
    if (!isInside(o.root, o.runtimeNode) && executable(o.runtimeNode, platform)) {
      return path.resolve(o.runtimeNode);
    }
  }

  const isBun = o.isBun ?? 'bun' in process.versions;
  const execPath = o.execPath ?? process.execPath;
  if (
    !isBun &&
    execPath !== '' &&
    path.isAbsolute(execPath) &&
    !isInside(o.root, execPath) &&
    executable(execPath, platform)
  ) {
    return execPath;
  }

  return resolveFromPath('node', o.root, o.env, platform);
}

async function tryAutoInstallEngines(o: {
  input: DiscoverEnginesInput;
  root: string;
  platform: NodeJS.Platform;
  arch: string;
  target: PlatformTarget | null;
  cacheDir: string;
  rulesCheck: { dir: string | null; provided: boolean };
  warnings: string[];
  vsixResult: (enginesDir: string, defaultRulesDir: string, source: string) => ResolvedEngines;
}): Promise<ResolvedEngines | null> {
  const isOffline = o.input.offline || isTruthyEnv(o.input.env['QUALOR_OFFLINE']);
  if (isOffline || (o.rulesCheck.provided && o.rulesCheck.dir === null)) return null;
  if (o.target === null && o.input.install === undefined) return null;
  if (isInside(o.root, o.cacheDir)) {
    const notice = `engine cache directory lies inside the workspace root and auto-download was skipped (${o.cacheDir})`;
    o.input.log.warn(notice);
    o.warnings.push(notice);
    return null;
  }
  const installFn = o.input.install ?? installEngines;
  try {
    const installed = await installFn({
      version: o.input.version,
      ca: o.input.ca,
      env: o.input.env,
      platform: o.platform,
      arch: o.arch,
      log: o.input.log,
    });
    return o.vsixResult(installed.enginesDir, installed.rulesDir, installed.dir);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    const notice = `failed to auto-install Qualor engines (${reason}); falling back to PATH (run \`qualor engines install\` to retry, or set QUALOR_OFFLINE=1 to stop trying)`;
    o.input.log.warn(notice);
    o.warnings.push(notice);
    return null;
  }
}

async function discoverDefaultEngines(o: {
  input: DiscoverEnginesInput;
  root: string;
  platform: NodeJS.Platform;
  arch: string;
  node: string | null;
  ide: { best: IdeCandidate | null; runtimeNode: string | null };
  rulesCheck: { dir: string | null; provided: boolean };
  warnings: string[];
  vsixResult: (enginesDir: string, defaultRulesDir: string, source: string) => ResolvedEngines;
}): Promise<ResolvedEngines | null> {
  // 2. /opt/qualor scanner layout
  const { scannerRoot = '/opt/qualor' } = o.input;
  const scanner =
    scannerRoot === null
      ? null
      : tryScannerLayout({
          scannerRoot,
          explicitRulesDir: o.rulesCheck.dir,
          rulesProvided: o.rulesCheck.provided,
          root: o.root,
          platform: o.platform,
          node: o.node,
          warnings: o.warnings,
        });
  if (scanner !== null) return scanner;

  // 3. Versioned user cache with .complete.json
  const target = currentPlatformTarget(o.platform, o.arch);
  const cacheDir = defaultEngineCacheDir(o.input.version, o.input.env, o.platform);
  if (
    !isInside(o.root, cacheDir) &&
    isCompleteEngineCache(cacheDir, o.input.version, target) &&
    isDirectoryOutside(path.join(cacheDir, 'engines'), o.root)
  ) {
    return o.vsixResult(path.join(cacheDir, 'engines'), path.join(cacheDir, 'rules'), cacheDir);
  }

  // 4. Installed Visual Studio runtime and VS Code / fork extensions matching major.minor
  if (o.ide.best !== null) {
    return o.vsixResult(
      path.join(o.ide.best.dir, 'engines'),
      path.join(o.ide.best.dir, 'rules'),
      o.ide.best.dir,
    );
  }

  // 5. Auto-download once when 1-4 miss and not offline and explicit --rules-dir was not refused
  return tryAutoInstallEngines({ ...o, target, cacheDir });
}

export async function discoverEngines(input: DiscoverEnginesInput): Promise<ResolvedEngines> {
  const platform = input.platform ?? process.platform;
  const arch = input.arch ?? process.arch;
  const root = path.resolve(input.root);
  const warnings: string[] = [];

  if (
    input.node !== undefined &&
    (input.node === '' || !path.isAbsolute(input.node) || isInside(root, input.node))
  ) {
    const msg = `--node lies inside the workspace root or is not absolute and was refused (${input.node})`;
    input.log.warn(msg);
    warnings.push(msg);
  }

  const flagEngines = nonEmpty(input.enginesDir);
  const rawExplicitEngines = flagEngines ?? nonEmpty(input.env['QUALOR_ENGINES_DIR']);
  const flagRules = nonEmpty(input.rulesDir);
  const rawExplicitRules = flagRules ?? nonEmpty(input.env['QUALOR_RULES_DIR']);
  const enginesCheck = validateExplicitDir(
    rawExplicitEngines,
    flagEngines !== undefined ? '--engines-dir' : 'QUALOR_ENGINES_DIR',
    root,
    warnings,
    input.log,
  );
  const rulesCheck = validateExplicitDir(
    rawExplicitRules,
    flagRules !== undefined ? '--rules-dir' : 'QUALOR_RULES_DIR',
    root,
    warnings,
    input.log,
  );

  const homeDir =
    input.homeDir ??
    nonEmpty(input.env['HOME']) ??
    envCaseInsensitive(input.env, 'USERPROFILE') ??
    os.homedir();
  const ide = scanIdeCandidates({
    version: input.version,
    root,
    env: input.env,
    platform,
    arch,
    homeDir,
  });
  const node = resolveSafeNode({
    explicit: input.node,
    runtimeNode: ide.runtimeNode ?? undefined,
    root,
    env: input.env,
    platform,
  });

  const vsixResult = (
    enginesDir: string,
    defaultRulesDir: string,
    source: string,
  ): ResolvedEngines => {
    const resolvedRules =
      rulesCheck.dir ??
      (!rulesCheck.provided && isDirectoryOutside(defaultRulesDir, root) ? defaultRulesDir : null);
    return resolveVsixLayout({
      enginesDir,
      rulesDir: resolvedRules,
      source,
      root,
      platform,
      node,
      warnings,
    });
  };

  // 1. Explicit --engines-dir / QUALOR_ENGINES_DIR (must be outside workspace root)
  if (enginesCheck.dir !== null) {
    return vsixResult(
      enginesCheck.dir,
      path.join(path.dirname(enginesCheck.dir), 'rules'),
      enginesCheck.dir,
    );
  }

  if (!enginesCheck.provided) {
    const found = await discoverDefaultEngines({
      input,
      root,
      platform,
      arch,
      node,
      ide,
      rulesCheck,
      warnings,
      vsixResult,
    });
    if (found !== null) return found;
  }

  // 6. PATH fallback strictly excluding binaries inside root
  return {
    layout: 'path',
    source: 'path',
    opengrep: resolveFromPath('opengrep', root, input.env, platform),
    astGrep: resolveFromPath('ast-grep', root, input.env, platform),
    gitleaks: resolveFromPath('gitleaks', root, input.env, platform),
    ruff: resolveFromPath('ruff', root, input.env, platform),
    sonarjsWorker: null,
    pmdDir: null,
    pmdBin: null,
    goRunner: null,
    staticcheck: null,
    rulesDir: rulesCheck.dir,
    node,
    warnings,
  };
}
