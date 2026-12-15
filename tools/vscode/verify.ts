import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { wasmFiles } from '../../cli/scripts/build-node';
import { MAX_VSIX_UNCOMPRESSED_BYTES } from '../../cli/src/check/install-engines';
import { ENGINE_BINARIES } from '../../cli/src/lsp/analyze-file';
import { PMD_EDITOR_JARS } from '../../cli/src/lsp/pmd-launcher';
import { qualorRulesPins } from '../../cli/test/install-pins';
import { qualorManifestSchema, type QualorManifest } from '../../packages/shared/src/rules/qualor';
import { REPO_ROOT } from '../deploy/stack';
import { peSecurityDirectory, type SignerKind } from '../release/authenticode';
import { binaryFormat } from '../release/binary';
import type { Version } from '../release/version';
import { identity, zipListing, type ZipEntry } from '../release/vsix';
import { SONARJS_FILES, treeSha256, type TreeFile } from './engine-folders';
import { gitleaksRecipe, staticcheckRecipe } from './go-builds';
import { editorPins, OPENGREP_WINDOWS_DLLS } from './pins';
import {
  exe,
  TARGET_FORMAT,
  VSCODE_EXTENSION_ID,
  VSCODE_OUT,
  vscodeVsixName,
  type VsixKind,
  type VsixTarget,
} from './targets';

/**
 * Checks a VSIX file of the editor extension (plan 0.18-6 Task 9): its layout, the format of each
 * program per target, the pins in engines/manifest.json, the rules pack, the Authenticode
 * signatures and the size. The packager, the Windows check, the smoke and the release read VSIX
 * files through it.
 */

export const VSIX_SIZE_LIMIT = 250 * 1024 * 1024;
export const VSIX_SIZE_WARNING = 200 * 1024 * 1024;

/** The five programs of engines/, `.exe` on Windows. */
export const ENGINE_PROGRAMS = ['opengrep', 'gitleaks', 'ruff', 'ast-grep', 'staticcheck'] as const;

export interface AssetProgram {
  version: string;
  asset: string;
  assetSha256: string;
  sha256: string;
  /** Companion DLLs beside `opengrep.exe` on `win32-x64`, mapping filename to signed SHA-256. */
  dlls?: Record<string, string>;
}

export interface EnginesManifest {
  target: VsixTarget;
  qualor: string;
  opengrep: AssetProgram;
  ruff: AssetProgram;
  astGrep: AssetProgram;
  gitleaks: { version: string; sourceSha256: string; goImage: string; sha256: string };
  staticcheck: { version: string; goImage: string; goSumSha256: string; sha256: string };
  sonarjs: { version: string; sha256: string };
  pmd: { version: string; distSha256: string; sha256: string };
  golang: { sha256: string };
  rules: { version: string; sha256: string };
  signing: SignerKind | null;
}

export interface PinInputs {
  installSh: string;
  dockerfile: string;
  installGoSh: string;
  goSum: string;
}

type AssetPins = Omit<AssetProgram, 'sha256' | 'dlls'>;

/** The manifest without the SHA-256 of every packed file and without the signer. */
export interface PinnedManifest {
  target: VsixTarget;
  qualor: string;
  opengrep: AssetPins;
  ruff: AssetPins;
  astGrep: AssetPins;
  gitleaks: Omit<EnginesManifest['gitleaks'], 'sha256'>;
  staticcheck: Omit<EnginesManifest['staticcheck'], 'sha256'>;
  sonarjs: { version: string };
  pmd: Omit<EnginesManifest['pmd'], 'sha256'>;
  golang: Record<string, never>;
  /** The pack archive's SHA-256 is a pin, not a packed file. */
  rules: { version: string; sha256: string };
}

const INSTALL_SH = 'install.sh';
const DOCKERFILE = 'deploy/scanner/Dockerfile';
const GO_SUM = 'tools/analyzers/go-tools/staticcheck/go.sum';

const sha256 = (data: Uint8Array | string): string =>
  createHash('sha256').update(data).digest('hex');

function shellVariable(text: string, name: string): string {
  const m = new RegExp(`^${name}=([^\\s#]+)`, 'm').exec(text);
  if (!m?.[1]) throw new Error(`${INSTALL_SH} has no ${name}`);
  return m[1];
}

/** The pinned manifest, and for each field the text that finishes "<field> is not …" when it differs. */
function pinnedParts(
  p: PinInputs,
  target: VsixTarget,
  v: Version,
): { manifest: PinnedManifest; from: Record<string, string> } {
  const assets = editorPins(p.installSh, target);
  const g = gitleaksRecipe(p.dockerfile, p.installSh);
  const s = staticcheckRecipe(p.dockerfile, p.installGoSh, p.goSum);
  const rules = qualorRulesPins(p.installSh);
  const asset = (a: (typeof assets)[keyof typeof assets]): AssetPins => ({
    version: a.version,
    asset: a.asset,
    assetSha256: a.sha256,
  });
  const manifest: PinnedManifest = {
    target,
    qualor: `${v.major}.${v.minor}.${v.patch}`,
    opengrep: asset(assets.opengrep),
    ruff: asset(assets.ruff),
    astGrep: asset(assets['ast-grep']),
    gitleaks: { version: g.version, sourceSha256: g.sourceSha256, goImage: g.goImage },
    staticcheck: { version: s.version, goImage: s.goImage, goSumSha256: s.goSumSha256 },
    sonarjs: { version: shellVariable(p.installSh, 'SONARJS_VERSION') },
    pmd: {
      version: shellVariable(p.installSh, 'PMD_VERSION'),
      distSha256: shellVariable(p.installSh, 'PMD_SHA256'),
    },
    golang: {},
    rules: { version: rules.version, sha256: rules.sha256 },
  };
  const sh = `${INSTALL_SH}'s`;
  const df = `${DOCKERFILE}'s`;
  const from: Record<string, string> = {
    target,
    qualor: manifest.qualor,
    'opengrep.version': `${sh} ${manifest.opengrep.version}`,
    'opengrep.asset': `${sh} ${manifest.opengrep.asset}`,
    'opengrep.assetSha256': `${sh} ${assets.opengrep.pinName}`,
    'ruff.version': `${sh} ${manifest.ruff.version}`,
    'ruff.asset': `${sh} ${manifest.ruff.asset}`,
    'ruff.assetSha256': `${sh} ${assets.ruff.pinName}`,
    'astGrep.version': `${sh} ${manifest.astGrep.version}`,
    'astGrep.asset': `${sh} ${manifest.astGrep.asset}`,
    'astGrep.assetSha256': `${sh} ${assets['ast-grep'].pinName}`,
    'gitleaks.version': `${sh} ${manifest.gitleaks.version}`,
    'gitleaks.sourceSha256': `${df} GITLEAKS_SOURCE_SHA256`,
    'gitleaks.goImage': `${df} ${manifest.gitleaks.goImage}`,
    'staticcheck.version': `${df} ${manifest.staticcheck.version}`,
    'staticcheck.goImage': `${df} ${manifest.staticcheck.goImage}`,
    'staticcheck.goSumSha256': `the SHA-256 of ${GO_SUM}`,
    'sonarjs.version': `${sh} ${manifest.sonarjs.version}`,
    'pmd.version': `${sh} ${manifest.pmd.version}`,
    'pmd.distSha256': `${sh} PMD_SHA256`,
    'rules.version': `${sh} ${manifest.rules.version}`,
    'rules.sha256': `${sh} QUALOR_RULES_SHA256`,
  };
  return { manifest, from };
}

/** What install.sh, the scanner's Dockerfile and install-go.sh pin for the VSIX of `target`. */
export function pinnedManifest(p: PinInputs, target: VsixTarget, v: Version): PinnedManifest {
  return pinnedParts(p, target, v).manifest;
}

const mib = (bytes: number): string => (bytes / 1048576).toFixed(2);

export function sizeCheck(
  file: string,
  bytes: number,
): { problem: string | null; warning: string | null } {
  if (bytes > VSIX_SIZE_LIMIT) {
    return {
      problem: `${file}: ${mib(bytes)} MiB is over the ${VSIX_SIZE_LIMIT / 1048576} MiB limit (Open VSX refuses more than 256 MiB); move OpenGrep to a verified download (design §5.2 option 2) or shrink the bundle`,
      warning: null,
    };
  }
  if (bytes > VSIX_SIZE_WARNING) {
    return {
      problem: null,
      warning: `${file}: ${mib(bytes)} MiB, above ${VSIX_SIZE_WARNING / 1048576} MiB of the ${VSIX_SIZE_LIMIT / 1048576} MiB limit`,
    };
  }
  return { problem: null, warning: null };
}

export interface VsixExpectation {
  kind: VsixKind;
  version: Version;
  pins: PinInputs;
}

const ENGINES = 'extension/engines/';
const RULES = 'extension/rules/';
const ENGINES_MANIFEST = `${ENGINES}manifest.json`;
const RULES_MANIFEST = `${RULES}manifest.json`;
/** ENGINE_BINARIES values that name a folder; PMD_EDITOR_JARS lists what is in it. */
const DIRECTORY_BINARIES: ReadonlySet<string> = new Set(['pmd/lib']);
const HEAD_BYTES = 4096;

/** The manifest key of each program. */
const PROGRAM_KEY = {
  opengrep: 'opengrep',
  gitleaks: 'gitleaks',
  ruff: 'ruff',
  'ast-grep': 'astGrep',
  staticcheck: 'staticcheck',
} as const;

type Add = (problem: string) => void;

/** The zip's entries, each read once on demand. */
class Vsix {
  readonly entries: Map<string, ZipEntry>;
  private readonly cache = new Map<string, Buffer>();
  constructor(list: ZipEntry[]) {
    this.entries = new Map(list.map((e) => [e.name, e]));
  }
  has(name: string): boolean {
    return this.entries.has(name);
  }
  bytes(name: string): Buffer | null {
    const hit = this.cache.get(name);
    if (hit) return hit;
    const entry = this.entries.get(name);
    if (!entry) return null;
    const data = entry.data();
    this.cache.set(name, data);
    return data;
  }
  /** The parsed JSON file: undefined when absent, null when it is not JSON. */
  json(name: string): unknown {
    const data = this.bytes(name);
    if (data === null) return undefined;
    try {
      return JSON.parse(data.toString('utf8'));
    } catch {
      return null;
    }
  }
  /** The files under `prefix` (a folder name ending in '/'), their paths relative to it. */
  under(prefix: string): TreeFile[] {
    const out: TreeFile[] = [];
    for (const name of this.entries.keys()) {
      if (name.startsWith(prefix) && !name.endsWith('/')) {
        out.push({ path: name.slice(prefix.length), data: this.bytes(name) ?? Buffer.alloc(0) });
      }
    }
    return out;
  }
}

const isRecord = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x);

function layoutProblems(names: readonly string[], kind: VsixKind, add: Add): void {
  for (const name of names) {
    if (name === 'extension.vsixmanifest' || name === '[Content_Types].xml') continue;
    if (!name.startsWith('extension/')) {
      add(`${name} is outside extension/: VS Code does not install it`);
    } else if (name.startsWith('extension/bin/')) {
      add(`${name}: no VSIX carries bin/ (the CLI is cli/qualor.mjs)`);
    } else if (kind === 'universal' && (name.startsWith(ENGINES) || name.startsWith(RULES))) {
      add(`${name}: the universal VSIX holds no engine and no rules pack`);
    }
  }
}

function targetProblem(kind: VsixKind, found: string | undefined): string | null {
  if (kind === 'universal') {
    if (found === undefined) return null;
    return `extension.vsixmanifest names the target ${found}; the universal VSIX names none`;
  }
  if (found === undefined) return `extension.vsixmanifest names no target, not ${kind}`;
  return found === kind ? null : `extension.vsixmanifest names the target ${found}, not ${kind}`;
}

function identityProblems(z: Vsix, e: VsixExpectation, add: Add): void {
  manifestIdentityProblems(z, e, add);
  packageJsonProblems(z, add);
}

function manifestIdentityProblems(z: Vsix, e: VsixExpectation, add: Add): void {
  const manifest = z.bytes('extension.vsixmanifest');
  if (manifest === null) return add('no extension.vsixmanifest in it');
  const { Id, Publisher, Version, TargetPlatform } = identity(manifest.toString('utf8'));
  const id = `${Publisher ?? '(none)'}.${Id ?? '(none)'}`;
  if (id !== VSCODE_EXTENSION_ID) add(`it is the extension ${id}, not ${VSCODE_EXTENSION_ID}`);
  const want = `${e.version.major}.${e.version.minor}.${e.version.patch}`;
  if (Version !== want) add(`its version is ${Version ?? '(none)'}, not ${want}`);
  const target = targetProblem(e.kind, TargetPlatform);
  if (target !== null) add(target);
}

function packageJsonProblems(z: Vsix, add: Add): void {
  const pkg = z.json('extension/package.json');
  if (pkg === undefined) return add('no extension/package.json in it');
  if (!isRecord(pkg)) return add('extension/package.json is not a JSON object');
  const id = `${String(pkg.publisher ?? '(none)')}.${String(pkg.name ?? '(none)')}`;
  if (id !== VSCODE_EXTENSION_ID) {
    add(`extension/package.json is the extension ${id}, not ${VSCODE_EXTENSION_ID}`);
  }
  const main = typeof pkg.main === 'string' ? `extension/${pkg.main.replace(/^\.\//, '')}` : null;
  if (main !== null && !z.has(main)) add(`no ${main} in it`);
}

function requiredProblems(z: Vsix, add: Add): void {
  // vsce packs the README as readme.md and a LICENSE without an extension as LICENSE.txt.
  const required = [
    'package.json',
    'readme.md',
    'LICENSE.txt',
    'THIRD-PARTY-NOTICES.txt',
    'cli/qualor.mjs',
    ...wasmFiles().map((f) => `cli/wasm/${f.name}`),
  ];
  for (const rel of required) {
    if (!z.has(`extension/${rel}`)) add(`no extension/${rel} in it`);
  }
}

const programNames = (target: VsixTarget): string[] =>
  ENGINE_PROGRAMS.map((p) => `${ENGINES}${exe(p, target)}`);

const windowsCompanionNames = (target: VsixTarget): string[] =>
  target === 'win32-x64' ? OPENGREP_WINDOWS_DLLS.map((d) => `${ENGINES}${d}`) : [];

/** Every entry whose header is a PE file: only the signed programs and OpenGrep DLLs of the Windows VSIX may be. */
function windowsProblems(z: Vsix, target: VsixTarget | null, kind: VsixKind, add: Add): void {
  const programs = new Set(
    target === 'win32-x64' ? [...programNames(target), ...windowsCompanionNames(target)] : [],
  );
  for (const [name, entry] of z.entries) {
    if (name.endsWith('/') || entry.size < 0x40) continue;
    const head = (z.bytes(name) ?? Buffer.alloc(0)).subarray(0, HEAD_BYTES);
    const pe = peSecurityDirectory(head);
    if (pe === null) continue;
    if (!programs.has(name)) {
      add(`${name} is a Windows program the ${kind} VSIX does not carry`);
    } else if (pe.size === 0 || pe.offset === 0) {
      add(`${name} is not signed (no Authenticode certificate table)`);
    }
  }
}

function formatName(b: Uint8Array): string {
  const f = binaryFormat(b);
  return f === null ? 'not a known program' : `${f.format}/${f.arch}`;
}

/** The files engines/ must hold: the five programs, then each other file ENGINE_BINARIES names. */
function engineFiles(target: VsixTarget): { name: string; program: boolean }[] {
  const programs = new Set<string>(ENGINE_PROGRAMS);
  const others = Object.values(ENGINE_BINARIES).filter(
    (b) => !programs.has(b) && !DIRECTORY_BINARIES.has(b),
  );
  return [
    ...programNames(target).map((name) => ({ name, program: true })),
    ...windowsCompanionNames(target).map((name) => ({ name, program: true })),
    ...others.map((b) => ({ name: `${ENGINES}${b}`, program: false })),
  ];
}

function programProblems(z: Vsix, target: VsixTarget, add: Add): void {
  const want = TARGET_FORMAT[target];
  const wantName = `${want.format}/${want.arch}`;
  for (const { name, program } of engineFiles(target)) {
    const entry = z.entries.get(name);
    if (!entry) {
      add(program ? `no ${name} in it` : `${name} is missing`);
      continue;
    }
    if (!program) continue;
    const found = formatName(z.bytes(name) ?? Buffer.alloc(0));
    if (found !== wantName) add(`${name} is ${found}, not ${wantName}`);
    if (target !== 'win32-x64') {
      const problem = executableProblem(name, entry.mode);
      if (problem !== null) add(problem);
    }
  }
}

/** A program of a darwin or linux VSIX needs the executable bit in its Unix mode. */
function executableProblem(name: string, entryMode: number | null): string | null {
  if (entryMode !== null && (entryMode & 0o111) !== 0) return null;
  const mode = entryMode === null ? 'no Unix mode' : `mode ${entryMode.toString(8)}`;
  return `${name} is not executable (${mode}): build the darwin and linux VSIX files on Linux or macOS`;
}

function folderProblems(z: Vsix, target: VsixTarget, add: Add): void {
  for (const file of SONARJS_FILES) {
    if (!z.has(`${ENGINES}sonarjs/${file}`)) add(`${ENGINES}sonarjs/${file} is missing`);
  }
  for (const jar of PMD_EDITOR_JARS) {
    const name = `${ENGINES}pmd/lib/${jar}`;
    if (!z.has(name)) add(`${name} is missing (PMD_EDITOR_JARS)`);
  }
  const logging = `${ENGINES}pmd/conf/simplelogger.properties`;
  if (!z.has(logging)) add(`${logging} is missing`);
  const pmdFiles = new Set([
    'conf/simplelogger.properties',
    ...PMD_EDITOR_JARS.map((j) => `lib/${j}`),
  ]);
  const known = new Set([
    ...programNames(target),
    ...windowsCompanionNames(target),
    ENGINES_MANIFEST,
    `${ENGINES}golang/run.mjs`,
  ]);
  for (const name of z.entries.keys()) {
    if (!name.startsWith(ENGINES) || name.endsWith('/')) continue;
    const problem = strayEngineFile(name, target, pmdFiles, known);
    if (problem !== null) add(problem);
  }
}

/** Why a file of engines/ does not belong in the VSIX, or null. */
function strayEngineFile(
  name: string,
  target: VsixTarget,
  pmdFiles: ReadonlySet<string>,
  known: ReadonlySet<string>,
): string | null {
  if (name.startsWith(`${ENGINES}pmd/`)) {
    return pmdFiles.has(name.slice(`${ENGINES}pmd/`.length))
      ? null
      : `${name} is not a PMD_EDITOR_JARS jar`;
  }
  if (name.startsWith(`${ENGINES}sonarjs/`)) {
    return name.includes('/node_modules/.bin/')
      ? `${name}: sonarjs holds no node_modules/.bin`
      : null;
  }
  return known.has(name) ? null : `${name} is not an engine file of the ${target} VSIX`;
}

/** The leaves of a JSON object as `a.b` paths. */
function leaves(x: unknown, prefix = ''): [string, unknown][] {
  if (!isRecord(x)) return [[prefix, x]];
  return Object.entries(x).flatMap(([k, v]) => leaves(v, prefix === '' ? k : `${prefix}.${k}`));
}

function leaf(x: unknown, dotted: string): unknown {
  let at: unknown = x;
  for (const key of dotted.split('.')) {
    if (!isRecord(at)) return undefined;
    at = at[key];
  }
  return at;
}

function signingProblem(manifest: unknown, target: VsixTarget): string | null {
  const where = 'extension/engines/manifest.json';
  const signing = leaf(manifest, 'signing') ?? null;
  if (signing !== null && signing !== 'artifact-signing' && signing !== 'throwaway') {
    return `${where}: signing is not artifact-signing, throwaway or null`;
  }
  if (target === 'win32-x64' && signing === null) {
    return `${where} names no signer for the Windows programs`;
  }
  if (target !== 'win32-x64' && signing !== null) {
    return `${where} names a signer, but the ${target} VSIX has no Windows program`;
  }
  return null;
}

function checkOpengrepDllHashes(
  z: Vsix,
  manifest: Record<string, unknown>,
  where: string,
  add: Add,
): void {
  const dlls = leaf(manifest, 'opengrep.dlls');
  for (const dll of OPENGREP_WINDOWS_DLLS) {
    const name = `${ENGINES}${dll}`;
    const data = z.bytes(name);
    if (data !== null && (!isRecord(dlls) || dlls[dll] !== sha256(data))) {
      add(`${name} does not match ${where}`);
    }
  }
}

function checkEngineManifestHashes(
  z: Vsix,
  manifest: Record<string, unknown>,
  target: VsixTarget,
  where: string,
  add: Add,
): void {
  const same = (file: string, key: string, hash: string): void => {
    if (leaf(manifest, `${key}.sha256`) !== hash) add(`${file} does not match ${where}`);
  };
  for (const program of ENGINE_PROGRAMS) {
    const name = `${ENGINES}${exe(program, target)}`;
    const data = z.bytes(name);
    if (data !== null) same(name, PROGRAM_KEY[program], sha256(data));
  }
  if (target === 'win32-x64') checkOpengrepDllHashes(z, manifest, where, add);
  const golang = z.bytes(`${ENGINES}golang/run.mjs`);
  if (golang !== null) same(`${ENGINES}golang/run.mjs`, 'golang', sha256(golang));
  same(`${ENGINES}sonarjs`, 'sonarjs', treeSha256(z.under(`${ENGINES}sonarjs/`)));
  same(`${ENGINES}pmd`, 'pmd', treeSha256(z.under(`${ENGINES}pmd/`)));
}

function enginesManifestProblems(z: Vsix, e: VsixExpectation, target: VsixTarget, add: Add): void {
  const where = 'extension/engines/manifest.json';
  const manifest = z.json(ENGINES_MANIFEST);
  if (manifest === undefined) return add(`${where} is missing`);
  if (!isRecord(manifest)) return add(`${where} is not a JSON object`);
  const { manifest: pinned, from } = pinnedParts(e.pins, target, e.version);
  for (const [dotted, value] of leaves(pinned)) {
    if (dotted === 'golang') continue;
    if (leaf(manifest, dotted) !== value) {
      add(`${where}: ${dotted} is not ${from[dotted] ?? String(value)}`);
    }
  }
  checkEngineManifestHashes(z, manifest, target, where, add);
  const signing = signingProblem(manifest, target);
  if (signing !== null) add(signing);
}

function rulesProblems(z: Vsix, e: VsixExpectation, add: Add): void {
  const where = 'extension/rules/manifest.json';
  const raw = z.json(RULES_MANIFEST);
  if (raw === undefined) add(`${where} is missing`);
  for (const file of ['LICENSE', 'NOTICE']) {
    if (!z.has(`${RULES}${file}`)) add(`${RULES}${file} is missing`);
  }
  const parsed = qualorManifestSchema.safeParse(raw);
  const listed = new Set<string>(['manifest.json', 'LICENSE', 'NOTICE']);
  if (parsed.success) {
    packManifestProblems(z, e, parsed.data, listed, add);
  } else if (raw !== undefined) {
    const first = parsed.error.issues[0];
    add(
      `${where} is not a valid pack manifest (${first?.path.join('.') ?? ''}: ${first?.message ?? ''})`,
    );
  }
  for (const name of z.entries.keys()) {
    if (!name.startsWith(RULES) || name.endsWith('/')) continue;
    const problem = strayRulesFile(name, name.slice(RULES.length), parsed.success, listed);
    if (problem !== null) add(problem);
  }
}

/** Why a file of rules/ does not belong in the VSIX, or null. */
function strayRulesFile(
  name: string,
  rel: string,
  manifestValid: boolean,
  listed: ReadonlySet<string>,
): string | null {
  if (rel.startsWith('dotnet/')) return `${name}: the VSIX leaves the pack's dotnet/ out`;
  if (rel.startsWith('rules/') || rel.startsWith('quality/')) {
    return manifestValid && !listed.has(rel) ? `${name} is not listed in its manifest` : null;
  }
  return listed.has(rel) ? null : `${name} is not part of the rules pack`;
}

/** A valid pack manifest against the pins, and each file it lists against its checksum. */
function packManifestProblems(
  z: Vsix,
  e: VsixExpectation,
  m: QualorManifest,
  listed: Set<string>,
  add: Add,
): void {
  const where = 'extension/rules/manifest.json';
  const pins = qualorRulesPins(e.pins.installSh);
  if (m.version !== pins.version) {
    add(`${where} is pack ${m.version}, not install.sh's ${pins.version}`);
  }
  if (m.opengrep !== pins.opengrep) {
    add(`${where} is made for OpenGrep ${m.opengrep}, not ${pins.opengrep}`);
  }
  const quality = Array.isArray(m.astGrepRules) ? m.astGrepRules : [];
  if (isRecord(m.astGrepRules)) {
    add(`${where}: astGrepRules is not valid (${String(m.astGrepRules.invalid)})`);
  }
  const astGrep = shellVariable(e.pins.installSh, 'AST_GREP_VERSION');
  if (quality.length > 0 && m.astGrep !== astGrep) {
    add(`${where} is made for ast-grep ${m.astGrep ?? '(none)'}, not ${astGrep}`);
  }
  for (const r of [...m.rules, ...quality]) {
    listed.add(r.path);
    const file = `${RULES}${r.path}`;
    const data = z.bytes(file);
    if (data === null) add(`${file} is missing`);
    else if (sha256(data) !== r.sha256) add(`${file} does not match its manifest checksum`);
  }
}

/** Checks that total uncompressed size of extension/engines/ + extension/rules/ stays below MAX_VSIX_UNCOMPRESSED_BYTES. */
function uncompressedSizeProblems(list: readonly ZipEntry[], add: Add): void {
  let total = 0;
  for (const entry of list) {
    if (
      (entry.name.startsWith(ENGINES) || entry.name.startsWith(RULES)) &&
      !entry.name.endsWith('/')
    ) {
      total += entry.size;
    }
  }
  if (total >= MAX_VSIX_UNCOMPRESSED_BYTES) {
    add(
      `extension/engines/ and extension/rules/ total ${mib(total)} MiB uncompressed, which must stay below ${mib(MAX_VSIX_UNCOMPRESSED_BYTES)} MiB`,
    );
  }
}

/** What keeps `zip` from being the VSIX of `kind` for `version`, from the pins; empty when it is. */
export function vscodeVsixProblems(zip: Buffer, e: VsixExpectation): string[] {
  let list: ZipEntry[];
  try {
    list = zipListing(zip);
  } catch {
    return ['not a zip file'];
  }
  const found = new Set<string>();
  const add: Add = (problem) => {
    found.add(problem);
  };
  const z = new Vsix(list);
  const target = e.kind === 'universal' ? null : e.kind;
  layoutProblems([...z.entries.keys()], e.kind, add);
  identityProblems(z, e, add);
  requiredProblems(z, add);
  windowsProblems(z, target, e.kind, add);
  if (target !== null) {
    uncompressedSizeProblems(list, add);
    programProblems(z, target, add);
    folderProblems(z, target, add);
    enginesManifestProblems(z, e, target, add);
    rulesProblems(z, e, add);
  }
  return [...found];
}

/** The pins as the repository holds them. */
export function readPins(root: string = REPO_ROOT): PinInputs {
  const read = (rel: string): string => readFileSync(path.join(root, rel), 'utf8');
  return {
    installSh: read('tools/analyzers/install.sh'),
    dockerfile: read(DOCKERFILE),
    installGoSh: read('tools/analyzers/install-go.sh'),
    goSum: read(GO_SUM),
  };
}

export interface VscodeVsix {
  kind: VsixKind;
  name: string;
  data: Buffer;
  /** The rules pack's version; null in the universal VSIX. */
  rules: string | null;
  /** Who signed the Windows programs; null when the VSIX has none. */
  signing: SignerKind | null;
}

/** The pack version and the signer that a checked VSIX names. */
function vsixFacts(data: Buffer): { rules: string | null; signing: SignerKind | null } {
  const z = new Vsix(zipListing(data));
  const rules = leaf(z.json(RULES_MANIFEST), 'version');
  const signing = leaf(z.json(ENGINES_MANIFEST), 'signing');
  return {
    rules: typeof rules === 'string' ? rules : null,
    signing: signing === 'artifact-signing' || signing === 'throwaway' ? signing : null,
  };
}

/**
 * The checked VSIX files of `v` in `from` (a dry run's output folder); the bytes are what the dry
 * run writes, so what was checked is what is released. Throws naming every problem.
 */
export function readVscodeVsixes(
  v: Version,
  kinds: readonly VsixKind[],
  from: string = VSCODE_OUT,
): VscodeVsix[] {
  const pins = readPins();
  const problems: string[] = [];
  const out: VscodeVsix[] = [];
  for (const kind of kinds) {
    const name = vscodeVsixName(v, kind);
    const file = path.join(from, name);
    if (!existsSync(file)) {
      problems.push(
        `${file} is missing: run pnpm vscode:package --targets ${kind} (after pnpm release:version)`,
      );
      continue;
    }
    const data = readFileSync(file);
    const size = sizeCheck(name, data.length).problem;
    const found = [
      ...vscodeVsixProblems(data, { kind, version: v, pins }).map((p) => `${name}: ${p}`),
      ...(size === null ? [] : [size]),
    ];
    if (found.length > 0) problems.push(...found);
    else out.push({ kind, name, data, ...vsixFacts(data) });
  }
  if (problems.length > 0) throw new Error(problems.join('\n'));
  return out;
}
