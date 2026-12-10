import { createHash } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadQualorPack } from '../../cli/src/analyzers/qualor';
import { qualorRulesPins } from '../../cli/test/install-pins';
import type { Bundled } from '../../integrations/azure-devops/extension/scripts/notices';
import { loadManifest, type SourceEntry } from '../deploy/sources';
import { must, REPO_ROOT, run } from '../deploy/stack';
import {
  assertSignerRunsHere,
  signerKindArgument,
  signPe,
  type SignerKind,
  type SigningRecord,
} from '../release/authenticode';
import { currentVersion, type Version } from '../release/version';
import { tarGzFiles, zipFiles, type ArchiveFile } from './archive';
import {
  buildSonarjs,
  dirFiles,
  pmdJarLicences,
  stageGoRunner,
  stagePmd,
  treeSha256,
  type PmdJar,
} from './engine-folders';
import { fetchPinned, type Get } from './fetch';
import { buildGoPrograms, type GoPrograms } from './go-builds';
import {
  CLI_METAFILE,
  cliPackages,
  EXTENSION_METAFILE,
  extensionPackages,
  vsixNotices,
} from './notices';
import { editorPins, OPENGREP_WINDOWS_DLLS, type AssetPin, type PinnedEngine } from './pins';
import {
  exe,
  hostKindProblem,
  hostKinds,
  parseKinds,
  VSCODE_EXTENSION_ID,
  VSCODE_OUT,
  vscodeVsixName,
  type VsixKind,
  type VsixTarget,
} from './targets';
import {
  ENGINE_PROGRAMS,
  pinnedManifest,
  readPins,
  sizeCheck,
  vscodeVsixProblems,
  type EnginesManifest,
  type PinInputs,
} from './verify';

/**
 * `pnpm vscode:package` (plan 0.18-6 Task 11): each platform VSIX and the universal one, staged
 * from the extension build (`dist-ext/`, the extension and its JavaScript CLI) plus, for a platform
 * kind, the pinned engines, the rules pack, `engines/manifest.json` and the notices; the Windows
 * programs are signed before the manifest records them. vsce packs each stage, and the verifier
 * checks the file before it is kept.
 */

export const DIST_EXT = 'integrations/vscode/dist-ext';
export const VSCODE_CACHE = path.join(REPO_ROOT, '.tmp', 'vscode', 'downloads');
export const VSCODE_WORK = path.join(REPO_ROOT, '.tmp', 'vscode', 'work');
export const THROWAWAY_CERT_FILE = 'throwaway-signing.cer';

const USAGE =
  'usage: pnpm vscode:package [--targets <kinds>|all] [--sign artifact-signing|throwaway]';
const BUILD = 'run pnpm vscode:build';
const RULES_DROP = 'tools/analyzers/qualor-rules';
const LICENCES = 'deploy/scanner/licenses';
const INSTALL_SH = 'tools/analyzers/install.sh';
/** The pack's top-level files a VSIX carries; `rules/` and `quality/` besides (never `dotnet/`). */
const PACK_FILES: ReadonlySet<string> = new Set(['manifest.json', 'LICENSE', 'NOTICE']);
const PACK_DIRS = ['rules/', 'quality/'] as const;

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');
const mib = (bytes: number): string => (bytes / 1048576).toFixed(1);
const numbers = (v: Version): string => `${v.major}.${v.minor}.${v.patch}`;
const log = (line: string): void => {
  process.stdout.write(`${line}\n`);
};
const remove = (target: string): void =>
  rmSync(target, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });

/** Whether `child` is `parent` or lies inside it (both absolute). */
function within(parent: string, child: string): boolean {
  const rel = path.relative(parent, child);
  return rel === '' || (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${path.sep}`));
}

/** What keeps `integrations/vscode/dist-ext/` from being this version's extension build. */
export function extensionBuildProblems(v: Version, root: string = REPO_ROOT): string[] {
  const problems: string[] = [];
  for (const rel of [
    `${DIST_EXT}/dist/extension.js`,
    `${DIST_EXT}/cli/qualor.mjs`,
    CLI_METAFILE,
    EXTENSION_METAFILE,
  ]) {
    if (!existsSync(path.join(root, rel))) problems.push(`${rel} is missing: ${BUILD}`);
  }
  const manifest = `${DIST_EXT}/package.json`;
  const file = path.join(root, manifest);
  if (!existsSync(file)) return [...problems, `${manifest} is missing: ${BUILD}`];
  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
  } catch {
    return [...problems, `${manifest} is not JSON: ${BUILD}`];
  }
  const id = `${String(pkg.publisher ?? '(none)')}.${String(pkg.name ?? '(none)')}`;
  if (id !== VSCODE_EXTENSION_ID) {
    problems.push(`${manifest} is the extension ${id}, not ${VSCODE_EXTENSION_ID}: ${BUILD}`);
  }
  const want = numbers(v);
  if (pkg.version !== want) {
    problems.push(
      `${manifest} is ${String(pkg.version ?? '(none)')}, not ${want}: run pnpm release:version ${v.text}, then pnpm vscode:build`,
    );
  }
  return problems;
}

/** Empties `stage` and copies `distExt` into it; `distExt` is only read. */
export function stageBase(distExt: string, stage: string): void {
  const from = path.resolve(distExt);
  const to = path.resolve(stage);
  if (within(from, to) || within(to, from)) {
    throw new Error(`the stage ${to} and ${from} overlap: dist-ext is never written`);
  }
  remove(to);
  mkdirSync(path.dirname(to), { recursive: true });
  cpSync(from, to, { recursive: true });
}

/** vsce's arguments: a platform kind packs with `--target`, the universal VSIX without. */
export function vsceArgs(kind: VsixKind, out: string): string[] {
  const args = ['package', '--no-dependencies', '--out', out];
  return kind === 'universal' ? args : [...args, '--target', kind];
}

/** `pnpm vscode:package [--targets <kinds>|all] [--sign artifact-signing|throwaway]`. */
export function packageArguments(args: readonly string[]): {
  kinds: VsixKind[];
  signer: SignerKind;
} {
  const rest = args.filter((a) => a !== '--');
  let kinds: VsixKind[] = hostKinds();
  let signer: SignerKind = 'throwaway';
  for (let i = 0; i < rest.length; i += 2) {
    const flag = rest[i];
    const value = rest[i + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(USAGE);
    if (flag === '--targets') kinds = [...new Set(parseKinds(value))];
    else if (flag === '--sign') signer = signerKindArgument(['--sign', value]);
    else throw new Error(USAGE);
  }
  return { kinds, signer };
}

function shellVariable(installSh: string, name: string): string {
  const value = new RegExp(`^${name}=([^\\s#]+)`, 'm').exec(installSh)?.[1];
  if (value === undefined) throw new Error(`${INSTALL_SH} has no ${name}`);
  return value;
}

/** The PMD release zip install.sh fetches: its version, URL and SHA-256. */
export function pmdPin(installSh: string): { version: string; url: string; sha256: string } {
  const version = shellVariable(installSh, 'PMD_VERSION');
  const line = /^fetch "([^"]*\/pmd-dist-[^"]*-bin\.zip)"/m.exec(installSh)?.[1];
  if (line === undefined) throw new Error(`${INSTALL_SH} fetches no pmd-dist zip`);
  const url = line
    .replaceAll('$GH', shellVariable(installSh, 'GH'))
    .replaceAll('$PMD_VERSION', version);
  return { version, url, sha256: shellVariable(installSh, 'PMD_SHA256') };
}

/**
 * The pinned qualor-rules pack: the drop file `tools/analyzers/qualor-rules/qualor-rules-<pin>.tar.gz`
 * when it is there, else the release at QUALOR_RULES_URL (its `$QUALOR_RULES_VERSION` filled in);
 * either way checked against QUALOR_RULES_SHA256.
 */
export async function fetchRulesPack(o: {
  root: string;
  installSh: string;
  cacheDir: string;
  get?: Get;
}): Promise<Buffer> {
  const pins = qualorRulesPins(o.installSh);
  if (pins.version === '') throw new Error(`${INSTALL_SH} has no QUALOR_RULES_VERSION`);
  if (!/^[0-9a-f]{64}$/.test(pins.sha256)) {
    throw new Error(`${INSTALL_SH} has no QUALOR_RULES_SHA256 for the pack ${pins.version}`);
  }
  const pin = { sha256: pins.sha256, pinName: 'QUALOR_RULES_SHA256', cacheDir: o.cacheDir };
  const drop = path.join(o.root, RULES_DROP, `qualor-rules-${pins.version}.tar.gz`);
  if (existsSync(drop)) {
    const get: Get = () => Promise.resolve(readFileSync(drop));
    return fetchPinned({ ...pin, url: pathToFileURL(drop).href, get });
  }
  if (pins.url === '') {
    throw new Error(
      `the qualor-rules pack ${pins.version} is not published: a VSIX is never built without it`,
    );
  }
  const url = pins.url
    .replaceAll('${QUALOR_RULES_VERSION}', pins.version)
    .replaceAll('$QUALOR_RULES_VERSION', pins.version);
  if (url.includes('$'))
    throw new Error(`${INSTALL_SH}: QUALOR_RULES_URL ${pins.url} is not a URL`);
  return fetchPinned({ ...pin, url, ...(o.get ? { get: o.get } : {}) });
}

/** The pack's files a VSIX carries: manifest.json, LICENSE, NOTICE, rules/ and quality/. */
export function rulesPackFiles(archive: Buffer): ArchiveFile[] {
  return tarGzFiles(archive).filter(
    (f) => PACK_FILES.has(f.name) || PACK_DIRS.some((d) => f.name.startsWith(d)),
  );
}

/** The program (and any companion files) of an asset: the raw file, or members of its archive. */
function extractPinFiles(
  pin: AssetPin,
  archive: Buffer,
  destDir: string,
  programName: string,
): void {
  if (pin.member === null) {
    writeFileSync(path.join(destDir, programName), archive);
    return;
  }
  const files = pin.asset.endsWith('.zip') ? zipFiles(archive) : tarGzFiles(archive);
  const byName = new Map(files.map((f) => [f.name, f.data]));
  const main = byName.get(pin.member);
  if (!main) throw new Error(`${pin.asset} has no ${pin.member}`);
  writeFileSync(path.join(destDir, programName), main);
  for (const companion of pin.companions ?? []) {
    const data = byName.get(companion);
    if (!data) throw new Error(`${pin.asset} has no ${companion}`);
    writeFileSync(path.join(destDir, path.posix.basename(companion)), data);
  }
}

/** `engines/manifest.json` of a staged `engines/`: the pins, each staged file's SHA-256, the signer. */
export function enginesManifest(o: {
  pins: PinInputs;
  target: VsixTarget;
  version: Version;
  engines: string;
  signing: SignerKind | null;
}): EnginesManifest {
  const pinned = pinnedManifest(o.pins, o.target, o.version);
  const file = (rel: string): string => sha256(readFileSync(path.join(o.engines, rel)));
  const program = (name: (typeof ENGINE_PROGRAMS)[number]): string => file(exe(name, o.target));
  const tree = (dir: string): string => treeSha256(dirFiles(path.join(o.engines, dir)));
  const dlls =
    o.target === 'win32-x64'
      ? Object.fromEntries(OPENGREP_WINDOWS_DLLS.map((d) => [d, file(d)]))
      : undefined;
  return {
    ...pinned,
    opengrep: {
      ...pinned.opengrep,
      sha256: program('opengrep'),
      ...(dlls !== undefined && { dlls }),
    },
    ruff: { ...pinned.ruff, sha256: program('ruff') },
    astGrep: { ...pinned.astGrep, sha256: program('ast-grep') },
    gitleaks: { ...pinned.gitleaks, sha256: program('gitleaks') },
    staticcheck: { ...pinned.staticcheck, sha256: program('staticcheck') },
    sonarjs: { ...pinned.sonarjs, sha256: tree('sonarjs') },
    pmd: { ...pinned.pmd, sha256: tree('pmd') },
    golang: { sha256: file('golang/run.mjs') },
    rules: pinned.rules,
    signing: o.signing,
  };
}

export interface PackageOptions {
  version: Version;
  kinds: readonly VsixKind[];
  signer: SignerKind;
  outDir: string;
  workDir: string;
  cacheDir?: string;
  root?: string;
  token?: () => string;
}

export interface PackagedVsix {
  kind: VsixKind;
  file: string;
  bytes: number;
  /** The rules pack's version; null in the universal VSIX. */
  rules: string | null;
  /** Who signed the Windows programs; null when the VSIX has none. */
  signing: SignerKind | null;
}

/** What every platform VSIX shares, fetched and built once. */
interface PlatformInputs {
  pack: ArchiveFile[];
  packVersion: string;
  pmd: { zip: Buffer; version: string };
  /** `<workDir>/programs/<target>`, holding OpenGrep, Ruff and ast-grep. */
  programs: Map<VsixTarget, string>;
  go: Record<VsixTarget, GoPrograms>;
  sonarjs: string;
}

interface NoticeParts {
  extension: Bundled[];
  cli: Bundled[];
  pmdJars: PmdJar[];
  sources: SourceEntry[];
  installSh: string;
  rootLicence: string;
  licence: (file: string) => string;
}

interface Run {
  o: PackageOptions;
  root: string;
  workDir: string;
  outDir: string;
  cacheDir: string;
  pins: PinInputs;
}

const metafileInputs = (root: string, rel: string): string[] =>
  Object.keys(
    (JSON.parse(readFileSync(path.join(root, rel), 'utf8')) as { inputs?: object }).inputs ?? {},
  );

async function platformInputs(r: Run, targets: readonly VsixTarget[]): Promise<PlatformInputs> {
  const installSh = r.pins.installSh;
  const archive = await fetchRulesPack({ root: r.root, installSh, cacheDir: r.cacheDir });
  const pack = rulesPackFiles(archive);
  const pmd = pmdPin(installSh);
  const pmdZip = await fetchPinned({ ...pmd, pinName: 'PMD_SHA256', cacheDir: r.cacheDir });
  const programs = new Map<VsixTarget, string>();
  for (const target of targets) {
    const dir = path.join(r.workDir, 'programs', target);
    remove(dir);
    mkdirSync(dir, { recursive: true });
    for (const [engine, pin] of Object.entries(editorPins(installSh, target))) {
      const asset = await fetchPinned({ ...pin, cacheDir: r.cacheDir });
      extractPinFiles(pin, asset, dir, exe(engine as PinnedEngine, target));
    }
    programs.set(target, dir);
  }
  log(`building Gitleaks and staticcheck for ${targets.join(', ')}`);
  const go = await buildGoPrograms({
    targets,
    workDir: r.workDir,
    cacheDir: r.cacheDir,
    root: r.root,
  });
  log('building engines/sonarjs');
  const sonarjs = buildSonarjs({ into: path.join(r.workDir, 'sonarjs-build'), root: r.root });
  return {
    pack,
    packVersion: qualorRulesPins(installSh).version,
    pmd: { zip: pmdZip, version: pmd.version },
    programs,
    go,
    sonarjs,
  };
}

function noticeParts(r: Run, pmd: PlatformInputs['pmd'] | null): NoticeParts {
  const licence = (file: string): string => readFileSync(path.join(r.root, LICENCES, file), 'utf8');
  return {
    extension: extensionPackages(metafileInputs(r.root, EXTENSION_METAFILE), r.root),
    cli: cliPackages(metafileInputs(r.root, CLI_METAFILE), r.root),
    pmdJars: pmd === null ? [] : pmdJarLicences(pmd.zip, pmd.version),
    sources: loadManifest(r.root),
    installSh: r.pins.installSh,
    rootLicence: readFileSync(path.join(r.root, 'LICENSE'), 'utf8').trim(),
    licence,
  };
}

/** Writes `engines/` of a platform stage: the five programs, sonarjs, PMD and the Go runner. */
function stageEngines(r: Run, p: PlatformInputs, target: VsixTarget, engines: string): void {
  mkdirSync(engines, { recursive: true });
  const programs = p.programs.get(target) ?? '';
  for (const engine of ['opengrep', 'ruff', 'ast-grep'] as const) {
    copyFileSync(path.join(programs, exe(engine, target)), path.join(engines, exe(engine, target)));
  }
  if (target === 'win32-x64') {
    for (const dll of OPENGREP_WINDOWS_DLLS) {
      copyFileSync(path.join(programs, dll), path.join(engines, dll));
    }
  }
  copyFileSync(p.go[target].gitleaks, path.join(engines, exe('gitleaks', target)));
  copyFileSync(p.go[target].staticcheck, path.join(engines, exe('staticcheck', target)));
  cpSync(p.sonarjs, path.join(engines, 'sonarjs'), { recursive: true });
  stagePmd({ zip: p.pmd.zip, version: p.pmd.version, into: engines });
  stageGoRunner(engines, r.root);
}

/** Writes `rules/` of a platform stage; the pack must load as the CLI loads it. */
function stageRules(p: PlatformInputs, rules: string): void {
  for (const f of p.pack) {
    const file = path.join(rules, ...f.name.split('/'));
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, f.data);
  }
  const pack = loadQualorPack(rules);
  if ('problem' in pack) {
    throw new Error(`the qualor-rules pack ${p.packVersion}: ${pack.problem}`);
  }
  if (pack.quality !== null && 'problem' in pack.quality) {
    throw new Error(`the qualor-rules pack ${p.packVersion}: ${pack.quality.problem}`);
  }
}

/** Signs the five Windows programs and OpenGrep companion DLLs in place. */
async function signPrograms(r: Run, engines: string): Promise<SigningRecord> {
  const files = [
    ...ENGINE_PROGRAMS.map((p) => path.join(engines, exe(p, 'win32-x64'))),
    ...OPENGREP_WINDOWS_DLLS.map((d) => path.join(engines, d)),
  ];
  log(`signing ${files.length} Windows binaries (${r.o.signer})`);
  return signPe({
    kind: r.o.signer,
    files,
    workDir: path.join(r.workDir, 'sign'),
    cacheDir: r.cacheDir,
    root: r.root,
    ...(r.o.token ? { token: r.o.token } : {}),
  });
}

/** Throws unless the manifest records each program and companion DLL as it was signed. */
function checkSigned(record: SigningRecord, manifest: EnginesManifest): void {
  const recorded = new Set([
    ...[
      manifest.opengrep,
      manifest.gitleaks,
      manifest.ruff,
      manifest.astGrep,
      manifest.staticcheck,
    ].map((p) => p.sha256),
    ...Object.values(manifest.opengrep.dlls ?? {}),
  ]);
  for (const signed of record.files) {
    if (!recorded.has(signed.sha256)) throw new Error(`${signed.file} changed after it was signed`);
  }
}

/** The engines, rules and manifest of a platform VSIX; the signing record of a Windows one. */
async function stagePlatform(
  r: Run,
  kind: Exclude<VsixKind, 'universal'>,
  p: PlatformInputs | null,
  stage: string,
): Promise<SigningRecord | null> {
  if (p === null) throw new Error(`no engines were prepared for ${kind}`);
  const engines = path.join(stage, 'engines');
  stageEngines(r, p, kind, engines);
  stageRules(p, path.join(stage, 'rules'));
  const record = kind === 'win32-x64' ? await signPrograms(r, engines) : null;
  const manifest = enginesManifest({
    pins: r.pins,
    target: kind,
    version: r.o.version,
    engines,
    signing: record?.signer ?? null,
  });
  if (record !== null) checkSigned(record, manifest);
  writeFileSync(path.join(engines, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  if (process.platform !== 'win32') {
    for (const program of ENGINE_PROGRAMS) {
      chmodSync(path.join(engines, exe(program, kind)), 0o755);
    }
  }
  return record;
}

/** Stages, packs and checks one VSIX; deletes it and throws on a problem. */
async function packOne(
  r: Run,
  kind: VsixKind,
  p: PlatformInputs | null,
  notices: NoticeParts,
): Promise<PackagedVsix> {
  const stage = path.join(r.workDir, 'stage', kind);
  stageBase(path.join(r.root, DIST_EXT), stage);
  const record = kind === 'universal' ? null : await stagePlatform(r, kind, p, stage);
  writeFileSync(
    path.join(stage, 'THIRD-PARTY-NOTICES.txt'),
    vsixNotices({
      kind,
      version: r.o.version,
      extensionPackages: notices.extension,
      cliPackages: notices.cli,
      pmdJars: notices.pmdJars,
      licence: notices.licence,
      sources: notices.sources,
      installSh: notices.installSh,
      rootLicence: notices.rootLicence,
    }),
  );

  // vsce never packs .vscodeignore; without one it warns that the package may hold stray files.
  writeFileSync(
    path.join(stage, '.vscodeignore'),
    '# The stage holds exactly what the VSIX carries (tools/vscode/package.ts).\n',
  );
  const name = vscodeVsixName(r.o.version, kind);
  const out = path.join(r.outDir, name);
  const vsce = createRequire(
    path.join(REPO_ROOT, 'integrations', 'vscode', 'package.json'),
  ).resolve('@vscode/vsce/vsce');
  log(`packing ${name}`);
  const packed = must(
    run(process.execPath, [vsce, ...vsceArgs(kind, out)], { cwd: stage, timeoutMs: 30 * 60_000 }),
    `vsce package (${kind})`,
  );
  // vsce prints its warnings on stderr.
  process.stdout.write(`${packed.stdout}${packed.stderr}`);

  const data = readFileSync(out);
  const size = sizeCheck(name, data.length);
  if (size.warning !== null) log(`warning: ${size.warning}`);
  const problems = vscodeVsixProblems(data, { kind, version: r.o.version, pins: r.pins });
  if (size.problem !== null) problems.push(size.problem);
  if (problems.length > 0) {
    rmSync(out, { force: true });
    throw new Error(`${name} is not kept:\n  ${problems.join('\n  ')}`);
  }
  if (record?.certificate) {
    writeFileSync(path.join(r.outDir, THROWAWAY_CERT_FILE), record.certificate);
  }
  remove(stage);
  log(`${name}: ${mib(data.length)} MiB`);
  return {
    kind,
    file: out,
    bytes: data.length,
    rules: p === null || kind === 'universal' ? null : p.packVersion,
    signing: record?.signer ?? null,
  };
}

/**
 * Builds the VSIX files of `kinds` into `outDir`, replacing only those; refuses Artifact Signing on
 * Windows, a stale extension build and a kind this host cannot build before it fetches anything.
 */
export async function packageVsixes(o: PackageOptions): Promise<PackagedVsix[]> {
  assertSignerRunsHere(o.signer);
  const root = path.resolve(o.root ?? REPO_ROOT);
  const workDir = path.resolve(o.workDir);
  const tmp = path.join(root, '.tmp');
  if (!within(tmp, workDir) || workDir === tmp) {
    throw new Error(
      `${workDir} is not under ${tmp}: the stages and the throwaway keystore live in .tmp/ only`,
    );
  }
  const kinds = [...new Set(o.kinds)];
  if (kinds.length === 0) throw new Error('no VSIX kind to build');
  const problems = [
    ...kinds.map((k) => hostKindProblem(k)).filter((p): p is string => p !== null),
    ...extensionBuildProblems(o.version, root),
  ];
  if (problems.length > 0) throw new Error(problems.join('\n'));

  const r: Run = {
    o,
    root,
    workDir,
    outDir: path.resolve(o.outDir),
    cacheDir: path.resolve(o.cacheDir ?? VSCODE_CACHE),
    pins: readPins(root),
  };
  mkdirSync(r.outDir, { recursive: true });
  // A kind that fails leaves no file of an earlier build behind; the other kinds' files stay.
  for (const kind of kinds) {
    rmSync(path.join(r.outDir, vscodeVsixName(o.version, kind)), { force: true });
  }
  if (kinds.includes('win32-x64')) {
    rmSync(path.join(r.outDir, THROWAWAY_CERT_FILE), { force: true });
  }

  const targets = kinds.filter((k): k is VsixTarget => k !== 'universal');
  const p = targets.length > 0 ? await platformInputs(r, targets) : null;
  const notices = noticeParts(r, p?.pmd ?? null);
  const built: PackagedVsix[] = [];
  for (const kind of kinds) built.push(await packOne(r, kind, p, notices));
  for (const made of [
    'stage',
    'programs',
    'go-out',
    'gitleaks-src.tar.gz',
    'sonarjs-build',
    'sign',
  ]) {
    remove(path.join(workDir, made));
  }
  return built;
}

if (/[\\/]vscode[\\/]package\.ts$/.test(process.argv[1] ?? '')) {
  (async () => {
    const { kinds, signer } = packageArguments(process.argv.slice(2));
    const built = await packageVsixes({
      version: currentVersion(),
      kinds,
      signer,
      outDir: VSCODE_OUT,
      workDir: VSCODE_WORK,
      cacheDir: VSCODE_CACHE,
    });
    for (const b of built) log(`${path.relative(REPO_ROOT, b.file)}  ${mib(b.bytes)} MiB`);
  })().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
