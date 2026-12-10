import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { parse, parseDocument } from 'yaml';
import { BUN_VERSION, RELEASE_TARGETS, type ReleaseTarget } from '../../cli/scripts/targets';
import { VENDORED_GRAMMARS } from '../../cli/src/parse/vendored';
import type { Flavour } from '../deploy/release';
import { freePort, must, REPO_ROOT, run, type RunResult } from '../deploy/stack';
import { parseKinds, VSCODE_DIR, VSCODE_OUT, VSIX_KINDS, type VsixKind } from '../vscode/targets';
import { readVscodeVsixes } from '../vscode/verify';
import { VS_DIR, VS_OUT } from '../vs/targets';
import { readVsArtifacts } from '../vs/verify';
import type { SignerKind } from './authenticode';
import { releaseNotes } from './changelog';
import { releaseFiles, sha256sums, SUMS, SUMS_BUNDLE } from './checksums';
import { buildCliRelease, copyCliSources } from './cli';
import { signBlobArgs, verifyAttestationArgs, verifyImageArgs } from './cosign';
import { releaseRefs } from './images';
import { generateKeys, removeKeys, type Keys } from './keys';
import { buildManifest, type ImageRecord } from './manifest';
import {
  DRY_RUN_OPTIONS,
  hostRef,
  internalRef,
  newRegistry,
  pushChartToDryRun,
  pushToDryRun,
  signInDryRun,
  startRegistry,
  stopRegistry,
  type DryRunRegistry,
} from './registry';
import {
  cliDepsArgs,
  cliSbomArgs,
  pnpmCommand,
  REGISTRY_SOURCE_ENV,
  SBOM_IMAGES,
  spdxProblems,
  SYFT_IMAGE_ENV,
  SYFT_IMAGE_TMP,
  syftArgs,
} from './sbom';
import { buildToolbox, runTool, toWork } from './toolbox';
import { cosignVerifier, resolveVerifyKey, verifyRelease } from './verify';
import { currentVersion, imageTags, releasedVersions, type Version } from './version';
import { EXTENSION_DIR, EXTENSION_OUT, readVsix } from './vsix';
import { readWindowsCli, WINDOWS_CLI_OUT } from './windows-cli';

/**
 * `pnpm release:dry-run [--version <v>] [--skip-images] [--skip-cli-sources] [--targets a,b]
 * [--vscode-kinds <list>|all]` (release.md §10). Everything lands in .tmp/release/<version>/;
 * nothing leaves this machine: the images go to a registry on 127.0.0.1 (removed afterwards), and
 * the signatures are made with a throwaway key (deleted afterwards). No git tag is created: the
 * version is the checkout's. The Azure DevOps extension is packed beforehand by
 * `pnpm extension:package`, the VS Code VSIX files by `pnpm vscode:package`, and the Windows CLI
 * built and signed by `pnpm release:windows-cli` (release.yml runs them first); the dry run refuses
 * to start without each of them of this version.
 */
export interface DryRunOptions {
  version: Version;
  skipImages: boolean;
  skipCliSources: boolean;
  allowDryRunVsManifest: boolean;
  targets: ReleaseTarget[];
  vscodeKinds: VsixKind[];
}

/** Where the dry run takes what was built before it; the tools test passes scratch folders. */
export interface DryRunInputs {
  extensionFrom: string;
  vscodeFrom: string;
  windowsCliFrom: string;
  vsFrom: string;
}

export function parseDryRunArgs(argv: readonly string[], current: Version): DryRunOptions {
  const args = argv[0] === '--' ? argv.slice(1) : argv;
  const value = (name: string): string | undefined => {
    const i = args.indexOf(name);
    return i === -1 ? undefined : (args[i + 1] ?? '');
  };
  const wanted = value('--version');
  if (wanted !== undefined && wanted !== current.text) {
    throw new Error(
      `the checkout is at ${current.text}, not ${wanted}: run pnpm release:version ${wanted} first`,
    );
  }
  const all = Object.keys(RELEASE_TARGETS) as ReleaseTarget[];
  const list = value('--targets');
  const targets =
    list === undefined
      ? all
      : list.split(',').map((t) => {
          if (!all.includes(t as ReleaseTarget)) {
            throw new Error(`unknown target ${t}; expected ${all.join(', ')}`);
          }
          return t as ReleaseTarget;
        });
  const kinds = value('--vscode-kinds');
  return {
    version: current,
    skipImages: args.includes('--skip-images'),
    skipCliSources: args.includes('--skip-cli-sources'),
    allowDryRunVsManifest: args.includes('--allow-dry-run-vs-manifest'),
    targets,
    vscodeKinds: kinds === undefined ? [...VSIX_KINDS] : [...new Set(parseKinds(kinds))],
  };
}

const WINDOWS: ReleaseTarget = 'windows-x64';

/** The targets the dry run compiles: windows-x64 is built and signed by release:windows-cli. */
export function cliBuildTargets(targets: readonly ReleaseTarget[]): ReleaseTarget[] {
  return targets.filter((t) => t !== WINDOWS);
}

/**
 * The one signer of the release's Windows programs (D9): win32 VSIX, Windows CLI, VS VSIX, and
 * VS runtime. Null skips any artifact the dry run does not include.
 */
export function windowsSigningOf(
  win32: SignerKind | null,
  cli: SignerKind | null,
  vs: SignerKind | null = null,
  vsRuntime: SignerKind | null = null,
): SignerKind | null {
  if (win32 !== null && cli !== null && win32 !== cli) {
    throw new Error(
      `the win32 VSIX is signed by ${win32}, the Windows CLI by ${cli}: sign both with the same --sign`,
    );
  }
  const base = win32 ?? cli;
  if (base !== null && vs !== null && base !== vs) {
    throw new Error(
      `the VS VSIX is signed by ${vs}, the other Windows programs by ${base}: sign both with the same --sign`,
    );
  }
  const baseOrVs = base ?? vs;
  if (baseOrVs !== null && vsRuntime !== null && baseOrVs !== vsRuntime) {
    throw new Error(
      `the VS runtime is signed by ${vsRuntime}, the other Windows programs by ${baseOrVs}: sign both with the same --sign`,
    );
  }
  return baseOrVs ?? vsRuntime;
}

const SCANNER_RULES_MANIFEST = '/opt/qualor/rules/qualor/manifest.json';

/** The version of the rules pack in a scanner image, read offline from its manifest. */
export function scannerRulesVersion(
  ref: string,
  runner: (command: string, args: string[]) => RunResult = run,
): string {
  const r = must(
    runner('docker', [
      'run',
      '--rm',
      '--network',
      'none',
      '--entrypoint',
      'cat',
      ref,
      SCANNER_RULES_MANIFEST,
    ]),
    `${ref}: cat ${SCANNER_RULES_MANIFEST}`,
  );
  let version: unknown;
  try {
    version = (JSON.parse(r.stdout) as { version?: unknown }).version;
  } catch {
    version = undefined;
  }
  if (typeof version !== 'string' || version === '') {
    throw new Error(`${ref}: ${SCANNER_RULES_MANIFEST} names no rules pack version`);
  }
  return version;
}

/** The rules pack the platform VSIX files carry, one for all; null with the universal one alone. */
function vsixRulesVersion(
  vsixes: readonly { kind: VsixKind; rules: string | null }[],
): string | null {
  const packs = new Set(vsixes.filter((x) => x.kind !== 'universal').map((x) => x.rules));
  const [pack, ...other] = [...packs];
  if (other.length > 0) {
    throw new Error(`the VS Code VSIX files carry different rules packs: ${[...packs].join(', ')}`);
  }
  return pack ?? null;
}

/** Where a dry run writes by default (release.md §10); the tools test passes a scratch root. */
export const DEFAULT_OUTPUT_ROOT = path.join(REPO_ROOT, '.tmp');
export const releaseDir = (v: Version, root = DEFAULT_OUTPUT_ROOT): string =>
  path.join(root, 'release', v.text);
/** release.md §3: the keys and the CLI's production install; never in the release directory. */
export const workDir = (v: Version, root = DEFAULT_OUTPUT_ROOT): string =>
  path.join(root, 'release-work', v.text);

export const CHART_SOURCE = path.join(REPO_ROOT, 'deploy', 'helm', 'qualor');
const DIGEST = /^sha256:[0-9a-f]{64}$/;

/**
 * The release notes' last line (plan 8F): the Bun that built the binaries and the grammars they
 * embed that no npm package ships (VENDORED_GRAMMARS), worded for any number of them.
 */
export function binaryNote(
  bun: string,
  grammars: readonly { name: string; version: string; licence: string }[],
): string {
  const built = `The \`qualor\` binaries are built with Bun ${bun}`;
  const names = grammars.map((g) => `${g.name} ${g.version} (${g.licence})`);
  const last = names.pop();
  if (last === undefined) return `${built}.`;
  const list = names.length === 0 ? last : `${names.join(', ')} and ${last}`;
  const what =
    names.length === 0
      ? 'a grammar that is not an npm package'
      : 'grammars that are not npm packages';
  return `${built} and embed ${list}, ${what}.`;
}

/**
 * Ruling R-DIGEST: the chart in the repository pins the server by its tag (ruling RE6), but the
 * packaged chart of a release pins it by the digest the dry-run registry reported, so a published
 * chart always pulls exactly the image that was signed. Only `image.digest` changes.
 */
export function pinServerDigest(valuesYaml: string, digest: string): string {
  if (!DIGEST.test(digest)) throw new Error(`${digest} is not a sha256 digest`);
  const doc = parseDocument(valuesYaml);
  if (!doc.hasIn(['image', 'digest'])) throw new Error('values.yaml has no image.digest');
  doc.setIn(['image', 'digest'], digest);
  return doc.toString();
}

/**
 * release.md §10 step 5: lints and packages a copy of the chart (with the server digest when the
 * images were pushed) into <dir>/helm/, and checks that the package carries that digest.
 */
export function packageChart(
  v: Version,
  dir: string,
  work: string,
  serverDigest: string | null,
): string {
  const copy = path.join(work, 'chart', 'qualor');
  rmSync(copy, { recursive: true, force: true });
  cpSync(CHART_SOURCE, copy, { recursive: true });
  const valuesFile = path.join(copy, 'values.yaml');
  if (serverDigest !== null) {
    writeFileSync(valuesFile, pinServerDigest(readFileSync(valuesFile, 'utf8'), serverDigest));
  }
  const chart = toWork(copy);
  must(
    runTool('helm', ['lint', '--strict', chart, '-f', `${chart}/ci/embedded-values.yaml`]),
    'helm lint',
  );
  mkdirSync(path.join(dir, 'helm'), { recursive: true });
  must(
    runTool('helm', [
      'package',
      chart,
      '--version',
      v.text,
      '--app-version',
      v.text,
      '--destination',
      toWork(path.join(dir, 'helm')),
    ]),
    'helm package',
  );
  const file = `helm/qualor-${v.text}.tgz`;
  const shown = must(
    runTool('helm', ['show', 'values', toWork(path.join(dir, file))]),
    'helm show',
  );
  const packaged = (parse(shown.stdout) as { image?: { digest?: unknown } }).image?.digest;
  if (packaged !== (serverDigest ?? '')) {
    throw new Error(
      `${file}: image.digest is ${JSON.stringify(packaged)}, not ${JSON.stringify(serverDigest ?? '')}`,
    );
  }
  return file;
}

/**
 * 4E-1 §2.2.1: the compliance standards' freshness alarm, strict. The dry run (which both jobs of
 * release.yml run first) fails when a standard's `nextCheck` has passed.
 */
export function freshnessArgs(): string[] {
  return ['--filter', '@qualor/enterprise', 'standards:freshness', '--strict'];
}

function gitCommit(): string {
  const head = must(run('git', ['rev-parse', 'HEAD']), 'git rev-parse').stdout.trim();
  const dirty = run('git', ['status', '--porcelain']).stdout.trim() !== '';
  return dirty ? `${head}-dirty` : head;
}

async function waitForRegistry(port: number): Promise<void> {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    try {
      if ((await fetch(`http://127.0.0.1:${port}/v2/`)).status === 200) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('the dry-run registry did not start in 30 s');
}

/**
 * 4. One image in the loopback registry: its tags pushed (one digest), its SBOM where it ships
 * software, then 7. signed and attested by digest (registry.ts) and each verified.
 */
function releaseImage(
  registry: DryRunRegistry,
  k: Keys,
  dir: string,
  image: Flavour,
  refs: string[],
): ImageRecord {
  const net = { network: registry.network };
  const digest = pushImageTags(registry, image, refs);
  const inRegistry = internalRef(`qualor/${image}`, digest);
  const sbom = (SBOM_IMAGES as readonly string[]).includes(image)
    ? imageSbom(dir, image, inRegistry, net)
    : null;
  signInDryRun(registry, k, inRegistry, sbom === null ? null : toWork(path.join(dir, sbom)));
  must(
    runTool('cosign', verifyImageArgs(k.pub, inRegistry, DRY_RUN_OPTIONS), net),
    `cosign verify ${image}`,
  );
  if (sbom) {
    must(
      runTool('cosign', verifyAttestationArgs(k.pub, inRegistry, DRY_RUN_OPTIONS), net),
      `cosign verify-attestation ${image}`,
    );
  }
  return { image, refs, digest, sbom };
}

/** Pushes each tag of an image to the loopback registry; returns the one digest they all push. */
function pushImageTags(registry: DryRunRegistry, image: Flavour, refs: readonly string[]): string {
  const digests = new Set<string>();
  for (const ref of refs) {
    const tag = ref.slice(ref.lastIndexOf(':') + 1);
    const local = hostRef(registry, `qualor/${image}`, tag);
    must(run('docker', ['tag', ref, local]), `docker tag ${ref} ${local}`);
    try {
      digests.add(pushToDryRun(local));
    } finally {
      run('docker', ['image', 'rm', local]);
    }
  }
  const [digest, ...other] = [...digests];
  if (digest === undefined || other.length > 0) {
    throw new Error(
      `qualor/${image}: its tags pushed different digests: ${[...digests].join(', ')}`,
    );
  }
  return digest;
}

/** Syft's SBOM of the image in the registry, checked; returns its path in the release directory. */
function imageSbom(
  dir: string,
  image: Flavour,
  inRegistry: string,
  net: { network: string },
): string {
  const sbom = `sbom/${image}.spdx.json`;
  const syftTmp = path.join(REPO_ROOT, SYFT_IMAGE_TMP);
  mkdirSync(syftTmp, { recursive: true });
  try {
    must(
      runTool('syft', syftArgs(`registry:${inRegistry}`, toWork(path.join(dir, sbom))), {
        ...net,
        env: REGISTRY_SOURCE_ENV,
        plainEnv: SYFT_IMAGE_ENV,
      }),
      `syft ${image}`,
    );
  } finally {
    rmSync(syftTmp, { recursive: true, force: true });
  }
  const problems = spdxProblems(readFileSync(path.join(dir, sbom), 'utf8'));
  if (problems.length > 0) throw new Error(`${sbom}: ${problems.join(', ')}`);
  return sbom;
}

/**
 * 4. The images, built and pushed into a loopback registry. `started` gets the registry as soon as
 * it exists, so the caller's cleanup stops it when a later step fails.
 */
async function buildImages(
  v: Version,
  dir: string,
  k: Keys,
  vscodeRules: string | null,
  images: ImageRecord[],
  started: (registry: DryRunRegistry) => void,
): Promise<void> {
  const released = releasedVersions();
  const tags = imageTags(v, released);
  const tsx = path.join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');
  const also = tags.slice(1).flatMap((t) => ['--also', t]);
  must(
    run(process.execPath, [tsx, 'tools/deploy/release-images.ts', '--tag', v.text, ...also], {
      inherit: true,
    }),
    'pnpm deploy:release-images',
  );
  const registry = newRegistry(await freePort());
  started(registry);
  startRegistry(registry);
  await waitForRegistry(registry.port);
  for (const { image, refs } of releaseRefs('qualor', v, released)) {
    images.push(releaseImage(registry, k, dir, image, refs));
  }
  // The editor and CI run the same rules: the scanner's pack is the platform VSIX files'.
  const scanner = images.find((i) => i.image === 'scanner')?.refs[0];
  if (scanner !== undefined && vscodeRules !== null) {
    const pack = scannerRulesVersion(scanner);
    if (pack !== vscodeRules) {
      throw new Error(
        `the scanner image carries the rules pack ${pack}, the VS Code VSIX files ${vscodeRules}`,
      );
    }
  }
}

export async function dryRun(
  o: DryRunOptions,
  root = DEFAULT_OUTPUT_ROOT,
  inputs: Partial<DryRunInputs> = {},
): Promise<string> {
  const v = o.version;
  // Before anything is built (Azure sub-plan 3 ruling 14): the VSIX of `pnpm extension:package`
  // is this version's extension. Its bytes, as checked, are what goes into the release.
  const vsix = readVsix(v, inputs.extensionFrom ?? EXTENSION_OUT);
  // The same for the VS Code VSIX files (every check of tools/vscode/verify.ts and the size limit)
  // and the Windows CLI that pnpm release:windows-cli built and signed (D9).
  const vscodeVsixes = readVscodeVsixes(v, o.vscodeKinds, inputs.vscodeFrom ?? VSCODE_OUT);
  const windowsCli = o.targets.includes(WINDOWS)
    ? readWindowsCli(v, inputs.windowsCliFrom ?? WINDOWS_CLI_OUT)
    : null;
  const vsArtifacts = readVsArtifacts(v, inputs.vsFrom ?? VS_OUT, {
    allowDryRunManifest: o.allowDryRunVsManifest,
  });
  const win32Vsix = vscodeVsixes.find((x) => x.kind === 'win32-x64');
  const windowsSigning = windowsSigningOf(
    win32Vsix?.signing ?? null,
    windowsCli?.signer ?? null,
    vsArtifacts.vsix.signing,
    vsArtifacts.runtime.signing,
  );
  const vscodeRules = vsixRulesVersion(vscodeVsixes);
  const dir = releaseDir(v, root);
  const work = workDir(v, root);
  rmSync(dir, { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  // Before the long build: the CLI's SBOM step needs pnpm's own entry.
  const pnpm = pnpmCommand();
  mkdirSync(work, { recursive: true });

  // The keys, the registry and the work directory go in `finally`, and on SIGINT and SIGTERM.
  let keys: Keys | undefined;
  let registry: DryRunRegistry | undefined;
  const cleanup = (): string[] => {
    if (keys) removeKeys(keys);
    const failures = registry ? stopRegistry(registry) : [];
    registry = undefined;
    rmSync(work, { recursive: true, force: true });
    return failures;
  };
  const onSignal = (): void => {
    cleanup();
    process.exit(130);
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  const images: ImageRecord[] = [];
  let chartFile: string;
  let chartDigest: string | null = null;
  try {
    must(
      run(pnpm.command, [...pnpm.args, ...freshnessArgs()]),
      'compliance standards freshness (4E-1 §2.2.1)',
    );
    buildToolbox();

    // 3. CLI binaries and their sources; the Windows binary as release:windows-cli signed it.
    await buildCliRelease(v, dir, cliBuildTargets(o.targets));
    if (windowsCli !== null) writeFileSync(path.join(dir, 'cli', windowsCli.name), windowsCli.data);
    if (!o.skipCliSources) await copyCliSources(dir);
    else {
      process.stderr.write('warning: --skip-cli-sources: this directory can never be published\n');
    }

    // The Azure DevOps extension: an asset like the binaries, listed, checksummed and uploaded.
    const extensionFile = `${EXTENSION_DIR}/${vsix.name}`;
    mkdirSync(path.join(dir, EXTENSION_DIR), { recursive: true });
    writeFileSync(path.join(dir, extensionFile), vsix.data);

    // 3a. The VS Code VSIX files, likewise: the bytes readVscodeVsixes checked.
    mkdirSync(path.join(dir, VSCODE_DIR), { recursive: true });
    const vscodeFiles = vscodeVsixes.map((checked) => {
      const file = `${VSCODE_DIR}/${checked.name}`;
      writeFileSync(path.join(dir, file), checked.data);
      return { kind: checked.kind, file };
    });

    // 3b. The Visual Studio VSIX and runtime archive, likewise.
    mkdirSync(path.join(dir, VS_DIR), { recursive: true });
    const vsFile = `${VS_DIR}/${vsArtifacts.vsix.name}`;
    const vsRuntimeFile = `${VS_DIR}/${vsArtifacts.runtime.name}`;
    writeFileSync(path.join(dir, vsFile), vsArtifacts.vsix.data);
    writeFileSync(path.join(dir, vsRuntimeFile), vsArtifacts.runtime.data);

    // 6. The CLI's SBOM, from a production install in the work directory (release.md §8).
    const sbomDir = path.join(dir, 'sbom');
    mkdirSync(sbomDir, { recursive: true });
    const deps = path.join(work, 'cli-deps');
    must(run(pnpm.command, [...pnpm.args, ...cliDepsArgs(deps)]), 'pnpm deploy @qualor/cli');
    const cliSbom = path.join(sbomDir, 'cli.spdx.json');
    must(runTool('syft', cliSbomArgs(toWork(deps), toWork(cliSbom), v.text)), 'syft cli');
    const cliProblems = spdxProblems(readFileSync(cliSbom, 'utf8'));
    if (cliProblems.length > 0) throw new Error(`sbom/cli.spdx.json: ${cliProblems.join(', ')}`);

    // 7. The throwaway key pair (release.md §7.3).
    const k = generateKeys(path.join(work, 'keys'));
    keys = k;
    const cosignEnv = { COSIGN_PASSWORD: k.password };

    // 4. Images, into the loopback registry.
    if (!o.skipImages) {
      await buildImages(v, dir, k, vscodeRules, images, (r) => {
        registry = r;
      });
    }

    // 5. The chart: pinned by the server's digest when the images were pushed (R-DIGEST).
    const server = images.find((i) => i.image === 'server');
    chartFile = packageChart(v, dir, work, server?.digest ?? null);
    if (registry) {
      const net = { network: registry.network };
      chartDigest = pushChartToDryRun(registry, toWork(path.join(dir, chartFile)));
      const chartRef = internalRef('qualor/qualor', chartDigest);
      signInDryRun(registry, k, chartRef, null);
      must(
        runTool('cosign', verifyImageArgs(k.pub, chartRef, DRY_RUN_OPTIONS), net),
        'cosign verify chart',
      );
      writeFileSync(path.join(dir, 'images.json'), `${JSON.stringify(images, null, 2)}\n`);
    }

    // 8. Notes, public key, manifest; then SHA256SUMS over all of them, signed. 9. Verify.
    const notes = releaseNotes(readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf8'), v.text, {
      allowUnreleased: true,
    });
    if (notes.fromUnreleased) {
      process.stderr.write(`warning: CHANGELOG.md has no ${v.text} section; using Unreleased\n`);
    }
    writeFileSync(
      path.join(dir, 'release-notes.md'),
      `${notes.notes}\n\n${binaryNote(BUN_VERSION, Object.values(VENDORED_GRAMMARS))}\n`,
    );
    copyFileSync(path.join(k.hostDir, 'cosign.pub'), path.join(dir, 'cosign.pub'));
    const manifest = buildManifest(
      {
        version: v.text,
        gitCommit: gitCommit(),
        createdAt: new Date().toISOString(),
        dryRun: true,
        targets: o.targets,
        cliSources: !o.skipCliSources,
        images,
        chart: { file: chartFile, digest: chartDigest },
        extension: { file: extensionFile, version: vsix.version },
        vscode: {
          version: `${v.major}.${v.minor}.${v.patch}`,
          rules: vscodeRules,
          files: vscodeFiles,
        },
        vs: {
          file: vsFile,
          version: vsArtifacts.vsix.version,
          runtimeFile: vsRuntimeFile,
          runtimeSha256: vsArtifacts.runtime.sha256,
          runtimeSizeBytes: vsArtifacts.runtime.sizeBytes,
          signing: vsArtifacts.vsix.signing,
        },
        windowsSigning,
      },
      releaseFiles(dir),
    );
    writeFileSync(
      path.join(dir, 'release-manifest.json'),
      `${JSON.stringify(manifest, null, 2)}\n`,
    );
    writeFileSync(path.join(dir, SUMS), await sha256sums(dir));
    must(
      runTool(
        'cosign',
        signBlobArgs(k.key, toWork(path.join(dir, SUMS)), toWork(path.join(dir, SUMS_BUNDLE)), {
          offline: true,
        }),
        { env: cosignEnv },
      ),
      'cosign sign-blob',
    );
    // release:verify --self-check: the throwaway key the directory carries (release.md §10, §12).
    const key = resolveVerifyKey({ dir, selfCheck: true });
    process.stdout.write(`key: ${key.pub} (${key.source})
`);
    const problems = await verifyRelease(dir, key.pub, cosignVerifier);
    if (problems.length > 0) {
      throw new Error(`the dry run does not verify:\n  ${problems.join('\n  ')}`);
    }
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    const failures = cleanup();
    if (failures.length > 0) {
      process.stderr.write(
        `warning: the dry-run registry was not removed:\n  ${failures.join('\n  ')}\n`,
      );
    }
  }
  if (existsSync(path.join(dir, 'keys')) || releaseFiles(dir).some((f) => f.endsWith('.key'))) {
    throw new Error('a private key was left in the release directory');
  }
  process.stdout.write(`${dir}\ndry run complete: nothing was published\n`);
  return dir;
}

if (process.argv[1]?.endsWith('dry-run.ts')) {
  dryRun(parseDryRunArgs(process.argv.slice(2), currentVersion())).catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
