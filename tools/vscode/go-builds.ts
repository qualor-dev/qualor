import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { must, REPO_ROOT, run } from '../deploy/stack';
import { binaryFormat, type BinaryFormat } from '../release/binary';
import { hostUser } from '../release/toolbox';
import { fetchPinned } from './fetch';
import { exe, TARGET_FORMAT, type VsixTarget } from './targets';

/**
 * Gitleaks and staticcheck for every editor target. Neither is an upstream release binary: the
 * scanner image builds both from source with fixed modules (deploy/scanner/Dockerfile, stages
 * `gitleaks` and `gotools`); the editor's are the same builds, cross-compiled in the same Go image.
 */

const DOCKERFILE = 'deploy/scanner/Dockerfile';
const STATICCHECK_MODULE = 'tools/analyzers/go-tools/staticcheck';

export interface GitleaksRecipe {
  version: string;
  sourceUrl: string;
  sourceSha256: string;
  goImage: string;
  goUpgrades: string[];
  env: Record<string, string>;
  tags: string;
  ldflags: string;
}

export interface StaticcheckRecipe {
  version: string;
  goImage: string;
  module: 'tools/analyzers/go-tools/staticcheck';
  pkg: 'honnef.co/go/tools/cmd/staticcheck';
  env: Record<string, string>;
  ldflags: string;
  goSumSha256: string;
}

export const GO_PLATFORM: Record<VsixTarget, { goos: string; goarch: string }> = {
  'win32-x64': { goos: 'windows', goarch: 'amd64' },
  'darwin-arm64': { goos: 'darwin', goarch: 'arm64' },
  'darwin-x64': { goos: 'darwin', goarch: 'amd64' },
  'linux-x64': { goos: 'linux', goarch: 'amd64' },
  'linux-arm64': { goos: 'linux', goarch: 'arm64' },
};

/** The text of the Dockerfile stage `name`, and the image its FROM line names. */
function stage(dockerfile: string, name: string): { text: string; image: string } {
  const lines = dockerfile.split(/\r?\n/);
  const from = lines.findIndex((l) =>
    new RegExp(`^FROM\\s+\\S+\\s+AS\\s+${name}\\s*$`, 'i').test(l),
  );
  if (from < 0) throw new Error(`${DOCKERFILE} has no ${name} stage`);
  let end = lines.findIndex((l, i) => i > from && /^FROM\s/i.test(l));
  if (end < 0) end = lines.length;
  const image = /^FROM\s+(\S+)/i.exec(lines[from] ?? '')?.[1] ?? '';
  return { text: lines.slice(from, end).join('\n'), image };
}

/** `ARG name=value` (value optionally double-quoted) of a stage. */
function arg(text: string, name: string): string {
  const m = new RegExp(`^ARG\\s+${name}=(?:"([^"]*)"|(\\S+))\\s*$`, 'm').exec(text);
  const value = m?.[1] ?? m?.[2];
  if (value === undefined) throw new Error(`${DOCKERFILE}: no ARG ${name}`);
  return value;
}

/** The `NAME=value` pairs of a stage's ENV line. */
function env(text: string): Record<string, string> {
  const line = /^ENV\s+(.*)$/m.exec(text)?.[1] ?? '';
  const out: Record<string, string> = {};
  for (const m of line.matchAll(/(\w+)=(?:"([^"]*)"|(\S+))/g)) out[m[1] ?? ''] = m[2] ?? m[3] ?? '';
  return out;
}

const shellVar = (text: string, name: string): string => {
  const m = new RegExp(`^${name}=(\\S+)$`, 'm').exec(text);
  if (!m?.[1]) throw new Error(`no ${name}`);
  return m[1];
};

export function gitleaksRecipe(dockerfile: string, installSh: string): GitleaksRecipe {
  const { text, image } = stage(dockerfile, 'gitleaks');
  const build = /go build\s+-tags\s+(\S+)\s+\\?\s*-ldflags\s+"([^"]*)"/.exec(text);
  if (!build) throw new Error(`${DOCKERFILE}: the gitleaks stage has no go build`);
  const version = arg(text, 'GITLEAKS_VERSION');
  const pinned = shellVar(installSh, 'GITLEAKS_VERSION');
  if (version !== pinned) {
    throw new Error(`${DOCKERFILE} builds Gitleaks ${version}, not install.sh's ${pinned}`);
  }
  return {
    version,
    sourceUrl: `https://github.com/gitleaks/gitleaks/archive/refs/tags/v${version}.tar.gz`,
    sourceSha256: arg(text, 'GITLEAKS_SOURCE_SHA256'),
    goImage: image,
    goUpgrades: arg(text, 'GITLEAKS_GO_UPGRADES').split(/\s+/).filter(Boolean),
    env: env(text),
    tags: build[1] ?? '',
    ldflags: (build[2] ?? '').replaceAll('${GITLEAKS_VERSION}', version),
  };
}

export function staticcheckRecipe(
  dockerfile: string,
  installGoSh: string,
  goSum: string,
): StaticcheckRecipe {
  const { text, image } = stage(dockerfile, 'gotools');
  const build =
    /go build (?:-C \S+ )?-ldflags "([^"]*)" -o \/out\/staticcheck honnef\.co\/go\/tools\/cmd\/staticcheck/.exec(
      text,
    );
  if (!build) throw new Error(`${DOCKERFILE}: the gotools stage has no staticcheck go build`);
  const version = arg(text, 'STATICCHECK_VERSION');
  const pinned = shellVar(installGoSh, 'STATICCHECK_VERSION');
  if (version !== pinned) {
    throw new Error(`${DOCKERFILE} builds staticcheck ${version}, not install-go.sh's ${pinned}`);
  }
  return {
    version,
    goImage: image,
    module: STATICCHECK_MODULE,
    pkg: 'honnef.co/go/tools/cmd/staticcheck',
    env: env(text),
    ldflags: build[1] ?? '',
    goSumSha256: createHash('sha256').update(goSum).digest('hex'),
  };
}

/** The shell script that builds every target's two programs into `/out/<target>/`. */
export function goBuildScript(
  g: GitleaksRecipe,
  s: StaticcheckRecipe,
  targets: readonly VsixTarget[],
): string {
  const lines = ['set -eu', `cd /tmp/gitleaks && go get ${g.goUpgrades.join(' ')}`];
  for (const t of targets) {
    const { goos, goarch } = GO_PLATFORM[t];
    const plat = `GOOS=${goos} GOARCH=${goarch}`;
    lines.push(
      `mkdir -p /out/${t}`,
      `(cd /tmp/gitleaks && GOFLAGS='${g.env.GOFLAGS ?? ''}' ${plat} go build -tags ${g.tags} -ldflags "${g.ldflags}" -o /out/${t}/${exe('gitleaks', t)} .)`,
      `(cd /src/staticcheck && GOFLAGS='${s.env.GOFLAGS ?? ''}' ${plat} go build -ldflags "${s.ldflags}" -o /out/${t}/${exe('staticcheck', t)} ${s.pkg})`,
    );
  }
  return lines.join('\n');
}

export interface GoPrograms {
  gitleaks: string;
  staticcheck: string;
}

const read = (root: string, rel: string): string => readFileSync(path.join(root, rel), 'utf8');

const formatName = (f: { format: string; arch: string } | null): string =>
  f === null ? 'not a known program format' : `${f.format} ${f.arch}`;

/** Throws `<file> is <found>, not <expected>` when the program's header is not `want`. */
export function checkProgramFormat(file: string, bytes: Uint8Array, want: BinaryFormat): void {
  const found = binaryFormat(bytes);
  if (found?.format !== want.format || found.arch !== want.arch) {
    throw new Error(`${file} is ${formatName(found)}, not ${formatName(want)}`);
  }
}

/** Builds both programs for each target; the paths are absolute, under `<workDir>/go-out`. */
export async function buildGoPrograms(o: {
  targets: readonly VsixTarget[];
  workDir: string;
  cacheDir: string;
  root?: string;
  /** uid:gid for the container; default hostUser(). */
  user?: string;
}): Promise<Record<VsixTarget, GoPrograms>> {
  const root = o.root ?? REPO_ROOT;
  const workDir = path.resolve(o.workDir);
  const g = gitleaksRecipe(read(root, DOCKERFILE), read(root, 'tools/analyzers/install.sh'));
  const s = staticcheckRecipe(
    read(root, DOCKERFILE),
    read(root, 'tools/analyzers/install-go.sh'),
    read(root, `${STATICCHECK_MODULE}/go.sum`),
  );
  if (g.goImage !== s.goImage) {
    throw new Error(`${DOCKERFILE}: the gitleaks and gotools stages use different Go images`);
  }

  // The archive holds a symlink, which tarGzFiles refuses; the container unpacks it, as the
  // scanner's gitleaks stage does, once fetchPinned has checked its SHA-256.
  const archive = await fetchPinned({
    url: g.sourceUrl,
    sha256: g.sourceSha256,
    pinName: 'GITLEAKS_SOURCE_SHA256',
    pinFile: DOCKERFILE,
    cacheDir: path.resolve(o.cacheDir),
  });
  const outDir = path.join(workDir, 'go-out');
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  const archivePath = path.join(workDir, 'gitleaks-src.tar.gz');
  writeFileSync(archivePath, archive);

  // The linux-x64 builds run inside the container; no host's own programs are run.
  const versions = o.targets.includes('linux-x64');
  const check = versions
    ? '\n/out/linux-x64/gitleaks version\n/out/linux-x64/staticcheck -version'
    : '';
  const script = `mkdir -p /tmp/gitleaks && tar -xzf /in/gitleaks.tar.gz --strip-components=1 -C /tmp/gitleaks\n${goBuildScript(g, s, o.targets)}${check}`;
  const user = o.user ?? hostUser();
  const result = must(
    run(
      'docker',
      [
        'run',
        '--rm',
        ...(user ? ['--user', user] : []),
        ...[
          'HOME=/tmp',
          'GOPATH=/tmp/go',
          'GOCACHE=/tmp/go-cache',
          'CGO_ENABLED=0',
          'GOTOOLCHAIN=local',
        ].flatMap((e) => ['-e', e]),
        '-v',
        `${archivePath}:/in/gitleaks.tar.gz:ro`,
        '-v',
        `${path.join(root, s.module)}:/src/staticcheck:ro`,
        '-v',
        `${outDir}:/out`,
        g.goImage,
        'sh',
        '-c',
        script,
      ],
      { timeoutMs: 30 * 60_000 },
    ),
    'docker run (Go cross-builds)',
  );

  const programs = {} as Record<VsixTarget, GoPrograms>;
  for (const t of o.targets) {
    const paths: GoPrograms = {
      gitleaks: path.join(outDir, t, exe('gitleaks', t)),
      staticcheck: path.join(outDir, t, exe('staticcheck', t)),
    };
    for (const file of [paths.gitleaks, paths.staticcheck]) {
      checkProgramFormat(file, readFileSync(file), TARGET_FORMAT[t]);
    }
    programs[t] = paths;
  }
  if (versions) {
    const lines = result.stdout.split(/\r?\n/);
    if (!lines.includes(g.version)) {
      throw new Error(`gitleaks version did not print ${g.version}:\n${result.stdout}`);
    }
    if (!result.stdout.includes(`staticcheck ${s.version} `)) {
      throw new Error(
        `staticcheck -version did not print staticcheck ${s.version}:\n${result.stdout}`,
      );
    }
  }
  return programs;
}
