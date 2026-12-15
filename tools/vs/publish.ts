import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { REPO_ROOT, run, type RunResult } from '../deploy/stack';
import { verifyBlobArgs } from '../release/cosign';
import {
  assetUrl,
  GALLERY_QUERY_URL,
  hashProblems,
  parseListing,
  RELEASE_REPOSITORY,
  type Outcome,
  type Request,
} from '../release/extensions';
import { SUMS, SUMS_BUNDLE } from '../release/checksums';
import { currentVersion, gitTag, parseVersion, type Version } from '../release/version';
import { zipListing } from '../release/vsix';
import { fetchPinned, getWithRetries, httpsGet, type Get } from '../vscode/fetch';
import {
  COSIGN_WIN_X64,
  VS_CACHE,
  VS_EXTENSION_ID,
  VS_INTERNAL_NAME,
  VS_PUBLISHER,
  VSSDK_BUILD_TOOLS,
  vsVsixName,
} from './targets';

export const VS_PUBLISH_MANIFEST = 'tools/vs/publish-manifest.json';
export const VS_PUBLISH_README = 'tools/vs/README.md';
export const VS_PUBLISH_USAGE = 'usage: pnpm release:extensions:vs --version <x.y.z>';

const PUBLISH_TIMEOUT_MS = 15 * 60_000;
const INCLUDE_VERSIONS = 1;
const FILTER_BY_NAME = 7;
const ATTEMPTS = 3;

const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex');
const isRecord = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x);
const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

export function parseVsPublishArgs(argv: readonly string[]): Version {
  const args = argv[0] === '--' ? argv.slice(1) : [...argv];
  if (args.length !== 2 || args[0] !== '--version') throw new Error(VS_PUBLISH_USAGE);
  return parseVersion(args[1] ?? '');
}

/** Gate enforcement matching `release.yml`'s `extensions-vs` job; checked before any network or exec call. */
export function vsPublishGateProblems(
  env: Record<string, string | undefined>,
  v: Version,
  checkout: Version,
  root = REPO_ROOT,
): string[] {
  const problems: string[] = [];
  const want = (name: string, value: string): void => {
    if (env[name] !== value) problems.push(`${name} must be "${value}"`);
  };
  want('CI', 'true');
  want('GITHUB_ACTIONS', 'true');
  want('GITHUB_EVENT_NAME', 'workflow_dispatch');
  want('GITHUB_REPOSITORY', RELEASE_REPOSITORY);
  want('GITHUB_REF_TYPE', 'tag');
  want('GITHUB_REF_NAME', gitTag(v));
  if (!env['ACTIONS_ID_TOKEN_REQUEST_URL'] || !env['ACTIONS_ID_TOKEN_REQUEST_TOKEN']) {
    problems.push(
      'GitHub gives this job no OIDC token: the job needs permissions id-token: write (release.yml, extensions-vs)',
    );
  }
  if (checkout.text !== v.text) {
    problems.push(
      `the checkout is at ${checkout.text}, not ${v.text}: run on the tag ${gitTag(v)}`,
    );
  }
  if (!existsSync(path.join(root, 'cosign.pub'))) {
    problems.push('cosign.pub is not committed at the repository root');
  }
  return problems;
}

/** Validates `tools/vs/publish-manifest.json` shape for Visual Studio Marketplace submission. */
export function vsPublishManifestProblems(raw: unknown): string[] {
  if (!isRecord(raw)) return ['publish-manifest.json is not a JSON object'];
  const problems: string[] = [];
  const identity = raw['identity'];
  if (!isRecord(identity) || identity['internalName'] !== VS_INTERNAL_NAME) {
    problems.push(`publish-manifest.json identity.internalName must be "${VS_INTERNAL_NAME}"`);
  }
  if (raw['publisher'] !== VS_PUBLISHER) {
    problems.push(`publish-manifest.json publisher must be "${VS_PUBLISHER}"`);
  }
  if (!Array.isArray(raw['categories']) || raw['categories'].length === 0) {
    problems.push('publish-manifest.json categories must be non-empty');
  }
  if (raw['overview'] !== 'README.md') {
    problems.push('publish-manifest.json overview must be "README.md"');
  }
  if (raw['priceCategory'] !== 'free') {
    problems.push('publish-manifest.json priceCategory must be "free"');
  }
  if (raw['qna'] !== true) {
    problems.push('publish-manifest.json qna must be true');
  }
  if (raw['repo'] !== 'https://github.com/qualor-dev/qualor') {
    problems.push('publish-manifest.json repo must be "https://github.com/qualor-dev/qualor"');
  }
  return problems;
}

/** Constructs strict OIDC arguments for `VsixPublisher.exe` (zero PAT flags). */
export function vsixPublisherArgs(vsixFile: string, manifestFile: string): string[] {
  return ['publish', '-payload', vsixFile, '-publishManifest', manifestFile, '-oidc'];
}

export interface VsPublishDeps {
  env: Record<string, string | undefined>;
  checkout: Version;
  get: Get;
  request: Request;
  exec: (
    bin: string,
    args: string[],
    o?: { cwd?: string; env?: Record<string, string | undefined>; timeoutMs?: number },
  ) => RunResult;
  log: (line: string) => void;
  root?: string;
  workDir: string;
  cacheDir: string;
  manifestFile?: string;
  cosignSha256?: string;
  vssdkSha256?: string;
  retryDelayMs?: number;
}

async function isAlreadyPublished(v: Version, d: VsPublishDeps): Promise<boolean> {
  const body = JSON.stringify({
    filters: [
      {
        criteria: [{ filterType: FILTER_BY_NAME, value: VS_EXTENSION_ID }],
        pageNumber: 1,
        pageSize: 1,
      },
    ],
    assetTypes: [],
    flags: INCLUDE_VERSIONS,
  });
  for (let attempt = 1; ; attempt += 1) {
    try {
      const res = await d.request(GALLERY_QUERY_URL, {
        method: 'POST',
        headers: {
          Accept: 'application/json;api-version=3.0-preview.1',
          'Content-Type': 'application/json',
        },
        body,
      });
      if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
      const versions = parseListing(res.body, VS_EXTENSION_ID);
      return versions.some((entry) => entry.version === v.text);
    } catch (e) {
      if (attempt >= ATTEMPTS) {
        throw new Error(
          `the Marketplace listing of ${VS_EXTENSION_ID} could not be read: ${messageOf(e)}`,
          {
            cause: e,
          },
        );
      }
      await sleep((d.retryDelayMs ?? 5000) * attempt);
    }
  }
}

async function verifyCosignAndVsix(
  v: Version,
  vsixName: string,
  root: string,
  d: VsPublishDeps,
): Promise<string> {
  const delay = d.retryDelayMs ?? 5000;
  const cosignBytes = await fetchPinned({
    url: COSIGN_WIN_X64.url,
    sha256: d.cosignSha256 ?? COSIGN_WIN_X64.sha256,
    pinName: 'COSIGN_WIN_X64.sha256',
    pinFile: 'tools/vs/targets.ts',
    cacheDir: d.cacheDir,
    get: d.get,
    retryDelayMs: delay,
  });
  const cosignExe = path.join(d.workDir, 'cosign-windows-amd64.exe');
  writeFileSync(cosignExe, cosignBytes);

  const sumsData = await getWithRetries(d.get, assetUrl(v, SUMS), delay);
  const bundleData = await getWithRetries(d.get, assetUrl(v, SUMS_BUNDLE), delay);
  const vsixData = await getWithRetries(d.get, assetUrl(v, vsixName), delay);

  const sumsFile = path.join(d.workDir, SUMS);
  const bundleFile = path.join(d.workDir, SUMS_BUNDLE);
  const vsixFile = path.join(d.workDir, vsixName);
  writeFileSync(sumsFile, sumsData);
  writeFileSync(bundleFile, bundleData);
  writeFileSync(vsixFile, vsixData);

  const pubFile = path.join(root, 'cosign.pub');
  const sig = d.exec(cosignExe, verifyBlobArgs(pubFile, sumsFile, bundleFile), {
    cwd: d.workDir,
    env: {},
    timeoutMs: 60_000,
  });
  if (sig.code !== 0) {
    throw new Error(`${SUMS}: the signature does not verify with cosign.pub`);
  }

  const problems = hashProblems(sumsData.toString('utf8'), new Map([[vsixName, sha256(vsixData)]]));
  if (problems.length > 0) {
    throw new Error(
      `release:extensions:vs refused; nothing was published:\n  ${problems.join('\n  ')}`,
    );
  }
  return vsixFile;
}

async function prepareVsixPublisher(d: VsPublishDeps): Promise<string> {
  const nupkg = await fetchPinned({
    url: VSSDK_BUILD_TOOLS.url,
    sha256: d.vssdkSha256 ?? VSSDK_BUILD_TOOLS.sha256,
    pinName: 'VSSDK_BUILD_TOOLS.sha256',
    pinFile: 'tools/vs/targets.ts',
    cacheDir: d.cacheDir,
    get: d.get,
    retryDelayMs: d.retryDelayMs ?? 5000,
  });
  const extractDir = path.join(d.workDir, 'vssdk');
  rmSync(extractDir, { recursive: true, force: true });
  for (const e of zipListing(nupkg)) {
    const norm = e.name.replaceAll('\\', '/');
    if (!norm.toLowerCase().startsWith('tools/vssdk/bin/') || norm.endsWith('/')) continue;
    const rel = norm.slice('tools/vssdk/bin/'.length);
    const dest = path.join(extractDir, 'tools', 'vssdk', 'bin', ...rel.split('/'));
    mkdirSync(path.dirname(dest), { recursive: true });
    writeFileSync(dest, e.data());
  }
  const exe = path.join(extractDir, ...VSSDK_BUILD_TOOLS.vsixPublisherMember.split('/'));
  if (!existsSync(exe)) {
    throw new Error(`${VSSDK_BUILD_TOOLS.vsixPublisherMember} missing from VSSDK BuildTools NuGet`);
  }
  return exe;
}

function invokeVsixPublisher(
  exe: string,
  vsixFile: string,
  manifestFile: string,
  d: VsPublishDeps,
): RunResult {
  const args = vsixPublisherArgs(vsixFile, manifestFile);
  return d.exec(exe, args, {
    cwd: path.dirname(manifestFile),
    env: {
      ACTIONS_ID_TOKEN_REQUEST_URL: d.env['ACTIONS_ID_TOKEN_REQUEST_URL'],
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: d.env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'],
    },
    timeoutMs: PUBLISH_TIMEOUT_MS,
  });
}

/** Publishes `qualor-vs-<version>.vsix` to Visual Studio Marketplace using OIDC trusted publishing. */
export async function publishVsExtension(v: Version, d: VsPublishDeps): Promise<Outcome> {
  const root = path.resolve(d.root ?? REPO_ROOT);
  const gate = vsPublishGateProblems(d.env, v, d.checkout, root);
  const manifestFile = path.resolve(d.manifestFile ?? path.join(root, VS_PUBLISH_MANIFEST));
  if (!existsSync(manifestFile)) gate.push(`${manifestFile} is missing`);
  else {
    try {
      const parsed = JSON.parse(readFileSync(manifestFile, 'utf8')) as unknown;
      gate.push(...vsPublishManifestProblems(parsed));
    } catch {
      gate.push(`${manifestFile} is not valid JSON`);
    }
  }
  if (gate.length > 0) {
    throw new Error(`release:extensions:vs refused; nothing was run:\n  ${gate.join('\n  ')}`);
  }
  if (v.prerelease !== null) {
    return {
      registry: 'Marketplace',
      extension: VS_EXTENSION_ID,
      status: 'skipped',
      detail: `${v.text} is a pre-release: Visual Studio Marketplace accepts numeric x.y.z versions only`,
    };
  }
  if (await isAlreadyPublished(v, d)) {
    return {
      registry: 'Marketplace',
      extension: VS_EXTENSION_ID,
      status: 'skipped',
      detail: `the Marketplace lists ${v.text} already`,
    };
  }

  rmSync(d.workDir, { recursive: true, force: true });
  mkdirSync(d.workDir, { recursive: true });
  try {
    const vsixName = vsVsixName(v);
    d.log(`[extensions-vs] downloading and verifying ${vsixName}`);
    const vsixFile = await verifyCosignAndVsix(v, vsixName, root, d);
    const publisherExe = await prepareVsixPublisher(d);
    d.log(`[extensions-vs] publishing ${VS_EXTENSION_ID} ${v.text} via OIDC`);
    const result = invokeVsixPublisher(publisherExe, vsixFile, manifestFile, d);
    d.log(`${result.stdout}${result.stderr}`.trimEnd());
    if (result.code !== 0) {
      const combined = `${result.stdout}\n${result.stderr}`.trim().slice(-1500);
      return {
        registry: 'Marketplace',
        extension: VS_EXTENSION_ID,
        status: 'failed',
        detail: `VsixPublisher.exe failed (exit ${result.code}): ${combined}`,
      };
    }
    return {
      registry: 'Marketplace',
      extension: VS_EXTENSION_ID,
      status: 'published',
      detail: `${v.text}: ${vsixName}`,
    };
  } finally {
    rmSync(d.workDir, { recursive: true, force: true });
  }
}

const httpRequest: Request = async (url, init) => {
  const res = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(60_000) });
  return { status: res.status, body: await res.text() };
};

if (/[\\/]vs[\\/]publish\.ts$/.test(process.argv[1] ?? '')) {
  const v = parseVsPublishArgs(process.argv.slice(2));
  publishVsExtension(v, {
    env: process.env,
    checkout: currentVersion(),
    get: httpsGet,
    request: httpRequest,
    exec: (bin, args, o = {}) => run(bin, args, o),
    log: (line) => {
      if (line !== '') process.stdout.write(`${line}\n`);
    },
    workDir: path.join(REPO_ROOT, '.tmp', 'release-extensions-vs', v.text),
    cacheDir: VS_CACHE,
  }).then(
    (o) => {
      process.stdout.write(`${o.registry} ${o.extension}: ${o.status}: ${o.detail}\n`);
      if (o.status === 'failed') process.exitCode = 1;
    },
    (error: unknown) => {
      process.stderr.write(`${messageOf(error)}\n`);
      process.exitCode = 1;
    },
  );
}
