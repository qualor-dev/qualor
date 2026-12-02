import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { REPO_ROOT, run, type RunResult } from '../deploy/stack';
import { getWithRetries, httpsGet, type Get } from '../vscode/fetch';
import { VSCODE_EXTENSION_ID, VSIX_KINDS, vscodeVsixName, type VsixKind } from '../vscode/targets';
import { parseSums, SUMS, SUMS_BUNDLE } from './checksums';
import { buildToolbox, toWork } from './toolbox';
import { cosignVerifier } from './verify';
import { currentVersion, gitTag, parseVersion, type Version } from './version';
import { vsixName } from './vsix';

/**
 * `pnpm release:extensions --version <x.y.z>` (release.md §11): the `extensions` job of
 * release.yml, after `publish`. It publishes the release's two Visual Studio Marketplace
 * extensions from the GitHub release with no stored token. Marketplace Trusted Publishing
 * exchanges the job's GitHub OIDC token (environment `marketplace`) for a credential of the
 * publisher that lives 15 minutes.
 *
 * - The VS Code extension (qualor.qualor-vscode, six VSIX files): vsce's own OIDC publish.
 * - The Azure DevOps extension (qualor.qualor, one VSIX): the same exchange, done here, and tfx
 *   with that credential as its token. That tfx is accepted with it is not documented: the first
 *   real release tells, and a refusal says how to publish by hand.
 *
 * Every file is checked against the signed SHA256SUMS before anything is published. A version the
 * Marketplace already lists is skipped, so a rerun is safe. VS Code goes first; the Azure DevOps
 * extension is tried whatever VS Code did, and the run fails at the end if either failed.
 * Anywhere but that job it refuses before it downloads, asks or runs anything.
 */

export const RELEASE_REPOSITORY = 'qualor-dev/qualor';
export const RELEASE_DOWNLOADS = `https://github.com/${RELEASE_REPOSITORY}/releases/download`;
export const MARKETPLACE_URL = 'https://marketplace.visualstudio.com';
export const GALLERY_QUERY_URL = `${MARKETPLACE_URL}/_apis/public/gallery/extensionquery`;
/** Where Trusted Publishing exchanges a GitHub OIDC token for a credential (as vsce 4.1.1 does). */
export const TOKEN_EXCHANGE_URL = `${MARKETPLACE_URL}/_apis/gallery/token?api-version=7.2-preview.1`;
/** The audience of the GitHub OIDC token the Marketplace takes. */
export const OIDC_AUDIENCE = 'marketplace.visualstudio.com';
export const PUBLISHER = 'qualor';
/** The publisher's page, where a VSIX is uploaded by hand. */
export const MANAGE_URL = `${MARKETPLACE_URL}/manage/publishers/${PUBLISHER}`;
export const AZURE_EXTENSION_ID = 'qualor.qualor';
/** ExtensionQueryFlags.IncludeVersions: every version, with its target platform (none: universal). */
const INCLUDE_VERSIONS = 1;
/** ExtensionQueryFilterType.Name: the full `publisher.extension` name. */
const FILTER_BY_NAME = 7;
/** vsce uploads six files; tfx then waits for the Marketplace's validation (up to 20 minutes). */
const VSCE_TIMEOUT_MS = 10 * 60_000;
const TFX_TIMEOUT_MS = 15 * 60_000;
const ATTEMPTS = 3;

export interface HttpResponse {
  status: number;
  body: string;
}
export type Request = (
  url: string,
  init: { method: 'GET' | 'POST'; headers: Record<string, string>; body?: string },
) => Promise<HttpResponse>;
export type MarketplaceTool = 'vsce' | 'tfx';
/** Runs a pinned Marketplace tool; `env` goes over the process environment (undefined removes). */
export type ToolRunner = (
  tool: MarketplaceTool,
  args: string[],
  o: { cwd: string; env: Record<string, string | undefined>; timeoutMs: number },
) => RunResult;

export interface ExtensionsDeps {
  env: Record<string, string | undefined>;
  /** The version of the checkout (currentVersion). */
  checkout: Version;
  get: Get;
  request: Request;
  tool: ToolRunner;
  /** cosign verify-blob of SHA256SUMS with its bundle and the release key (host paths). */
  verifyBlob: (pub: string, file: string, bundle: string) => boolean;
  /** One line to stdout: progress, and the `::add-mask::` commands. */
  log: (line: string) => void;
  /** Where the release files are downloaded; emptied first and removed at the end. */
  dir: string;
  /** The git-tracked cosign.pub at the repository root. */
  pub: string;
  retryDelayMs?: number;
}

export type Status = 'published' | 'skipped' | 'failed';
export interface Outcome {
  extension: string;
  status: Status;
  detail: string;
}

export const EXTENSIONS_USAGE = 'usage: pnpm release:extensions --version <x.y.z>';

/** Exactly `--version <x.y.z>`, after pnpm's optional `--`. */
export function parseExtensionsArgs(argv: readonly string[]): Version {
  const args = argv[0] === '--' ? argv.slice(1) : [...argv];
  if (args.length !== 2 || args[0] !== '--version') throw new Error(EXTENSIONS_USAGE);
  return parseVersion(args[1] ?? '');
}

/** What keeps this run from being release.yml's `extensions` job for `v`. Empty when it is. */
export function extensionsGateProblems(
  env: Record<string, string | undefined>,
  v: Version,
  checkout: Version,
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
      'GitHub gives this job no OIDC token: the job needs permissions id-token: write (release.yml, extensions)',
    );
  }
  if (checkout.text !== v.text) {
    problems.push(
      `the checkout is at ${checkout.text}, not ${v.text}: run on the tag ${gitTag(v)}`,
    );
  }
  return problems;
}

export const assetUrl = (v: Version, name: string): string =>
  `${RELEASE_DOWNLOADS}/${gitTag(v)}/${name}`;

const isRecord = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x);
const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex');

/** A version the Marketplace lists, and its target: a platform, or `universal` when it has none. */
export interface ListedVersion {
  version: string;
  target: string;
}

/** The versions of `id` in an extensionquery answer; none when the Marketplace has no such extension. */
export function parseListing(body: string, id: string): ListedVersion[] {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    throw new Error(`the Marketplace's answer for ${id} is not JSON`);
  }
  const results = isRecord(data) ? data['results'] : undefined;
  const first: unknown = Array.isArray(results) ? results[0] : undefined;
  const extensions = isRecord(first) ? first['extensions'] : undefined;
  if (!Array.isArray(extensions)) {
    throw new Error(`the Marketplace's answer for ${id} has no extensions list`);
  }
  const named = (e: unknown): boolean => {
    if (!isRecord(e) || !isRecord(e['publisher'])) return false;
    const full = `${String(e['publisher']['publisherName'])}.${String(e['extensionName'])}`;
    return full.toLowerCase() === id.toLowerCase();
  };
  const found: unknown = extensions.find(named);
  if (found === undefined) return [];
  const versions = isRecord(found) ? found['versions'] : undefined;
  if (!Array.isArray(versions)) throw new Error(`the Marketplace lists ${id} without versions`);
  return versions.map((entry: unknown) => {
    if (!isRecord(entry) || typeof entry['version'] !== 'string') {
      throw new Error(`the Marketplace lists a version of ${id} without a version number`);
    }
    const target = entry['targetPlatform'];
    return {
      version: entry['version'],
      target: typeof target === 'string' && target !== '' ? target : 'universal',
    };
  });
}

/** The VSIX kinds of `version` the Marketplace does not list yet, in VSIX_KINDS order. */
export const missingKinds = (listed: readonly ListedVersion[], version: string): VsixKind[] =>
  VSIX_KINDS.filter((k) => !listed.some((l) => l.version === version && l.target === k));

/** Anonymous: the public gallery query, tried 3 times. */
async function listing(id: string, d: ExtensionsDeps): Promise<ListedVersion[]> {
  const body = JSON.stringify({
    filters: [
      { criteria: [{ filterType: FILTER_BY_NAME, value: id }], pageNumber: 1, pageSize: 1 },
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
      return parseListing(res.body, id);
    } catch (e) {
      if (attempt >= ATTEMPTS) {
        throw new Error(`the Marketplace listing of ${id} could not be read: ${messageOf(e)}`, {
          cause: e,
        });
      }
      await sleep((d.retryDelayMs ?? 5000) * attempt);
    }
  }
}

/** Each of `files` (name to SHA-256) must have its line in SHA256SUMS, with that SHA-256. */
export function hashProblems(sumsText: string, files: ReadonlyMap<string, string>): string[] {
  let listed: Map<string, string>;
  try {
    listed = new Map(parseSums(sumsText).map((l) => [l.file, l.sha256]));
  } catch (e) {
    return [messageOf(e)];
  }
  const problems: string[] = [];
  for (const [name, sha] of files) {
    const want = listed.get(name);
    if (want === undefined) problems.push(`${name}: not listed in ${SUMS}`);
    else if (want !== sha) problems.push(`${name}: the SHA-256 does not match ${SUMS}`);
  }
  return problems;
}

/**
 * Downloads `names`, SHA256SUMS and its bundle into `d.dir`, then checks the signature of
 * SHA256SUMS with cosign.pub and every file's SHA-256 against it. Returns every problem.
 */
async function downloadVerified(
  v: Version,
  names: readonly string[],
  d: ExtensionsDeps,
): Promise<string[]> {
  rmSync(d.dir, { recursive: true, force: true });
  mkdirSync(d.dir, { recursive: true });
  const hashes = new Map<string, string>();
  for (const name of [SUMS, SUMS_BUNDLE, ...names]) {
    d.log(`[extensions] downloading ${name}`);
    const data = await getWithRetries(d.get, assetUrl(v, name), d.retryDelayMs ?? 5000);
    writeFileSync(path.join(d.dir, name), data);
    if (names.includes(name)) hashes.set(name, sha256(data));
  }
  const sums = path.join(d.dir, SUMS);
  const problems: string[] = [];
  if (!d.verifyBlob(d.pub, sums, path.join(d.dir, SUMS_BUNDLE))) {
    problems.push(`${SUMS}: the signature does not verify with cosign.pub`);
  }
  problems.push(...hashProblems(readFileSync(sums, 'utf8'), hashes));
  return problems;
}

/** The last lines of a tool's output, for a failure. */
const tail = (r: RunResult): string => `${r.stdout}\n${r.stderr}`.trim().slice(-2000);

/** `d.tool`, with a tool that cannot start reported like a failed run (exit 127). */
function invoke(
  d: ExtensionsDeps,
  tool: MarketplaceTool,
  args: string[],
  o: Parameters<ToolRunner>[2],
): RunResult {
  try {
    return d.tool(tool, args, o);
  } catch (e) {
    return { code: 127, stdout: '', stderr: `${tool} did not start: ${messageOf(e)}` };
  }
}

/** VS Code: vsce exchanges the job's OIDC token itself, once per file. */
function publishVscode(v: Version, kinds: readonly VsixKind[], d: ExtensionsDeps): Outcome {
  const files = kinds.map((k) => path.join(d.dir, vscodeVsixName(v, k)));
  d.log(`[extensions] ${VSCODE_EXTENSION_ID}: publishing ${kinds.join(', ')}`);
  // --skip-duplicate: a file another run published meanwhile is not an error. No VSCE_PAT: --oidc
  // refuses to run beside a PAT.
  const r = invoke(
    d,
    'vsce',
    ['publish', '--oidc', '--skip-duplicate', '--packagePath', ...files],
    {
      cwd: d.dir,
      env: { VSCE_PAT: undefined },
      timeoutMs: VSCE_TIMEOUT_MS,
    },
  );
  d.log(`${r.stdout}${r.stderr}`.trimEnd());
  if (r.code !== 0) {
    return {
      extension: VSCODE_EXTENSION_ID,
      status: 'failed',
      detail: `vsce publish --oidc failed (exit ${r.code}): ${tail(r)}`,
    };
  }
  return {
    extension: VSCODE_EXTENSION_ID,
    status: 'published',
    detail: `${v.text}: ${kinds.join(', ')}`,
  };
}

/** The `field` of a JSON answer, a non-empty string; anything else throws naming `what`. */
function jsonField(res: HttpResponse, field: string, what: string): string {
  if (res.status < 200 || res.status >= 300) {
    const body = res.body.trim().slice(0, 500);
    throw new Error(`${what} failed with HTTP ${res.status}${body === '' ? '' : `: ${body}`}`);
  }
  let data: unknown;
  try {
    data = JSON.parse(res.body);
  } catch {
    throw new Error(`${what} answered with no JSON`);
  }
  const value = isRecord(data) ? data[field] : undefined;
  if (typeof value !== 'string' || value === '')
    throw new Error(`${what} answered without a ${field}`);
  return value;
}

/**
 * Trusted Publishing, as vsce 4.1.1 does it (out/oidc.js): a GitHub OIDC token for the
 * Marketplace's audience, exchanged once for a credential of the publisher. `mask` gets each of
 * the two the moment it exists, before anything else can print it.
 */
export async function marketplaceCredential(
  env: Record<string, string | undefined>,
  request: Request,
  mask: (secret: string) => void,
): Promise<string> {
  const requestUrl = env['ACTIONS_ID_TOKEN_REQUEST_URL'];
  const requestToken = env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'];
  if (!requestUrl || !requestToken) {
    throw new Error('GitHub gives this job no OIDC token (permissions id-token: write)');
  }
  const url = new URL(requestUrl);
  url.searchParams.set('audience', OIDC_AUDIENCE);
  const idToken = jsonField(
    await request(url.href, {
      method: 'GET',
      headers: { Accept: 'application/json', Authorization: `Bearer ${requestToken}` },
    }),
    'value',
    'the GitHub OIDC token request',
  );
  mask(idToken);
  const credential = jsonField(
    await request(TOKEN_EXCHANGE_URL, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        Authorization: `FederatedToken ${idToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ publisherName: PUBLISHER }),
    }),
    'credential',
    'the Marketplace token exchange',
  );
  mask(credential);
  return credential;
}

/** An answer of the Marketplace that refuses the credential, as tfx prints it. */
const REFUSED = /\b40[13]\b|unauthori[sz]ed|forbidden|access denied|TF400813|not authorized/i;

/**
 * Azure DevOps: our own exchange, then tfx with the credential as a PAT. The credential reaches
 * tfx as an argument only: it is masked first, never written to a file, and taken out of every
 * output kept for the summary.
 */
async function publishAzure(v: Version, d: ExtensionsDeps): Promise<Outcome> {
  const name = vsixName(v);
  const upload = `upload ${name} from the GitHub release on ${MANAGE_URL}`;
  const byHand = `publish ${name} by hand or add a PAT (release.md §11): ${upload}`;
  const failed = (detail: string): Outcome => ({
    extension: AZURE_EXTENSION_ID,
    status: 'failed',
    detail,
  });
  d.log(`[extensions] ${AZURE_EXTENSION_ID}: publishing ${name}`);
  let credential: string;
  try {
    credential = await marketplaceCredential(d.env, d.request, (s) => d.log(`::add-mask::${s}`));
  } catch (e) {
    return failed(
      `no Marketplace credential: ${messageOf(e)}. Check Trusted Publishing of the publisher ${PUBLISHER} (release.md §11), or ${byHand}`,
    );
  }
  const scrub = (text: string): string => text.split(credential).join('***');
  const r = invoke(
    d,
    'tfx',
    [
      'extension',
      'publish',
      '--vsix',
      path.join(d.dir, name),
      '--service-url',
      MARKETPLACE_URL,
      '--auth-type',
      'pat',
      '--token',
      credential,
      '--no-prompt',
      '--no-color',
    ],
    {
      cwd: d.dir,
      // tfx needs no OIDC request token, and its tracing could print its arguments.
      env: {
        ACTIONS_ID_TOKEN_REQUEST_URL: undefined,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: undefined,
        TFX_TRACE: undefined,
      },
      timeoutMs: TFX_TIMEOUT_MS,
    },
  );
  d.log(scrub(`${r.stdout}${r.stderr}`.trimEnd()));
  if (r.code === 0) {
    return { extension: AZURE_EXTENSION_ID, status: 'published', detail: `${v.text}: ${name}` };
  }
  const output = scrub(tail(r));
  if (r.code === 124) {
    return failed(
      `tfx timed out after ${TFX_TIMEOUT_MS / 60_000} minutes, waiting for the Marketplace's validation: the upload may have gone through. Check ${MANAGE_URL}, then rerun the workflow (it skips a listed version) or ${byHand}`,
    );
  }
  if (REFUSED.test(output)) {
    return failed(
      `the Marketplace refused the OIDC credential for tfx; publish ${name} by hand or add a PAT (release.md §11): ${upload}. tfx (exit ${r.code}): ${output}`,
    );
  }
  return failed(`tfx extension publish failed (exit ${r.code}): ${output}. ${byHand}`);
}

/**
 * Publishes what the Marketplace does not list yet, after the gate and after every file it
 * publishes verified. Returns one outcome per extension, VS Code first; throws when it refuses
 * before publishing anything.
 */
export async function releaseExtensions(v: Version, d: ExtensionsDeps): Promise<Outcome[]> {
  const problems = extensionsGateProblems(d.env, v, d.checkout);
  if (!existsSync(d.pub)) problems.push(`${d.pub} is missing (the release key, cosign.pub)`);
  if (problems.length > 0) {
    throw new Error(`release:extensions refused; nothing was run:\n  ${problems.join('\n  ')}`);
  }
  if (v.prerelease !== null) {
    const detail = `${v.text} is a pre-release: its extensions carry ${v.major}.${v.minor}.${v.patch}, the version of the release to come`;
    return [
      { extension: VSCODE_EXTENSION_ID, status: 'skipped', detail },
      { extension: AZURE_EXTENSION_ID, status: 'skipped', detail },
    ];
  }

  // 1. What the Marketplace lists already (anonymously): a rerun publishes only what is missing.
  let vscode: Outcome | undefined;
  let azure: Outcome | undefined;
  let kinds: VsixKind[] = [];
  try {
    kinds = missingKinds(await listing(VSCODE_EXTENSION_ID, d), v.text);
    if (kinds.length === 0) {
      vscode = {
        extension: VSCODE_EXTENSION_ID,
        status: 'skipped',
        detail: `the Marketplace lists ${v.text} for every target already`,
      };
    } else if (kinds.length < VSIX_KINDS.length) {
      d.log(`[extensions] ${VSCODE_EXTENSION_ID} ${v.text} is listed already for some targets`);
    }
  } catch (e) {
    vscode = { extension: VSCODE_EXTENSION_ID, status: 'failed', detail: messageOf(e) };
  }
  try {
    if ((await listing(AZURE_EXTENSION_ID, d)).some((l) => l.version === v.text)) {
      azure = {
        extension: AZURE_EXTENSION_ID,
        status: 'skipped',
        detail: `the Marketplace lists ${v.text} already`,
      };
    }
  } catch (e) {
    azure = { extension: AZURE_EXTENSION_ID, status: 'failed', detail: messageOf(e) };
  }
  if (vscode !== undefined) kinds = [];

  try {
    // 2. Every file to publish, verified before anything is published.
    const names = [
      ...kinds.map((k) => vscodeVsixName(v, k)),
      ...(azure === undefined ? [vsixName(v)] : []),
    ];
    if (names.length > 0) {
      let notVerified: string[];
      try {
        notVerified = await downloadVerified(v, names, d);
      } catch (e) {
        notVerified = [messageOf(e)];
      }
      if (notVerified.length > 0) {
        throw new Error(
          `release:extensions refused; nothing was published:\n  ${notVerified.join('\n  ')}`,
        );
      }
    }
    // 3. VS Code first; 4. the Azure DevOps extension whatever VS Code did.
    vscode ??= publishVscode(v, kinds, d);
    azure ??= await publishAzure(v, d);
    return [vscode, azure];
  } finally {
    rmSync(d.dir, { recursive: true, force: true });
  }
}

/** A GitHub workflow command's message: one line (actions/toolkit's escaping). */
const escapeCommand = (text: string): string =>
  text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');

/** The summary, and an annotation per skipped or failed extension. */
export function reportLines(outcomes: readonly Outcome[]): string[] {
  const lines = ['Marketplace:'];
  for (const o of outcomes) lines.push(`  ${o.extension}: ${o.status}: ${o.detail}`);
  for (const o of outcomes) {
    if (o.status === 'failed')
      lines.push(`::error::${escapeCommand(`${o.extension}: ${o.detail}`)}`);
    if (o.status === 'skipped') {
      lines.push(`::notice::${escapeCommand(`${o.extension}: ${o.detail}`)}`);
    }
  }
  return lines;
}

/** The repository's pinned vsce and tfx, resolved as tools/vscode/package.ts and the extension's packaging do. */
export function toolScript(tool: MarketplaceTool, root = REPO_ROOT): string {
  return tool === 'vsce'
    ? createRequire(path.join(root, 'integrations', 'vscode', 'package.json')).resolve(
        '@vscode/vsce/vsce',
      )
    : createRequire(
        path.join(root, 'integrations', 'azure-devops', 'extension', 'package.json'),
      ).resolve('tfx-cli/_build/tfx-cli.js');
}

const realTool: ToolRunner = (tool, args, o) =>
  run(process.execPath, [toolScript(tool), ...args], o);

const httpRequest: Request = async (url, init) => {
  const res = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(60_000) });
  return { status: res.status, body: await res.text() };
};

let toolboxBuilt = false;
/** cosign verify-blob in the toolbox with --network none, as release:verify runs it. */
const toolboxVerifyBlob = (pub: string, file: string, bundle: string): boolean => {
  if (!toolboxBuilt) {
    buildToolbox();
    toolboxBuilt = true;
  }
  return cosignVerifier.verifyBlob(toWork(pub), toWork(file), toWork(bundle));
};

async function main(): Promise<void> {
  const v = parseExtensionsArgs(process.argv.slice(2));
  const outcomes = await releaseExtensions(v, {
    env: process.env,
    checkout: currentVersion(),
    get: httpsGet,
    request: httpRequest,
    tool: realTool,
    verifyBlob: toolboxVerifyBlob,
    log: (line) => {
      if (line !== '') process.stdout.write(`${line}\n`);
    },
    dir: path.join(REPO_ROOT, '.tmp', 'release-extensions', v.text),
    pub: path.join(REPO_ROOT, 'cosign.pub'),
  });
  for (const line of reportLines(outcomes)) process.stdout.write(`${line}\n`);
  if (outcomes.some((o) => o.status === 'failed')) process.exitCode = 1;
}

if (process.argv[1]?.endsWith('extensions.ts')) {
  main().catch((error: unknown) => {
    process.stderr.write(`${messageOf(error)}\n`);
    process.exitCode = 1;
  });
}
