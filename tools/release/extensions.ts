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
 * release.yml, after `publish`. It publishes the release's extensions from the GitHub release with
 * no stored token: each registry's trusted publishing takes the job's GitHub OIDC token
 * (environment `marketplace`) and gives a short-lived credential for it.
 *
 * - The VS Code extension (qualor.qualor-vscode, six VSIX files) on the Visual Studio Marketplace:
 *   vsce's own OIDC publish.
 * - The same six files on Open VSX (qualor/qualor-vscode): ovsx's own trusted publishing, one
 *   file at a time, the five platform files first and the universal one last.
 * - The Azure DevOps extension (qualor.qualor, one VSIX) on the Marketplace: the Marketplace's
 *   exchange, done here, and tfx with that credential as its token, which the Marketplace takes
 *   (undocumented; a refusal says how to publish by hand).
 *
 * Every file is checked against the signed SHA256SUMS before anything is published. What a
 * registry lists already is skipped, so a rerun is safe. Each of the three is tried whatever the
 * others did, and the run fails at the end if any failed. Anywhere but that job it refuses before
 * it downloads, asks or runs anything.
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
export const OPEN_VSX_URL = 'https://open-vsx.org';
/** Where a namespace owner registers the workflows that may publish without a token. */
export const OPEN_VSX_TRUSTED_PUBLISHERS = `${OPEN_VSX_URL}/user-settings/trusted-publishers`;
/** vsce uploads six files; tfx then waits for the Marketplace's validation (up to 20 minutes). */
const VSCE_TIMEOUT_MS = 10 * 60_000;
const TFX_TIMEOUT_MS = 15 * 60_000;
/** One ovsx run uploads one file. */
const OVSX_TIMEOUT_MS = 5 * 60_000;
const ATTEMPTS = 3;
/**
 * ovsx takes the job's OIDC token itself (ACTIONS_ID_TOKEN_REQUEST_*, kept). Nothing may turn its
 * trusted publishing into a token, a user or another registry or audience of the environment's.
 */
const OVSX_ENV: Record<string, undefined> = {
  OVSX_PAT: undefined,
  OVSX_USERNAME: undefined,
  OVSX_PASSWORD: undefined,
  OVSX_REGISTRY_URL: undefined,
  OVSX_ID_TOKEN: undefined,
  OVSX_OIDC_AUDIENCE: undefined,
  OVSX_REGISTRATION_CODE: undefined,
  OVSX_TRUSTED_PUBLISHING: undefined,
};

export interface HttpResponse {
  status: number;
  body: string;
}
export type Request = (
  url: string,
  init: { method: 'GET' | 'POST'; headers: Record<string, string>; body?: string },
) => Promise<HttpResponse>;
export type PublishTool = 'vsce' | 'tfx' | 'ovsx';
/** Runs a pinned publishing tool; `env` goes over the process environment (undefined removes). */
export type ToolRunner = (
  tool: PublishTool,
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
export type Registry = 'Marketplace' | 'Open VSX';
export interface Outcome {
  registry: Registry;
  extension: string;
  status: Status;
  detail: string;
}
const outcome = (
  registry: Registry,
  extension: string,
  status: Status,
  detail: string,
): Outcome => ({
  registry,
  extension,
  status,
  detail,
});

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

/** `ask()`, tried 3 times; the last failure is thrown as `what: <its message>`. */
async function withRetries<T>(what: string, ask: () => Promise<T>, d: ExtensionsDeps): Promise<T> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await ask();
    } catch (e) {
      if (attempt >= ATTEMPTS) throw new Error(`${what}: ${messageOf(e)}`, { cause: e });
      await sleep((d.retryDelayMs ?? 5000) * attempt);
    }
  }
}

/** Anonymous: the public gallery query, tried 3 times. */
function listing(id: string, d: ExtensionsDeps): Promise<ListedVersion[]> {
  const body = JSON.stringify({
    filters: [
      { criteria: [{ filterType: FILTER_BY_NAME, value: id }], pageNumber: 1, pageSize: 1 },
    ],
    assetTypes: [],
    flags: INCLUDE_VERSIONS,
  });
  return withRetries(
    `the Marketplace listing of ${id} could not be read`,
    async () => {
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
    },
    d,
  );
}

/** Open VSX's namespace and name of the VS Code extension: qualor/qualor-vscode. */
const [OPEN_VSX_NAMESPACE, OPEN_VSX_NAME] = VSCODE_EXTENSION_ID.split('.');

/** Open VSX's API for one target of one version: 200 when it has it, 404 when not. */
export const openVsxVersionUrl = (kind: VsixKind, version: string): string =>
  `${OPEN_VSX_URL}/api/${OPEN_VSX_NAMESPACE}/${OPEN_VSX_NAME}/${kind}/${version}`;

/** Anonymous: whether Open VSX has `kind` of `version`, tried 3 times. */
function openVsxLists(kind: VsixKind, version: string, d: ExtensionsDeps): Promise<boolean> {
  const url = openVsxVersionUrl(kind, version);
  return withRetries(
    `Open VSX could not say whether it has ${kind} of ${version}`,
    async () => {
      const res = await d.request(url, { method: 'GET', headers: { Accept: 'application/json' } });
      if (res.status === 200) return true;
      if (res.status === 404) return false;
      throw new Error(`HTTP ${res.status}`);
    },
    d,
  );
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
  tool: PublishTool,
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
    const detail = `vsce publish --oidc failed (exit ${r.code}): ${tail(r)}`;
    return outcome('Marketplace', VSCODE_EXTENSION_ID, 'failed', detail);
  }
  return outcome('Marketplace', VSCODE_EXTENSION_ID, 'published', `${v.text}: ${kinds.join(', ')}`);
}

/** An answer of Open VSX that refuses the workflow's token, as ovsx prints it. */
const OPEN_VSX_REFUSED = /trusted publisher|\b40[13]\b|unauthori[sz]ed|forbidden|not authorized/i;

/** Why the Open VSX publish stopped at `kind`, what went up before it, and the way out. */
function openVsxFailure(
  r: RunResult,
  kind: VsixKind,
  done: readonly VsixKind[],
  rest: readonly VsixKind[],
): Outcome {
  const output = tail(r);
  const parts = [
    OPEN_VSX_REFUSED.test(output)
      ? `Open VSX refused the workflow's token for ${kind}: check the trusted publisher of ${OPEN_VSX_NAMESPACE}.${OPEN_VSX_NAME} on ${OPEN_VSX_TRUSTED_PUBLISHERS} (GitHub, qualor-dev/qualor, workflow release.yml, environment empty or marketplace)`
      : `ovsx publish failed for ${kind}`,
    `ovsx (exit ${r.code}): ${output}`,
  ];
  if (done.length > 0) parts.push(`published before it: ${done.join(', ')}`);
  if (rest.length > 0) parts.push(`not tried: ${rest.join(', ')}`);
  parts.push(
    'Rerun the workflow (it skips what Open VSX has), or publish by hand (release.md §11): ovsx publish <file> --target <kind> -p <token> for each platform file, then the universal file without --target',
  );
  return outcome('Open VSX', VSCODE_EXTENSION_ID, 'failed', parts.join('. '));
}

/**
 * Open VSX: ovsx exchanges the job's OIDC token itself, once per run. One file per run: the five
 * platform files first, each named with its target, and the universal file last and without one.
 * A platform file that went up as universal could not be unpublished (openvsx issue 461). ovsx
 * 1.4.0 reads a file's target from its manifest and only warns that it ignores --target for a
 * prepackaged file; the target is named anyway, for an ovsx that does take it. The first failure
 * stops the run, so the universal file never goes up before all five platform files are there.
 */
function publishOpenVsx(v: Version, kinds: readonly VsixKind[], d: ExtensionsDeps): Outcome {
  const order = [
    ...kinds.filter((k) => k !== 'universal'),
    ...kinds.filter((k) => k === 'universal'),
  ];
  const done: VsixKind[] = [];
  for (const [i, kind] of order.entries()) {
    const file = path.join(d.dir, vscodeVsixName(v, kind));
    const target = kind === 'universal' ? [] : ['--target', kind];
    d.log(`[extensions] Open VSX ${VSCODE_EXTENSION_ID}: publishing ${kind}`);
    // --trusted-publishing fails without an OIDC token instead of asking for a token; and
    // --skip-duplicate: a file another run published meanwhile is not an error.
    const r = invoke(
      d,
      'ovsx',
      ['publish', file, ...target, '--trusted-publishing', '--skip-duplicate'],
      { cwd: d.dir, env: OVSX_ENV, timeoutMs: OVSX_TIMEOUT_MS },
    );
    d.log(`${r.stdout}${r.stderr}`.trimEnd());
    if (r.code !== 0) return openVsxFailure(r, kind, done, order.slice(i + 1));
    done.push(kind);
  }
  return outcome('Open VSX', VSCODE_EXTENSION_ID, 'published', `${v.text}: ${done.join(', ')}`);
}

/** The `field` of a JSON answer, a non-empty string; anything else throws naming `what`. */
function jsonField(res: HttpResponse, field: string, what: string): string {
  if (res.status < 200 || res.status >= 300) {
    const body = res.body.trim().slice(0, 500);
    const detail = body === '' ? '' : `: ${body}`;
    throw new Error(`${what} failed with HTTP ${res.status}${detail}`);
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
  const failed = (detail: string): Outcome =>
    outcome('Marketplace', AZURE_EXTENSION_ID, 'failed', detail);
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
    return outcome('Marketplace', AZURE_EXTENSION_ID, 'published', `${v.text}: ${name}`);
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

/** What one registry still needs: the files to publish, or its outcome when there are none. */
interface Plan<T> {
  todo: T[];
  done?: Outcome;
}

/** The Marketplace's VS Code targets of `v` still missing (anonymous gallery query). */
async function marketplaceVscodePlan(v: Version, d: ExtensionsDeps): Promise<Plan<VsixKind>> {
  try {
    const todo = missingKinds(await listing(VSCODE_EXTENSION_ID, d), v.text);
    if (todo.length > 0) return { todo };
    const detail = `the Marketplace lists ${v.text} for every target already`;
    return { todo, done: outcome('Marketplace', VSCODE_EXTENSION_ID, 'skipped', detail) };
  } catch (e) {
    return { todo: [], done: outcome('Marketplace', VSCODE_EXTENSION_ID, 'failed', messageOf(e)) };
  }
}

/** Open VSX's VS Code targets of `v` still missing (one anonymous API call per target). */
async function openVsxPlan(v: Version, d: ExtensionsDeps): Promise<Plan<VsixKind>> {
  try {
    const todo: VsixKind[] = [];
    for (const kind of VSIX_KINDS) {
      if (!(await openVsxLists(kind, v.text, d))) todo.push(kind);
    }
    if (todo.length > 0) return { todo };
    const detail = `Open VSX has ${v.text} for every target already`;
    return { todo, done: outcome('Open VSX', VSCODE_EXTENSION_ID, 'skipped', detail) };
  } catch (e) {
    return { todo: [], done: outcome('Open VSX', VSCODE_EXTENSION_ID, 'failed', messageOf(e)) };
  }
}

/** The Azure DevOps extension's VSIX, unless the Marketplace lists `v` already. */
async function azurePlan(v: Version, d: ExtensionsDeps): Promise<Plan<string>> {
  try {
    if (!(await listing(AZURE_EXTENSION_ID, d)).some((l) => l.version === v.text)) {
      return { todo: [vsixName(v)] };
    }
    const detail = `the Marketplace lists ${v.text} already`;
    return { todo: [], done: outcome('Marketplace', AZURE_EXTENSION_ID, 'skipped', detail) };
  } catch (e) {
    return { todo: [], done: outcome('Marketplace', AZURE_EXTENSION_ID, 'failed', messageOf(e)) };
  }
}

/** Downloads and verifies `names`; throws, naming every problem, unless all of them verify. */
async function verifiedOrRefused(v: Version, names: readonly string[], d: ExtensionsDeps) {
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

/**
 * Publishes what the registries do not have yet, after the gate and after every file it publishes
 * verified. Returns one outcome per registry and extension: the Marketplace's VS Code extension,
 * Open VSX's, then the Marketplace's Azure DevOps extension. Throws when it refuses before
 * publishing anything.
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
      outcome('Marketplace', VSCODE_EXTENSION_ID, 'skipped', detail),
      outcome('Open VSX', VSCODE_EXTENSION_ID, 'skipped', detail),
      outcome('Marketplace', AZURE_EXTENSION_ID, 'skipped', detail),
    ];
  }

  // 1. What each registry has already (anonymously): a rerun publishes only what is missing.
  const marketplace = await marketplaceVscodePlan(v, d);
  const openVsx = await openVsxPlan(v, d);
  const azure = await azurePlan(v, d);
  try {
    // 2. Every file to publish, downloaded once and verified before anything is published.
    const kinds = VSIX_KINDS.filter(
      (k) => marketplace.todo.includes(k) || openVsx.todo.includes(k),
    );
    const names = [...kinds.map((k) => vscodeVsixName(v, k)), ...azure.todo];
    if (names.length > 0) await verifiedOrRefused(v, names, d);
    // 3. The VS Code extension on the Marketplace, 4. on Open VSX, 5. the Azure DevOps extension:
    // each whatever the others did.
    const results = [marketplace.done ?? publishVscode(v, marketplace.todo, d)];
    results.push(openVsx.done ?? publishOpenVsx(v, openVsx.todo, d));
    results.push(azure.done ?? (await publishAzure(v, d)));
    return results;
  } finally {
    rmSync(d.dir, { recursive: true, force: true });
  }
}

/** A GitHub workflow command's message: one line (actions/toolkit's escaping). */
const escapeCommand = (text: string): string =>
  text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');

/** The summary, and an annotation per skipped or failed extension. */
export function reportLines(outcomes: readonly Outcome[]): string[] {
  const lines = ['Extensions:'];
  for (const o of outcomes) lines.push(`  ${o.registry} ${o.extension}: ${o.status}: ${o.detail}`);
  for (const o of outcomes) {
    const said = escapeCommand(`${o.registry} ${o.extension}: ${o.detail}`);
    if (o.status === 'failed') lines.push(`::error::${said}`);
    if (o.status === 'skipped') lines.push(`::notice::${said}`);
  }
  return lines;
}

/**
 * The repository's pinned vsce, ovsx and tfx, resolved from the packages that pin them, as
 * tools/vscode/package.ts and the extension's packaging do; never a download (npx).
 */
export function toolScript(tool: PublishTool, root = REPO_ROOT): string {
  const pinnedIn = (pkg: string[]): NodeJS.Require =>
    createRequire(path.join(root, ...pkg, 'package.json'));
  if (tool === 'vsce') return pinnedIn(['integrations', 'vscode']).resolve('@vscode/vsce/vsce');
  if (tool === 'ovsx') return pinnedIn(['integrations', 'vscode']).resolve('ovsx/bin/ovsx');
  return pinnedIn(['integrations', 'azure-devops', 'extension']).resolve(
    'tfx-cli/_build/tfx-cli.js',
  );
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
