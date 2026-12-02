import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { RunResult } from '../deploy/stack';
import {
  VSCODE_EXTENSION_ID,
  VSIX_KINDS,
  VSIX_TARGETS,
  vscodeVsixName,
  type VsixKind,
} from '../vscode/targets';
import { SUMS, SUMS_BUNDLE } from './checksums';
import {
  assetUrl,
  AZURE_EXTENSION_ID,
  EXTENSIONS_USAGE,
  extensionsGateProblems,
  GALLERY_QUERY_URL,
  hashProblems,
  MANAGE_URL,
  MARKETPLACE_URL,
  missingKinds,
  OIDC_AUDIENCE,
  OPEN_VSX_TRUSTED_PUBLISHERS,
  OPEN_VSX_URL,
  openVsxVersionUrl,
  parseExtensionsArgs,
  parseListing,
  releaseExtensions,
  reportLines,
  TOKEN_EXCHANGE_URL,
  toolScript,
  type ExtensionsDeps,
  type HttpResponse,
  type Outcome,
  type PublishTool,
} from './extensions';
import { parseVersion, type Version } from './version';
import { vsixName } from './vsix';

const v = parseVersion('0.9.3');
const JWT = 'eyJ.not-a-real-github-oidc-token';
const CREDENTIAL = 'not-a-real-marketplace-credential';
const REQUEST_URL = 'https://pipelines.actions.example/idtoken?api-version=2.0';
const REQUEST_TOKEN = 'not-a-real-request-token';
const gated = (version: Version): Record<string, string> => ({
  CI: 'true',
  GITHUB_ACTIONS: 'true',
  GITHUB_EVENT_NAME: 'workflow_dispatch',
  GITHUB_REPOSITORY: 'qualor-dev/qualor',
  GITHUB_REF_TYPE: 'tag',
  GITHUB_REF_NAME: `v${version.text}`,
  ACTIONS_ID_TOKEN_REQUEST_URL: REQUEST_URL,
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: REQUEST_TOKEN,
});
const sha = (b: Buffer): string => createHash('sha256').update(b).digest('hex');
const ok = (stdout = ''): RunResult => ({ code: 0, stdout, stderr: '' });
/** The three outcomes, in the order of the summary. */
const MARKETPLACE_VSCODE = `Marketplace ${VSCODE_EXTENSION_ID}`;
const OPEN_VSX_VSCODE = `Open VSX ${VSCODE_EXTENSION_ID}`;
const MARKETPLACE_AZURE = `Marketplace ${AZURE_EXTENSION_ID}`;

/** The release assets of `version` the job downloads, plus one it never needs. */
function releaseAssets(version: Version): Map<string, Buffer> {
  const files = new Map<string, Buffer>();
  for (const k of VSIX_KINDS) files.set(vscodeVsixName(version, k), Buffer.from(`vsix ${k}`));
  files.set(vsixName(version), Buffer.from('the Azure DevOps extension'));
  files.set(`qualor-${version.text}-linux-x64`, Buffer.from('a CLI binary'));
  return files;
}
const sumsOf = (files: Map<string, Buffer>): string =>
  [...files].map(([name, data]) => `${sha(data)}  ${name}\n`).join('');

/** A version as the Marketplace lists it: no targetPlatform for the universal one. */
const listed = (version: string, kinds: readonly VsixKind[]): Record<string, string>[] =>
  kinds.map((k): Record<string, string> =>
    k === 'universal' ? { version } : { version, targetPlatform: k },
  );

interface ToolCall {
  tool: PublishTool;
  args: string[];
  cwd: string;
  env: Record<string, string | undefined>;
  /** The download directory when the tool ran, and whether any file in it held the credential. */
  files: string[];
  credentialInAFile: boolean;
}
interface Options {
  version?: Version;
  env?: Record<string, string | undefined>;
  /** The Marketplace's versions by extension; 'error' answers HTTP 500. */
  listing?: Record<string, Record<string, string>[] | 'error'>;
  /** The kinds of the harness's version Open VSX has; 'error' answers HTTP 503. */
  openVsx?: readonly VsixKind[] | 'error';
  assets?: Map<string, Buffer>;
  sums?: string;
  signatureOk?: boolean;
  exchange?: HttpResponse;
  tool?: (tool: PublishTool, args: string[]) => RunResult;
}

let root = '';
beforeEach(() => {
  root = mkdtempSync(path.join(tmpdir(), 'qualor-extensions-'));
  writeFileSync(path.join(root, 'cosign.pub'), 'not a real public key\n');
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

/** The Marketplace's answer to a gallery query for the id in `body`. */
function galleryAnswer(body: string, o: Options): HttpResponse {
  const id =
    (JSON.parse(body) as { filters: { criteria: { value: string }[] }[] }).filters[0]?.criteria[0]
      ?.value ?? '';
  const versions = o.listing?.[id];
  if (versions === 'error') return { status: 500, body: 'oops' };
  const extensions =
    versions === undefined
      ? []
      : [{ publisher: { publisherName: 'qualor' }, extensionName: id.split('.')[1], versions }];
  return { status: 200, body: JSON.stringify({ results: [{ extensions }] }) };
}

/** Open VSX's answer for one target and version of qualor/qualor-vscode. */
function openVsxAnswer(url: string, version: Version, o: Options): HttpResponse {
  if (o.openVsx === 'error') return { status: 503, body: 'unavailable' };
  const has = (o.openVsx ?? []).some((k) => url === openVsxVersionUrl(k, version.text));
  return has
    ? { status: 200, body: '{"version":"x"}' }
    : { status: 404, body: '{"error":"Extension not found"}' };
}

function harness(o: Options = {}) {
  const version = o.version ?? v;
  const assets = o.assets ?? releaseAssets(version);
  const sums = o.sums ?? sumsOf(assets);
  const dir = path.join(root, '.tmp', 'release-extensions', version.text);
  const events: string[] = [];
  const logs: string[] = [];
  const gets: string[] = [];
  const requests: {
    url: string;
    method: string;
    headers: Record<string, string>;
    body?: string;
  }[] = [];
  const calls: ToolCall[] = [];
  const verified: string[][] = [];
  const prefix = assetUrl(version, '');
  const downloads = new Map([
    ...assets,
    [SUMS, Buffer.from(sums)],
    [SUMS_BUNDLE, Buffer.from('b')],
  ]);
  const deps: ExtensionsDeps = {
    env: o.env ?? gated(version),
    checkout: version,
    get: (url) => {
      gets.push(url);
      const data = downloads.get(url.slice(prefix.length));
      return data === undefined
        ? Promise.reject(new Error(`${url}: HTTP 404`))
        : Promise.resolve(data);
    },
    request: (url, init) => {
      requests.push({ url, ...init });
      events.push(`request ${url}`);
      if (url === GALLERY_QUERY_URL) return Promise.resolve(galleryAnswer(init.body ?? '', o));
      if (url.startsWith(`${OPEN_VSX_URL}/api/`)) {
        return Promise.resolve(openVsxAnswer(url, version, o));
      }
      if (url.startsWith('https://pipelines.actions.example/')) {
        return Promise.resolve({ status: 200, body: JSON.stringify({ value: JWT }) });
      }
      if (url === TOKEN_EXCHANGE_URL) {
        return Promise.resolve(
          o.exchange ?? { status: 200, body: JSON.stringify({ credential: CREDENTIAL }) },
        );
      }
      return Promise.reject(new Error(`unexpected request ${url}`));
    },
    tool: (tool, args, opts) => {
      events.push(`tool ${tool}`);
      const files = readdirSync(dir).sort((a, b) => (a < b ? -1 : 1));
      calls.push({
        tool,
        args,
        cwd: opts.cwd,
        env: opts.env,
        files,
        credentialInAFile: files.some((f) =>
          readFileSync(path.join(dir, f), 'utf8').includes(CREDENTIAL),
        ),
      });
      return o.tool?.(tool, args) ?? ok(`${tool} done`);
    },
    verifyBlob: (pub, file, bundle) => {
      events.push('verify');
      verified.push([pub, file, bundle]);
      return o.signatureOk ?? true;
    },
    log: (line) => {
      logs.push(line);
      events.push(`log ${line}`);
    },
    dir,
    pub: path.join(root, 'cosign.pub'),
    retryDelayMs: 0,
  };
  return { deps, dir, version, events, logs, gets, requests, calls, verified };
}

const vscodeFiles = (dir: string, kinds: readonly VsixKind[]): string[] =>
  kinds.map((k) => path.join(dir, vscodeVsixName(v, k)));
/** ovsx's arguments for one file: its target named, but never the universal one's. */
const ovsxArgs = (dir: string, kind: VsixKind): string[] => [
  'publish',
  path.join(dir, vscodeVsixName(v, kind)),
  ...(kind === 'universal' ? [] : ['--target', kind]),
  '--trusted-publishing',
  '--skip-duplicate',
];
const statusOf = (outcomes: Outcome[]): string[] =>
  outcomes.map((o) => `${o.registry} ${o.extension}: ${o.status}`);
const toolsRun = (calls: ToolCall[]): string[] => calls.map((c) => c.tool);
const SIX_OVSX = VSIX_KINDS.map((): PublishTool => 'ovsx');

describe('pnpm release:extensions --version <x.y.z>', () => {
  it('takes exactly --version and a SemVer version', () => {
    expect(parseExtensionsArgs(['--version', '0.9.3']).text).toBe('0.9.3');
    expect(parseExtensionsArgs(['--', '--version', '0.9.3']).text).toBe('0.9.3');
    for (const argv of [[], ['0.9.3'], ['--version'], ['--version', '0.9.3', '--x']]) {
      expect(() => parseExtensionsArgs(argv), argv.join(' ')).toThrow(EXTENSIONS_USAGE);
    }
    expect(() => parseExtensionsArgs(['--version', 'v0.9.3'])).toThrow(/not a SemVer/);
  });
});

describe('the gate', () => {
  it("admits only release.yml's extensions job on the tag of the version", () => {
    expect(extensionsGateProblems(gated(v), v, v)).toEqual([]);
    const problems = extensionsGateProblems(
      { ...gated(v), GITHUB_REF_NAME: 'main', GITHUB_EVENT_NAME: 'push', GITHUB_REPOSITORY: 'a/b' },
      v,
      parseVersion('0.9.2'),
    );
    expect(problems).toEqual([
      'GITHUB_EVENT_NAME must be "workflow_dispatch"',
      'GITHUB_REPOSITORY must be "qualor-dev/qualor"',
      'GITHUB_REF_NAME must be "v0.9.3"',
      'the checkout is at 0.9.2, not 0.9.3: run on the tag v0.9.3',
    ]);
    const noToken = extensionsGateProblems(
      { ...gated(v), ACTIONS_ID_TOKEN_REQUEST_TOKEN: undefined },
      v,
      v,
    );
    expect(noToken).toEqual([expect.stringContaining('id-token: write')]);
    expect(extensionsGateProblems({}, v, v)).toHaveLength(7);
  });

  it('refuses outside the job before it asks, downloads or runs anything', async () => {
    const h = harness({ env: { ...gated(v), CI: undefined } });
    await expect(releaseExtensions(v, h.deps)).rejects.toThrow(
      /release:extensions refused; nothing was run:\n {2}CI must be "true"/,
    );
    expect([h.requests, h.gets, h.calls, h.verified]).toEqual([[], [], [], []]);
  });

  it('refuses without the release key', async () => {
    const h = harness();
    rmSync(h.deps.pub);
    await expect(releaseExtensions(v, h.deps)).rejects.toThrow(/cosign\.pub/);
    expect(h.requests).toEqual([]);
  });
});

describe('publishing', () => {
  it('verifies everything first, then publishes with vsce --oidc, ovsx --trusted-publishing and tfx', async () => {
    const h = harness();
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes).toEqual([
      {
        registry: 'Marketplace',
        extension: VSCODE_EXTENSION_ID,
        status: 'published',
        detail: `0.9.3: ${VSIX_KINDS.join(', ')}`,
      },
      {
        registry: 'Open VSX',
        extension: VSCODE_EXTENSION_ID,
        status: 'published',
        detail: `0.9.3: ${VSIX_KINDS.join(', ')}`,
      },
      {
        registry: 'Marketplace',
        extension: AZURE_EXTENSION_ID,
        status: 'published',
        detail: '0.9.3: qualor.qualor-0.9.3.vsix',
      },
    ]);
    // The files of the GitHub release, each once, and only those it publishes.
    expect(h.gets).toEqual(
      [SUMS, SUMS_BUNDLE, ...VSIX_KINDS.map((k) => vscodeVsixName(v, k)), vsixName(v)].map((n) =>
        assetUrl(v, n),
      ),
    );
    expect(h.gets[0]).toBe(
      'https://github.com/qualor-dev/qualor/releases/download/v0.9.3/SHA256SUMS',
    );
    expect(h.verified).toEqual([
      [h.deps.pub, path.join(h.dir, SUMS), path.join(h.dir, SUMS_BUNDLE)],
    ]);
    expect(toolsRun(h.calls)).toEqual(['vsce', ...SIX_OVSX, 'tfx']);
    // The Marketplace: the pinned vsce's own OIDC publish of the six files, never with a PAT.
    const vsce = h.calls[0];
    expect(vsce?.args).toEqual([
      'publish',
      '--oidc',
      '--skip-duplicate',
      '--packagePath',
      ...vscodeFiles(h.dir, VSIX_KINDS),
    ]);
    expect(vsce?.env).toEqual({ VSCE_PAT: undefined });
    expect(vsce?.cwd).toBe(h.dir);
    // Open VSX: one ovsx run per file, the five platform files with their targets, the universal
    // file last and without one; trusted publishing only, with the OIDC request variables kept.
    const ovsx = h.calls.filter((c) => c.tool === 'ovsx');
    expect(ovsx.map((c) => c.args)).toEqual(VSIX_KINDS.map((k) => ovsxArgs(h.dir, k)));
    expect(ovsx.at(-1)?.args).not.toContain('--target');
    for (const c of ovsx) {
      expect(c.cwd).toBe(h.dir);
      expect(c.env).toEqual({
        OVSX_PAT: undefined,
        OVSX_USERNAME: undefined,
        OVSX_PASSWORD: undefined,
        OVSX_REGISTRY_URL: undefined,
        OVSX_ID_TOKEN: undefined,
        OVSX_OIDC_AUDIENCE: undefined,
        OVSX_REGISTRATION_CODE: undefined,
        OVSX_TRUSTED_PUBLISHING: undefined,
      });
      expect(c.args.join(' ')).not.toMatch(/--pat|-p |--oidcAudience|--idToken|--registryUrl/);
    }
    // Azure DevOps: tfx with the credential of the exchange, the Marketplace named, no prompt.
    const tfx = h.calls.at(-1);
    expect(tfx?.args).toEqual([
      'extension',
      'publish',
      '--vsix',
      path.join(h.dir, 'qualor.qualor-0.9.3.vsix'),
      '--service-url',
      MARKETPLACE_URL,
      '--auth-type',
      'pat',
      '--token',
      CREDENTIAL,
      '--no-prompt',
      '--no-color',
    ]);
    expect(tfx?.env).toEqual({
      ACTIONS_ID_TOKEN_REQUEST_URL: undefined,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: undefined,
      TFX_TRACE: undefined,
    });
    // The verification before any tool; the Marketplace, Open VSX, then Azure DevOps; the masks
    // before tfx.
    const at = (e: string): number => h.events.indexOf(e);
    expect(at('verify')).toBeLessThan(at('tool vsce'));
    expect(at('tool vsce')).toBeLessThan(at('tool ovsx'));
    expect(h.events.lastIndexOf('tool ovsx')).toBeLessThan(at(`request ${TOKEN_EXCHANGE_URL}`));
    expect(at(`request ${TOKEN_EXCHANGE_URL}`)).toBeLessThan(at(`log ::add-mask::${CREDENTIAL}`));
    expect(at(`log ::add-mask::${JWT}`)).toBeLessThan(at(`request ${TOKEN_EXCHANGE_URL}`));
    expect(at(`log ::add-mask::${CREDENTIAL}`)).toBe(at(`request ${TOKEN_EXCHANGE_URL}`) + 1);
    expect(at(`log ::add-mask::${CREDENTIAL}`)).toBeLessThan(at('tool tfx'));
    // The credential: masked, an argument of tfx only, never in a file, a log line or the summary.
    expect(tfx?.credentialInAFile).toBe(false);
    expect(h.logs.filter((l) => l.includes(CREDENTIAL))).toEqual([`::add-mask::${CREDENTIAL}`]);
    expect(JSON.stringify(outcomes)).not.toContain(CREDENTIAL);
    // The downloads are gone.
    expect(existsSync(h.dir)).toBe(false);
  });

  it('exchanges a GitHub OIDC token for the Marketplace audience, as vsce does', async () => {
    const h = harness();
    await releaseExtensions(v, h.deps);
    const oidc = h.requests.filter((r) => r.url.startsWith('https://pipelines.actions.example/'));
    expect(oidc).toHaveLength(1);
    const url = new URL(oidc[0]?.url ?? '');
    expect(url.searchParams.get('audience')).toBe(OIDC_AUDIENCE);
    expect(url.searchParams.get('api-version')).toBe('2.0');
    expect(oidc[0]?.method).toBe('GET');
    expect(oidc[0]?.headers['Authorization']).toBe(`Bearer ${REQUEST_TOKEN}`);
    const exchanges = h.requests.filter((r) => r.url === TOKEN_EXCHANGE_URL);
    expect(exchanges).toEqual([
      {
        url: 'https://marketplace.visualstudio.com/_apis/gallery/token?api-version=7.2-preview.1',
        method: 'POST',
        headers: {
          Accept: 'application/json',
          Authorization: `FederatedToken ${JWT}`,
          'Content-Type': 'application/json',
        },
        body: '{"publisherName":"qualor"}',
      },
    ]);
    // The gallery queries and Open VSX's API calls are anonymous.
    const listings = h.requests.filter(
      (x) => x.url === GALLERY_QUERY_URL || x.url.startsWith(OPEN_VSX_URL),
    );
    expect(listings).toHaveLength(2 + VSIX_KINDS.length);
    for (const r of listings) expect(r.headers).not.toHaveProperty('Authorization');
  });

  it('asks Open VSX for each target of the version', async () => {
    expect(openVsxVersionUrl('linux-x64', '0.9.3')).toBe(
      'https://open-vsx.org/api/qualor/qualor-vscode/linux-x64/0.9.3',
    );
    expect(openVsxVersionUrl('universal', '0.9.3')).toBe(
      'https://open-vsx.org/api/qualor/qualor-vscode/universal/0.9.3',
    );
    const h = harness();
    await releaseExtensions(v, h.deps);
    const asked = h.requests.filter((r) => r.url.startsWith(OPEN_VSX_URL));
    expect(asked.map((r) => r.url)).toEqual(VSIX_KINDS.map((k) => openVsxVersionUrl(k, '0.9.3')));
    for (const r of asked) expect(r.method).toBe('GET');
  });

  it('skips what every registry has already, so a rerun publishes nothing', async () => {
    const h = harness({
      listing: {
        [VSCODE_EXTENSION_ID]: [...listed('0.9.2', VSIX_KINDS), ...listed('0.9.3', VSIX_KINDS)],
        [AZURE_EXTENSION_ID]: [{ version: '0.9.3' }, { version: '0.9.2' }],
      },
      openVsx: VSIX_KINDS,
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes).toEqual([
      {
        registry: 'Marketplace',
        extension: VSCODE_EXTENSION_ID,
        status: 'skipped',
        detail: 'the Marketplace lists 0.9.3 for every target already',
      },
      {
        registry: 'Open VSX',
        extension: VSCODE_EXTENSION_ID,
        status: 'skipped',
        detail: 'Open VSX has 0.9.3 for every target already',
      },
      {
        registry: 'Marketplace',
        extension: AZURE_EXTENSION_ID,
        status: 'skipped',
        detail: 'the Marketplace lists 0.9.3 already',
      },
    ]);
    expect([h.gets, h.calls, h.verified]).toEqual([[], [], []]);
    expect(h.requests.map((r) => r.url)).toEqual([
      GALLERY_QUERY_URL,
      ...VSIX_KINDS.map((k) => openVsxVersionUrl(k, '0.9.3')),
      GALLERY_QUERY_URL,
    ]);
  });

  it('publishes only the VS Code targets the Marketplace does not list yet', async () => {
    const h = harness({
      listing: {
        [VSCODE_EXTENSION_ID]: [
          ...listed('0.9.2', VSIX_KINDS),
          ...listed('0.9.3', ['win32-x64', 'universal']),
        ],
        [AZURE_EXTENSION_ID]: [{ version: '0.9.3' }],
      },
      openVsx: VSIX_KINDS,
    });
    const outcomes = await releaseExtensions(v, h.deps);
    const missing: VsixKind[] = ['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64'];
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: published`,
      `${OPEN_VSX_VSCODE}: skipped`,
      `${MARKETPLACE_AZURE}: skipped`,
    ]);
    expect(outcomes[0]?.detail).toBe(`0.9.3: ${missing.join(', ')}`);
    expect(h.gets).toEqual(
      [SUMS, SUMS_BUNDLE, ...missing.map((k) => vscodeVsixName(v, k))].map((n) => assetUrl(v, n)),
    );
    expect(h.calls.map((c) => c.args)).toEqual([
      ['publish', '--oidc', '--skip-duplicate', '--packagePath', ...vscodeFiles(h.dir, missing)],
    ]);
    // No exchange when the Azure DevOps extension is skipped.
    expect(h.requests.filter((r) => r.url === TOKEN_EXCHANGE_URL)).toEqual([]);
  });

  it('publishes only the files Open VSX does not have yet, the universal one last', async () => {
    const h = harness({
      listing: {
        [VSCODE_EXTENSION_ID]: listed('0.9.3', VSIX_KINDS),
        [AZURE_EXTENSION_ID]: [{ version: '0.9.3' }],
      },
      openVsx: ['win32-x64', 'darwin-arm64', 'darwin-x64', 'linux-arm64'],
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: skipped`,
      `${OPEN_VSX_VSCODE}: published`,
      `${MARKETPLACE_AZURE}: skipped`,
    ]);
    expect(outcomes[1]?.detail).toBe('0.9.3: linux-x64, universal');
    expect(h.gets).toEqual(
      [SUMS, SUMS_BUNDLE, vscodeVsixName(v, 'linux-x64'), vscodeVsixName(v, 'universal')].map((n) =>
        assetUrl(v, n),
      ),
    );
    expect(h.calls.map((c) => c.args)).toEqual([
      ovsxArgs(h.dir, 'linux-x64'),
      ovsxArgs(h.dir, 'universal'),
    ]);
  });

  it('downloads a file both registries need once', async () => {
    const h = harness({
      listing: {
        [VSCODE_EXTENSION_ID]: listed('0.9.3', ['win32-x64', 'darwin-arm64', 'universal']),
        [AZURE_EXTENSION_ID]: [{ version: '0.9.3' }],
      },
      openVsx: ['win32-x64', 'darwin-x64', 'linux-x64', 'universal'],
    });
    await releaseExtensions(v, h.deps);
    const files: VsixKind[] = ['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64'];
    expect(h.gets).toEqual(
      [SUMS, SUMS_BUNDLE, ...files.map((k) => vscodeVsixName(v, k))].map((n) => assetUrl(v, n)),
    );
    expect(h.calls.map((c) => c.args)).toEqual([
      [
        'publish',
        '--oidc',
        '--skip-duplicate',
        '--packagePath',
        ...vscodeFiles(h.dir, ['darwin-x64', 'linux-x64', 'linux-arm64']),
      ],
      ovsxArgs(h.dir, 'darwin-arm64'),
      ovsxArgs(h.dir, 'linux-arm64'),
    ]);
  });

  it('stops Open VSX at a refused file, before the universal one, and says how to go on', async () => {
    const h = harness({
      tool: (tool, args) =>
        tool === 'ovsx' && args.includes('linux-x64')
          ? {
              code: 1,
              stdout: '',
              stderr: `Error: Forbidden\nCheck the trusted publishers registered for 'qualor.qualor-vscode' at ${OPEN_VSX_TRUSTED_PUBLISHERS}.`,
            }
          : ok(),
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: published`,
      `${OPEN_VSX_VSCODE}: failed`,
      `${MARKETPLACE_AZURE}: published`,
    ]);
    const detail = outcomes[1]?.detail ?? '';
    expect(detail).toContain(
      "Open VSX refused the workflow's token for linux-x64: check the trusted publisher of qualor.qualor-vscode on https://open-vsx.org/user-settings/trusted-publishers",
    );
    expect(detail).toContain('published before it: win32-x64, darwin-arm64, darwin-x64');
    expect(detail).toContain('not tried: linux-arm64, universal');
    expect(detail).toContain(
      'ovsx publish <file> --target <kind> -p <token> for each platform file, then the universal file without --target',
    );
    // The universal file never went up; Azure DevOps was still published.
    expect(h.calls.map((c) => c.args)).toEqual([
      expect.arrayContaining(['--oidc']),
      ...(['win32-x64', 'darwin-arm64', 'darwin-x64', 'linux-x64'] as const).map((k) =>
        ovsxArgs(h.dir, k),
      ),
      expect.arrayContaining(['--vsix']),
    ]);
    expect(reportLines(outcomes).filter((l) => l.startsWith('::error::'))).toEqual([
      expect.stringMatching(/^::error::Open VSX qualor\.qualor-vscode: Open VSX refused/),
    ]);
  });

  it('reports any other ovsx failure with the file it stopped at', async () => {
    const h = harness({
      tool: (tool) =>
        tool === 'ovsx'
          ? { code: 1, stdout: '', stderr: 'The extension package exceeds the size limit' }
          : ok(),
    });
    const outcomes = await releaseExtensions(v, h.deps);
    const detail = outcomes[1]?.detail ?? '';
    expect(detail).toMatch(
      /^ovsx publish failed for win32-x64\. ovsx \(exit 1\): The extension package exceeds the size limit\. not tried: darwin-arm64, darwin-x64, linux-x64, linux-arm64, universal\. Rerun the workflow/,
    );
    expect(toolsRun(h.calls)).toEqual(['vsce', 'ovsx', 'tfx']);
  });

  it('fails Open VSX alone when its API cannot say what it has', async () => {
    const h = harness({ openVsx: 'error' });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes[1]).toEqual({
      registry: 'Open VSX',
      extension: VSCODE_EXTENSION_ID,
      status: 'failed',
      detail: 'Open VSX could not say whether it has win32-x64 of 0.9.3: HTTP 503',
    });
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: published`,
      `${OPEN_VSX_VSCODE}: failed`,
      `${MARKETPLACE_AZURE}: published`,
    ]);
    expect(h.requests.filter((r) => r.url.startsWith(OPEN_VSX_URL))).toHaveLength(3);
    expect(toolsRun(h.calls)).toEqual(['vsce', 'tfx']);
  });

  it('publishes nothing when SHA256SUMS does not verify with cosign.pub', async () => {
    const h = harness({ signatureOk: false });
    await expect(releaseExtensions(v, h.deps)).rejects.toThrow(
      /nothing was published:\n {2}SHA256SUMS: the signature does not verify with cosign\.pub/,
    );
    expect(h.calls).toEqual([]);
    expect(
      h.requests.filter((r) => r.url !== GALLERY_QUERY_URL && !r.url.startsWith(OPEN_VSX_URL)),
    ).toEqual([]);
    expect(existsSync(h.dir)).toBe(false);
  });

  it('publishes nothing when a file is not the one SHA256SUMS lists, or is not listed', async () => {
    const assets = releaseAssets(v);
    const sums = sumsOf(assets);
    assets.set(vscodeVsixName(v, 'linux-arm64'), Buffer.from('other bytes'));
    const h = harness({ assets, sums });
    await expect(releaseExtensions(v, h.deps)).rejects.toThrow(
      'qualor-vscode-0.9.3-linux-arm64.vsix: the SHA-256 does not match SHA256SUMS',
    );
    expect(h.calls).toEqual([]);

    const unlisted = releaseAssets(v);
    const partial = sumsOf(new Map([...unlisted].filter(([n]) => n !== vsixName(v))));
    const h2 = harness({ assets: unlisted, sums: partial });
    await expect(releaseExtensions(v, h2.deps)).rejects.toThrow(
      'qualor.qualor-0.9.3.vsix: not listed in SHA256SUMS',
    );
    expect(h2.calls).toEqual([]);
  });

  it('publishes nothing when a file cannot be downloaded, after three tries', async () => {
    const assets = releaseAssets(v);
    assets.delete(vscodeVsixName(v, 'darwin-x64'));
    const h = harness({ assets });
    await expect(releaseExtensions(v, h.deps)).rejects.toThrow(
      /nothing was published:\n {2}.*qualor-vscode-0\.9\.3-darwin-x64\.vsix: HTTP 404/,
    );
    const url = assetUrl(v, vscodeVsixName(v, 'darwin-x64'));
    expect(h.gets.filter((g) => g === url)).toHaveLength(3);
    expect([h.calls, h.verified]).toEqual([[], []]);
  });

  it('still publishes to Open VSX and the Azure DevOps extension when vsce fails', async () => {
    const h = harness({
      tool: (tool) =>
        tool === 'vsce' ? { code: 1, stdout: '', stderr: 'ERROR  Unauthorized' } : ok(),
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: failed`,
      `${OPEN_VSX_VSCODE}: published`,
      `${MARKETPLACE_AZURE}: published`,
    ]);
    expect(outcomes[0]?.detail).toBe('vsce publish --oidc failed (exit 1): ERROR  Unauthorized');
    expect(toolsRun(h.calls)).toEqual(['vsce', ...SIX_OVSX, 'tfx']);
    expect(reportLines(outcomes)).toContain(
      `::error::${MARKETPLACE_VSCODE}: vsce publish --oidc failed (exit 1): ERROR  Unauthorized`,
    );
  });

  it('says how to publish by hand when the Marketplace refuses the OIDC credential for tfx', async () => {
    const h = harness({
      tool: (tool) =>
        tool === 'tfx'
          ? {
              code: 1,
              stdout: 'Checking if this extension is already published',
              stderr: `error: Received response 401 (Not Authorized) for token ${CREDENTIAL}`,
            }
          : ok(),
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: published`,
      `${OPEN_VSX_VSCODE}: published`,
      `${MARKETPLACE_AZURE}: failed`,
    ]);
    const detail = outcomes[2]?.detail ?? '';
    expect(detail).toContain(
      'the Marketplace refused the OIDC credential for tfx; publish qualor.qualor-0.9.3.vsix by hand or add a PAT',
    );
    expect(detail).toContain(
      'upload qualor.qualor-0.9.3.vsix from the GitHub release on https://marketplace.visualstudio.com/manage/publishers/qualor',
    );
    expect(detail).toContain('401 (Not Authorized) for token ***');
    // The credential stays out of the summary and every log line but its mask.
    expect(JSON.stringify(outcomes)).not.toContain(CREDENTIAL);
    expect(reportLines(outcomes).join('\n')).not.toContain(CREDENTIAL);
    expect(h.logs.filter((l) => l.includes(CREDENTIAL))).toEqual([`::add-mask::${CREDENTIAL}`]);
  });

  it('reports any other tfx failure and a tfx timeout with the way out', async () => {
    const failing = harness({
      tool: (tool) =>
        tool === 'tfx' ? { code: 1, stdout: '', stderr: 'Extension validation failed' } : ok(),
    });
    const failed = (await releaseExtensions(v, failing.deps))[2]?.detail ?? '';
    expect(failed).toMatch(
      /^tfx extension publish failed \(exit 1\): Extension validation failed\./,
    );
    expect(failed).toContain(
      `publish qualor.qualor-0.9.3.vsix by hand or add a PAT (release.md §11): upload qualor.qualor-0.9.3.vsix from the GitHub release on ${MANAGE_URL}`,
    );

    const slow = harness({
      tool: (tool) =>
        tool === 'tfx' ? { code: 124, stdout: '', stderr: 'tfx timed out after 15 min' } : ok(),
    });
    const timedOut = (await releaseExtensions(v, slow.deps))[2]?.detail ?? '';
    expect(timedOut).toMatch(/^tfx timed out after 15 minutes/);
    expect(timedOut).toContain('rerun the workflow (it skips a listed version)');
  });

  it('reports a refused token exchange without running tfx', async () => {
    const h = harness({
      exchange: { status: 403, body: '{"message":"No trusted publisher matches the token"}' },
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: published`,
      `${OPEN_VSX_VSCODE}: published`,
      `${MARKETPLACE_AZURE}: failed`,
    ]);
    expect(outcomes[2]?.detail).toContain(
      'no Marketplace credential: the Marketplace token exchange failed with HTTP 403: {"message":"No trusted publisher matches the token"}',
    );
    expect(outcomes[2]?.detail).toContain('Trusted Publishing of the publisher qualor');
    expect(toolsRun(h.calls)).toEqual(['vsce', ...SIX_OVSX]);
    expect(h.logs).toContain(`::add-mask::${JWT}`);
  });

  it('reports a tool that cannot start as a failure of its registry', async () => {
    const h = harness({
      tool: (tool) => {
        if (tool === 'vsce') throw new Error('spawnSync node ENOENT');
        return ok();
      },
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes[0]).toEqual({
      registry: 'Marketplace',
      extension: VSCODE_EXTENSION_ID,
      status: 'failed',
      detail: 'vsce publish --oidc failed (exit 127): vsce did not start: spawnSync node ENOENT',
    });
    expect(outcomes.slice(1).map((o) => o.status)).toEqual(['published', 'published']);
  });

  it('fails an extension whose Marketplace listing cannot be read, and publishes the rest', async () => {
    const h = harness({ listing: { [VSCODE_EXTENSION_ID]: 'error' } });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes[0]).toEqual({
      registry: 'Marketplace',
      extension: VSCODE_EXTENSION_ID,
      status: 'failed',
      detail: `the Marketplace listing of ${VSCODE_EXTENSION_ID} could not be read: HTTP 500`,
    });
    expect(outcomes.slice(1).map((o) => o.status)).toEqual(['published', 'published']);
    expect(h.requests.filter((r) => r.url === GALLERY_QUERY_URL)).toHaveLength(4);
    // Open VSX still needs the six files.
    expect(toolsRun(h.calls)).toEqual([...SIX_OVSX, 'tfx']);
  });

  it('publishes nothing for a pre-release: its extensions carry the version of the release to come', async () => {
    const rc = parseVersion('0.10.0-rc.1');
    const h = harness({ version: rc });
    const outcomes = await releaseExtensions(rc, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${MARKETPLACE_VSCODE}: skipped`,
      `${OPEN_VSX_VSCODE}: skipped`,
      `${MARKETPLACE_AZURE}: skipped`,
    ]);
    expect(outcomes[0]?.detail).toBe(
      '0.10.0-rc.1 is a pre-release: its extensions carry 0.10.0, the version of the release to come',
    );
    expect([h.requests, h.gets, h.calls]).toEqual([[], [], []]);
  });
});

describe('the Marketplace listing', () => {
  const answer = (extensions: unknown[]): string => JSON.stringify({ results: [{ extensions }] });

  it('reads every version with its target; one without a target is universal', () => {
    const body = answer([
      {
        publisher: { publisherName: 'Qualor' },
        extensionName: 'Qualor-VSCode',
        versions: [{ version: '0.9.2', targetPlatform: 'linux-x64' }, { version: '0.9.2' }],
      },
    ]);
    expect(parseListing(body, 'qualor.qualor-vscode')).toEqual([
      { version: '0.9.2', target: 'linux-x64' },
      { version: '0.9.2', target: 'universal' },
    ]);
  });

  it('finds nothing for an extension the Marketplace does not have', () => {
    expect(parseListing(answer([]), 'qualor.qualor')).toEqual([]);
    const other = answer([{ publisher: { publisherName: 'x' }, extensionName: 'y', versions: [] }]);
    expect(parseListing(other, 'qualor.qualor')).toEqual([]);
  });

  it('refuses an answer it cannot read', () => {
    expect(() => parseListing('<html>', 'qualor.qualor')).toThrow(/not JSON/);
    expect(() => parseListing('{"results":[]}', 'qualor.qualor')).toThrow(/no extensions list/);
    const noNumber = answer([
      { publisher: { publisherName: 'qualor' }, extensionName: 'qualor', versions: [{}] },
    ]);
    expect(() => parseListing(noNumber, 'qualor.qualor')).toThrow(/without a version number/);
  });

  it('lists the VS Code kinds a version still lacks, in release order', () => {
    const have = [
      { version: '0.9.3', target: 'linux-x64' },
      { version: '0.9.2', target: 'win32-x64' },
      { version: '0.9.3', target: 'universal' },
    ];
    expect(missingKinds(have, '0.9.3')).toEqual([
      'win32-x64',
      'darwin-arm64',
      'darwin-x64',
      'linux-arm64',
    ]);
    expect(missingKinds([], '0.9.3')).toEqual([...VSIX_KINDS]);
    // The universal file comes after the five platform files, which ovsx's order relies on.
    expect(VSIX_KINDS).toEqual([...VSIX_TARGETS, 'universal']);
  });
});

describe('SHA256SUMS', () => {
  it('names a malformed SHA256SUMS instead of throwing', () => {
    expect(hashProblems('not a sums line\n', new Map([['a.vsix', 'b']]))).toEqual([
      'SHA256SUMS line 1 is not "<sha256>  <path>"',
    ]);
  });
});

describe('the summary', () => {
  it('lists every registry and extension, and annotates a skip as a notice and a failure as an error, on one line', () => {
    const lines = reportLines([
      {
        registry: 'Marketplace',
        extension: VSCODE_EXTENSION_ID,
        status: 'skipped',
        detail: 'listed already',
      },
      { registry: 'Open VSX', extension: VSCODE_EXTENSION_ID, status: 'published', detail: 'ok' },
      {
        registry: 'Marketplace',
        extension: AZURE_EXTENSION_ID,
        status: 'failed',
        detail: 'tfx:\n100% refused',
      },
    ]);
    expect(lines).toEqual([
      'Extensions:',
      `  ${MARKETPLACE_VSCODE}: skipped: listed already`,
      `  ${OPEN_VSX_VSCODE}: published: ok`,
      `  ${MARKETPLACE_AZURE}: failed: tfx:\n100% refused`,
      `::notice::${MARKETPLACE_VSCODE}: listed already`,
      `::error::${MARKETPLACE_AZURE}: tfx:%0A100%25 refused`,
    ]);
  });
});

describe('the pinned tools', () => {
  it('resolves vsce, ovsx and tfx from the packages that pin them, without running any', () => {
    const pins = (file: string): Record<string, string> =>
      (JSON.parse(readFileSync(file, 'utf8')) as { devDependencies: Record<string, string> })
        .devDependencies;
    const version = (file: string): string =>
      (JSON.parse(readFileSync(file, 'utf8')) as { version: string }).version;
    const vsce = toolScript('vsce');
    const ovsx = toolScript('ovsx');
    const tfx = toolScript('tfx');
    expect(path.basename(vsce)).toBe('vsce');
    expect(path.basename(ovsx)).toBe('ovsx');
    expect(path.basename(tfx)).toBe('tfx-cli.js');
    expect(version(path.join(path.dirname(vsce), 'package.json'))).toBe(
      pins('integrations/vscode/package.json')['@vscode/vsce'],
    );
    expect(version(path.join(path.dirname(ovsx), '..', 'package.json'))).toBe(
      pins('integrations/vscode/package.json')['ovsx'],
    );
    expect(pins('integrations/vscode/package.json')['ovsx']).toBe('1.4.0');
    expect(version(path.join(path.dirname(tfx), '..', 'package.json'))).toBe(
      pins('integrations/azure-devops/extension/package.json')['tfx-cli'],
    );
  });
});
