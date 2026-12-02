import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { RunResult } from '../deploy/stack';
import { VSCODE_EXTENSION_ID, VSIX_KINDS, vscodeVsixName, type VsixKind } from '../vscode/targets';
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
  parseExtensionsArgs,
  parseListing,
  releaseExtensions,
  reportLines,
  TOKEN_EXCHANGE_URL,
  toolScript,
  type ExtensionsDeps,
  type HttpResponse,
  type MarketplaceTool,
  type Outcome,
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
  tool: MarketplaceTool;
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
  assets?: Map<string, Buffer>;
  sums?: string;
  signatureOk?: boolean;
  exchange?: HttpResponse;
  tool?: (tool: MarketplaceTool, args: string[]) => RunResult;
}

let root = '';
beforeEach(() => {
  root = mkdtempSync(path.join(tmpdir(), 'qualor-extensions-'));
  writeFileSync(path.join(root, 'cosign.pub'), 'not a real public key\n');
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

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
  const deps: ExtensionsDeps = {
    env: o.env ?? gated(version),
    checkout: version,
    get: (url) => {
      gets.push(url);
      const name = url.slice(prefix.length);
      const data =
        name === SUMS
          ? Buffer.from(sums)
          : name === SUMS_BUNDLE
            ? Buffer.from('a bundle')
            : assets.get(name);
      return data === undefined
        ? Promise.reject(new Error(`${url}: HTTP 404`))
        : Promise.resolve(data);
    },
    request: (url, init) => {
      requests.push({ url, ...init });
      events.push(`request ${url}`);
      if (url === GALLERY_QUERY_URL) {
        const id = (JSON.parse(init.body ?? '') as { filters: { criteria: { value: string }[] }[] })
          .filters[0]?.criteria[0]?.value;
        const versions = o.listing?.[id ?? ''];
        if (versions === 'error') return Promise.resolve({ status: 500, body: 'oops' });
        const extensions =
          versions === undefined
            ? []
            : [
                {
                  publisher: { publisherName: 'qualor' },
                  extensionName: (id ?? '').split('.')[1],
                  versions,
                },
              ];
        return Promise.resolve({
          status: 200,
          body: JSON.stringify({ results: [{ extensions }] }),
        });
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
      const files = readdirSync(dir).sort();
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
const statusOf = (outcomes: Outcome[]): string[] =>
  outcomes.map((o) => `${o.extension}: ${o.status}`);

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
  it('verifies everything first, then publishes VS Code with vsce --oidc and Azure DevOps with tfx', async () => {
    const h = harness();
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes).toEqual([
      {
        extension: VSCODE_EXTENSION_ID,
        status: 'published',
        detail: `0.9.3: ${VSIX_KINDS.join(', ')}`,
      },
      {
        extension: AZURE_EXTENSION_ID,
        status: 'published',
        detail: '0.9.3: qualor.qualor-0.9.3.vsix',
      },
    ]);
    // The files of the GitHub release, and only those it publishes.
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
    // VS Code: the pinned vsce's own OIDC publish of the six files, never with a PAT.
    const [vsce, tfx] = h.calls;
    expect(vsce?.tool).toBe('vsce');
    expect(vsce?.args).toEqual([
      'publish',
      '--oidc',
      '--skip-duplicate',
      '--packagePath',
      ...vscodeFiles(h.dir, VSIX_KINDS),
    ]);
    expect(vsce?.env).toEqual({ VSCE_PAT: undefined });
    expect(vsce?.cwd).toBe(h.dir);
    // Azure DevOps: tfx with the credential of the exchange, the Marketplace named, no prompt.
    expect(tfx?.tool).toBe('tfx');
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
    expect(h.calls).toHaveLength(2);
    // The verification before either tool, VS Code before Azure DevOps, and the masks before tfx.
    const at = (e: string): number => h.events.indexOf(e);
    expect(at('verify')).toBeLessThan(at('tool vsce'));
    expect(at('tool vsce')).toBeLessThan(at(`request ${TOKEN_EXCHANGE_URL}`));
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
    // The gallery queries are anonymous.
    for (const r of h.requests.filter((x) => x.url === GALLERY_QUERY_URL)) {
      expect(r.headers).not.toHaveProperty('Authorization');
    }
  });

  it('skips what the Marketplace lists already, so a rerun publishes nothing', async () => {
    const h = harness({
      listing: {
        [VSCODE_EXTENSION_ID]: [...listed('0.9.2', VSIX_KINDS), ...listed('0.9.3', VSIX_KINDS)],
        [AZURE_EXTENSION_ID]: [{ version: '0.9.3' }, { version: '0.9.2' }],
      },
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes).toEqual([
      {
        extension: VSCODE_EXTENSION_ID,
        status: 'skipped',
        detail: 'the Marketplace lists 0.9.3 for every target already',
      },
      {
        extension: AZURE_EXTENSION_ID,
        status: 'skipped',
        detail: 'the Marketplace lists 0.9.3 already',
      },
    ]);
    expect([h.gets, h.calls, h.verified]).toEqual([[], [], []]);
    expect(h.requests.map((r) => r.url)).toEqual([GALLERY_QUERY_URL, GALLERY_QUERY_URL]);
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
    });
    const outcomes = await releaseExtensions(v, h.deps);
    const missing: VsixKind[] = ['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64'];
    expect(statusOf(outcomes)).toEqual([
      `${VSCODE_EXTENSION_ID}: published`,
      `${AZURE_EXTENSION_ID}: skipped`,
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

  it('publishes nothing when SHA256SUMS does not verify with cosign.pub', async () => {
    const h = harness({ signatureOk: false });
    await expect(releaseExtensions(v, h.deps)).rejects.toThrow(
      /nothing was published:\n {2}SHA256SUMS: the signature does not verify with cosign\.pub/,
    );
    expect(h.calls).toEqual([]);
    expect(h.requests.filter((r) => r.url !== GALLERY_QUERY_URL)).toEqual([]);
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

  it('still publishes the Azure DevOps extension when vsce fails, and reports the failure', async () => {
    const h = harness({
      tool: (tool) =>
        tool === 'vsce' ? { code: 1, stdout: '', stderr: 'ERROR  Unauthorized' } : ok(),
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${VSCODE_EXTENSION_ID}: failed`,
      `${AZURE_EXTENSION_ID}: published`,
    ]);
    expect(outcomes[0]?.detail).toBe('vsce publish --oidc failed (exit 1): ERROR  Unauthorized');
    expect(h.calls.map((c) => c.tool)).toEqual(['vsce', 'tfx']);
    expect(reportLines(outcomes)).toContain(
      `::error::${VSCODE_EXTENSION_ID}: vsce publish --oidc failed (exit 1): ERROR  Unauthorized`,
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
      `${VSCODE_EXTENSION_ID}: published`,
      `${AZURE_EXTENSION_ID}: failed`,
    ]);
    const detail = outcomes[1]?.detail ?? '';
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
    const failed = (await releaseExtensions(v, failing.deps))[1]?.detail ?? '';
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
    const timedOut = (await releaseExtensions(v, slow.deps))[1]?.detail ?? '';
    expect(timedOut).toMatch(/^tfx timed out after 15 minutes/);
    expect(timedOut).toContain('rerun the workflow (it skips a listed version)');
  });

  it('reports a refused token exchange without running tfx', async () => {
    const h = harness({
      exchange: { status: 403, body: '{"message":"No trusted publisher matches the token"}' },
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(statusOf(outcomes)).toEqual([
      `${VSCODE_EXTENSION_ID}: published`,
      `${AZURE_EXTENSION_ID}: failed`,
    ]);
    expect(outcomes[1]?.detail).toContain(
      'no Marketplace credential: the Marketplace token exchange failed with HTTP 403: {"message":"No trusted publisher matches the token"}',
    );
    expect(outcomes[1]?.detail).toContain('Trusted Publishing of the publisher qualor');
    expect(h.calls.map((c) => c.tool)).toEqual(['vsce']);
    expect(h.logs).toContain(`::add-mask::${JWT}`);
  });

  it('reports a tool that cannot start as a failure of its extension', async () => {
    const h = harness({
      tool: (tool) => {
        if (tool === 'vsce') throw new Error('spawnSync node ENOENT');
        return ok();
      },
    });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes[0]).toEqual({
      extension: VSCODE_EXTENSION_ID,
      status: 'failed',
      detail: 'vsce publish --oidc failed (exit 127): vsce did not start: spawnSync node ENOENT',
    });
    expect(outcomes[1]?.status).toBe('published');
  });

  it('fails an extension whose listing cannot be read, and publishes the other', async () => {
    const h = harness({ listing: { [VSCODE_EXTENSION_ID]: 'error' } });
    const outcomes = await releaseExtensions(v, h.deps);
    expect(outcomes[0]).toEqual({
      extension: VSCODE_EXTENSION_ID,
      status: 'failed',
      detail: `the Marketplace listing of ${VSCODE_EXTENSION_ID} could not be read: HTTP 500`,
    });
    expect(outcomes[1]?.status).toBe('published');
    expect(h.requests.filter((r) => r.url === GALLERY_QUERY_URL)).toHaveLength(4);
    expect(h.gets).toEqual([SUMS, SUMS_BUNDLE, vsixName(v)].map((n) => assetUrl(v, n)));
    expect(h.calls.map((c) => c.tool)).toEqual(['tfx']);
  });

  it('publishes nothing for a pre-release: its extensions carry the version of the release to come', async () => {
    const rc = parseVersion('0.10.0-rc.1');
    const h = harness({ version: rc });
    const outcomes = await releaseExtensions(rc, h.deps);
    expect(outcomes.map((o) => o.status)).toEqual(['skipped', 'skipped']);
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
  it('lists every extension and annotates a skip as a notice and a failure as an error, on one line', () => {
    const lines = reportLines([
      { extension: VSCODE_EXTENSION_ID, status: 'skipped', detail: 'listed already' },
      { extension: AZURE_EXTENSION_ID, status: 'failed', detail: 'tfx:\n100% refused' },
    ]);
    expect(lines).toEqual([
      'Marketplace:',
      `  ${VSCODE_EXTENSION_ID}: skipped: listed already`,
      `  ${AZURE_EXTENSION_ID}: failed: tfx:\n100% refused`,
      `::notice::${VSCODE_EXTENSION_ID}: listed already`,
      `::error::${AZURE_EXTENSION_ID}: tfx:%0A100%25 refused`,
    ]);
  });
});

describe('the pinned tools', () => {
  it('resolves vsce and tfx from the packages that pin them, without running either', () => {
    const pins = (file: string): Record<string, string> =>
      (JSON.parse(readFileSync(file, 'utf8')) as { devDependencies: Record<string, string> })
        .devDependencies;
    const vsce = toolScript('vsce');
    const tfx = toolScript('tfx');
    expect(path.basename(vsce)).toBe('vsce');
    expect(path.basename(tfx)).toBe('tfx-cli.js');
    const version = (file: string): string =>
      (JSON.parse(readFileSync(file, 'utf8')) as { version: string }).version;
    expect(version(path.join(path.dirname(vsce), 'package.json'))).toBe(
      pins('integrations/vscode/package.json')['@vscode/vsce'],
    );
    expect(version(path.join(path.dirname(tfx), '..', 'package.json'))).toBe(
      pins('integrations/azure-devops/extension/package.json')['tfx-cli'],
    );
  });
});
