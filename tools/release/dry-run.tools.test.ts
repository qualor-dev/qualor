import { randomBytes } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { releaseBinaryName } from '../../cli/scripts/targets';
import { must, REPO_ROOT, run } from '../deploy/stack';
import { packageVsixes, VSCODE_CACHE } from '../vscode/package';
import { VSCODE_DIR, vscodeVsixName, type VsixKind } from '../vscode/targets';
import { hostTarget } from './binary';
import { parseSums, SUMS } from './checksums';
import { dryRun, packageChart, parseDryRunArgs, workDir } from './dry-run';
import { readManifest } from './manifest';
import { runTool, toWork } from './toolbox';
import { cosignVerifier, verifyRelease } from './verify';
import { currentVersion, type Version } from './version';
import { EXTENSION_DIR, vsixName } from './vsix';
import { buildWindowsCli, readWindowsCli } from './windows-cli';

const scratch = path.join(REPO_ROOT, '.tmp', 'release-test', randomBytes(4).toString('hex'));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/** What `pnpm extension:package` does in release.yml before the dry run, into `out`. */
function packExtension(out: string): string {
  const cwd = path.join(REPO_ROOT, 'integrations', 'azure-devops', 'extension');
  must(run(process.execPath, ['--import', 'tsx', 'scripts/build.ts'], { cwd }), 'extension build');
  must(
    run(process.execPath, ['--import', 'tsx', 'scripts/package.ts', '--output-path', out], { cwd }),
    'extension package',
  );
  return out;
}

const packagedDigest = (tgz: string): unknown =>
  (
    parse(must(runTool('helm', ['show', 'values', toWork(tgz)]), 'helm show').stdout) as {
      image: { digest: unknown };
    }
  ).image.digest;

/**
 * What release.yml runs before the dry run for the editor (release.md §10): `pnpm vscode:build`,
 * then `pnpm vscode:package` of `kinds` into `out`, signed with the throwaway certificate.
 */
async function packVscode(v: Version, kinds: VsixKind[], out: string): Promise<string> {
  // `pnpm vscode:build`, without a shell (pnpm is a .cmd on Windows).
  must(
    run(process.execPath, ['--import', 'tsx', 'scripts/build.ts'], {
      cwd: path.join(REPO_ROOT, 'integrations', 'vscode'),
    }),
    'pnpm vscode:build',
  );
  await packageVsixes({
    version: v,
    kinds,
    signer: 'throwaway',
    outDir: out,
    workDir: path.join(scratch, 'vscode-work'),
    cacheDir: VSCODE_CACHE,
  });
  return out;
}

describe('pnpm release:dry-run --skip-images (release.md §15 item 6)', () => {
  it('produces a signed, verifiable release directory and leaves no key and no registry', async () => {
    const v = currentVersion();
    const target = hostTarget() ?? 'linux-x64';
    // A scratch output root: the test never touches .tmp/release/ (release.md §10).
    const root = path.join(scratch, 'dry-run');
    const extensionFrom = packExtension(path.join(scratch, 'azure'));
    const vscodeFrom = await packVscode(v, ['universal'], path.join(scratch, 'vscode'));
    // The dry run builds every target but windows-x64, which pnpm release:windows-cli signed.
    const windowsCliFrom = path.join(scratch, 'windows-cli');
    const windows = target === 'windows-x64';
    if (windows) await buildWindowsCli(v, { signer: 'throwaway', out: windowsCliFrom });
    const dir = await dryRun(
      parseDryRunArgs(
        ['--skip-images', '--skip-cli-sources', '--targets', target, '--vscode-kinds', 'universal'],
        v,
      ),
      root,
      { extensionFrom, vscodeFrom, windowsCliFrom },
    );
    expect(dir).toBe(path.join(root, 'release', v.text));
    const files = readdirSync(dir).sort();
    expect(files).toEqual([
      'SHA256SUMS',
      'SHA256SUMS.bundle',
      'azure-devops',
      'cli',
      'cosign.pub',
      'helm',
      'release-manifest.json',
      'release-notes.md',
      'sbom',
      'vscode',
    ]);
    const vscode = `${VSCODE_DIR}/${vscodeVsixName(v, 'universal')}`;
    const packed = readFileSync(path.join(vscodeFrom, vscodeVsixName(v, 'universal')));
    expect(readFileSync(path.join(dir, vscode)).equals(packed)).toBe(true);
    const cli = `cli/${releaseBinaryName(v.text, target)}`;
    expect(existsSync(path.join(dir, cli))).toBe(true);
    if (windows) {
      // The bytes release:windows-cli signed, not a build of the dry run's own.
      expect(readFileSync(path.join(dir, cli)).equals(readWindowsCli(v, windowsCliFrom).data)).toBe(
        true,
      );
    }
    expect(existsSync(path.join(dir, 'helm', `qualor-${v.text}.tgz`))).toBe(true);
    expect(existsSync(path.join(dir, 'sbom', 'cli.spdx.json'))).toBe(true);
    const extension = `${EXTENSION_DIR}/${vsixName(v)}`;
    expect(existsSync(path.join(dir, extension))).toBe(true);
    const m = readManifest(dir);
    expect(m).toMatchObject({
      version: v.text,
      dryRun: true,
      cliSources: false,
      images: [],
      targets: [target],
      extension: { file: extension, version: `${v.major}.${v.minor}.${v.patch}` },
      vscode: {
        version: `${v.major}.${v.minor}.${v.patch}`,
        rules: null,
        files: [{ kind: 'universal', file: vscode }],
      },
      windowsSigning: windows ? 'throwaway' : null,
    });
    expect(m.files).toContain(extension);
    expect(m.files).toContain(vscode);
    expect(m.files).toContain(cli);
    const sums = parseSums(readFileSync(path.join(dir, SUMS), 'utf8')).map((l) => l.file);
    expect(sums).toContain(vscode);
    expect(sums).toContain(cli);
    expect(m.files).not.toContain('SHA256SUMS');
    expect(m.files.some((f) => f.includes('cli-deps'))).toBe(false);
    // Without images there is no digest to pin: the package keeps the tag (ruling RE6).
    expect(packagedDigest(path.join(dir, 'helm', `qualor-${v.text}.tgz`))).toBe('');
    expect(await verifyRelease(dir, path.join(dir, 'cosign.pub'), cosignVerifier)).toEqual([]);
    expect(existsSync(workDir(v, root))).toBe(false);
    expect(
      run('docker', ['ps', '-a', '--filter', 'name=qualor-release-registry', '-q']).stdout.trim(),
    ).toBe('');
  });
});

describe('the packaged chart (ruling R-DIGEST)', () => {
  it('pins the server image by the digest the registry reported, and lints with it', () => {
    const v = currentVersion();
    const digest = `sha256:${randomBytes(32).toString('hex')}`;
    const file = packageChart(v, path.join(scratch, 'release'), path.join(scratch, 'work'), digest);
    expect(file).toBe(`helm/qualor-${v.text}.tgz`);
    const tgz = path.join(scratch, 'release', file);
    expect(packagedDigest(tgz)).toBe(digest);
    const rendered = must(
      runTool('helm', [
        'template',
        'qualor',
        toWork(tgz),
        '-f',
        '/work/deploy/helm/qualor/ci/embedded-values.yaml',
      ]),
      'helm template',
    ).stdout;
    expect(rendered).toContain(`image: "qualor/server@${digest}"`);
    expect(rendered).not.toContain('image: "qualor/server:');
    // The chart in the repository is unchanged (ruling RE6): the tag, no digest.
    expect(run('git', ['diff', '--quiet', '--', 'deploy/helm/qualor']).code).toBe(0);
  });
});
