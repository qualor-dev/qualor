import { parse } from 'yaml';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { VENDORED_GRAMMARS } from '../../cli/src/parse/vendored';
import { VSIX_KINDS } from '../vscode/targets';
import {
  binaryNote,
  cliBuildTargets,
  freshnessArgs,
  parseDryRunArgs,
  pinServerDigest,
  scannerRulesVersion,
  windowsSigningOf,
} from './dry-run';
import { parseVersion } from './version';

const current = parseVersion('0.0.0');

describe("the release notes' binary line (plan 8F, final review minor 4)", () => {
  const g = (name: string) => ({ name, version: '1.0.0', licence: 'MIT' });

  it('names the Bun version and each vendored grammar, worded for any count', () => {
    expect(binaryNote('1.3.0', [])).toBe('The `qualor` binaries are built with Bun 1.3.0.');
    expect(binaryNote('1.3.0', [g('a')])).toBe(
      'The `qualor` binaries are built with Bun 1.3.0 and embed a 1.0.0 (MIT), a grammar that is not an npm package.',
    );
    expect(binaryNote('1.3.0', [g('a'), g('b')])).toBe(
      'The `qualor` binaries are built with Bun 1.3.0 and embed a 1.0.0 (MIT) and b 1.0.0 (MIT), grammars that are not npm packages.',
    );
    expect(binaryNote('1.3.0', [g('a'), g('b'), g('c')])).toBe(
      'The `qualor` binaries are built with Bun 1.3.0 and embed a 1.0.0 (MIT), b 1.0.0 (MIT) and c 1.0.0 (MIT), grammars that are not npm packages.',
    );
  });

  it('says what the binaries embed today', () => {
    const swift = VENDORED_GRAMMARS.swift;
    expect(binaryNote('1.3.0', Object.values(VENDORED_GRAMMARS))).toBe(
      `The \`qualor\` binaries are built with Bun 1.3.0 and embed ${swift.name} ${swift.version} (${swift.licence}), a grammar that is not an npm package.`,
    );
  });
});

describe('pnpm release:dry-run arguments (release.md §10)', () => {
  it('defaults to the checkout version, every target, images and CLI sources', () => {
    expect(parseDryRunArgs([], current)).toEqual({
      version: current,
      skipImages: false,
      skipCliSources: false,
      allowDryRunVsManifest: false,
      targets: ['linux-x64', 'linux-arm64', 'darwin-x64', 'darwin-arm64', 'windows-x64'],
      vscodeKinds: [...VSIX_KINDS],
    });
  });

  it('reads --skip-images, --skip-cli-sources, --allow-dry-run-vs-manifest and --targets', () => {
    const o = parseDryRunArgs(
      [
        '--skip-images',
        '--skip-cli-sources',
        '--allow-dry-run-vs-manifest',
        '--targets',
        'linux-x64,windows-x64',
      ],
      current,
    );
    expect(o).toMatchObject({
      skipImages: true,
      skipCliSources: true,
      allowDryRunVsManifest: true,
      targets: ['linux-x64', 'windows-x64'],
    });
  });

  it('refuses a version other than the checkout’s, and an unknown target', () => {
    expect(() => parseDryRunArgs(['--version', '1.0.0'], current)).toThrow(
      'the checkout is at 0.0.0, not 1.0.0: run pnpm release:version 1.0.0 first',
    );
    expect(() => parseDryRunArgs(['--targets', 'linux-x64,plan9-x64'], current)).toThrow(
      /unknown target plan9-x64/,
    );
  });

  it('checks the compliance standards strictly before building', () => {
    expect(freshnessArgs()).toEqual([
      '--filter',
      '@qualor/enterprise',
      'standards:freshness',
      '--strict',
    ]);
  });
});

describe('the Azure DevOps extension in the dry run (Azure sub-plan 3 ruling 14)', () => {
  const source = readFileSync('tools/release/dry-run.ts', 'utf8');
  const body = source.slice(source.indexOf('export async function dryRun('));
  const at = (s: string): number => body.indexOf(s);

  // readVsix itself (missing, another version, the dev extension): vsix.test.ts.
  it('checks the VSIX first: a missing or other VSIX fails before anything is built', () => {
    expect(at('readVsix(')).toBeGreaterThan(-1);
    for (const later of ['rmSync(', 'freshnessArgs()', 'buildToolbox()', 'buildCliRelease(']) {
      expect(at('readVsix('), later).toBeLessThan(at(later));
    }
  });

  it('writes the bytes it checked before the manifest and SHA256SUMS, and records them', () => {
    expect(at('vsix.data')).toBeGreaterThan(at('readVsix('));
    expect(at('vsix.data')).toBeLessThan(at('buildManifest('));
    expect(at('vsix.data')).toBeLessThan(at('sha256sums('));
    expect(body.slice(at('buildManifest('))).toMatch(/^\s+extension: \{ file: \w+, version: /m);
  });
});

describe('the VS Code VSIX files and the signed Windows CLI in the dry run (0.18)', () => {
  const source = readFileSync('tools/release/dry-run.ts', 'utf8');
  const body = source.slice(source.indexOf('export async function dryRun('));
  const at = (s: string): number => body.indexOf(s);

  it('reads --vscode-kinds, every kind by default', () => {
    expect(parseDryRunArgs(['--vscode-kinds', 'universal'], current).vscodeKinds).toEqual([
      'universal',
    ]);
    expect(parseDryRunArgs([], current).vscodeKinds).toEqual(VSIX_KINDS);
    expect(parseDryRunArgs(['--vscode-kinds', 'all'], current).vscodeKinds).toEqual(VSIX_KINDS);
    expect(
      parseDryRunArgs(['--vscode-kinds', 'win32-x64,universal,win32-x64'], current).vscodeKinds,
    ).toEqual(['win32-x64', 'universal']);
    expect(() => parseDryRunArgs(['--vscode-kinds', 'plan9-x64'], current)).toThrow(
      /unknown VSIX target plan9-x64/,
    );
  });

  it('builds every CLI target but windows-x64, which pnpm release:windows-cli builds and signs', () => {
    expect(cliBuildTargets(['linux-x64', 'windows-x64'])).toEqual(['linux-x64']);
    expect(cliBuildTargets(['windows-x64'])).toEqual([]);
  });

  it('records one signer for the Windows programs; null is a program the dry run does not take', () => {
    expect(windowsSigningOf('throwaway', 'throwaway')).toBe('throwaway');
    expect(windowsSigningOf('artifact-signing', 'artifact-signing')).toBe('artifact-signing');
    expect(windowsSigningOf(null, null)).toBeNull();
    expect(windowsSigningOf(null, 'throwaway')).toBe('throwaway');
    expect(windowsSigningOf('throwaway', null)).toBe('throwaway');
    expect(() => windowsSigningOf('throwaway', 'artifact-signing')).toThrow(
      'the win32 VSIX is signed by throwaway, the Windows CLI by artifact-signing: sign both with the same --sign',
    );
    expect(() =>
      windowsSigningOf('artifact-signing', 'artifact-signing', 'throwaway', 'artifact-signing'),
    ).toThrow(/VS VSIX is signed by throwaway/);
  });

  it('checks the VS VSIX and runtime archive before anything is built', () => {
    expect(at('readVsArtifacts(')).toBeGreaterThan(-1);
    for (const later of ['rmSync(', 'freshnessArgs()', 'buildCliRelease(']) {
      expect(at('readVsArtifacts('), later).toBeLessThan(at(later));
    }
    expect(at('vsArtifacts.vsix.data')).toBeLessThan(at('buildManifest('));
    expect(at('vsArtifacts.runtime.data')).toBeLessThan(at('sha256sums('));
  });

  it('checks the VSIX files and the Windows CLI first, as readVsix, before anything is built', () => {
    for (const read of ['readVscodeVsixes(', 'readWindowsCli(', 'windowsSigningOf(']) {
      expect(at(read), read).toBeGreaterThan(-1);
      for (const later of ['rmSync(', 'freshnessArgs()', 'buildCliRelease(']) {
        expect(at(read), `${read} before ${later}`).toBeLessThan(at(later));
      }
    }
  });

  it('builds the other targets, writes the bytes it checked, and records them', () => {
    expect(body).toContain('buildCliRelease(v, dir, cliBuildTargets(');
    for (const written of ['windowsCli.data', 'checked.data']) {
      expect(at(written), written).toBeGreaterThan(at('readWindowsCli('));
      expect(at(written), written).toBeLessThan(at('buildManifest('));
      expect(at(written), written).toBeLessThan(at('sha256sums('));
    }
    const manifest = body.slice(at('buildManifest('));
    expect(manifest).toMatch(/^\s+vscode: \{\s*version: /m);
    expect(manifest).toMatch(/^\s+windowsSigning,?$/m);
  });

  it('compares the scanner image’s rules pack with the VSIX files’ after the image loop', () => {
    // The image loop and the comparison are in buildImages; the dry run calls it before the manifest.
    const images = source.slice(source.indexOf('async function buildImages('));
    expect(images.indexOf('scannerRulesVersion(')).toBeGreaterThan(
      images.indexOf('images.push(releaseImage('),
    );
    expect(at('buildImages(')).toBeGreaterThan(-1);
    expect(at('buildImages(')).toBeLessThan(at('buildManifest('));
  });

  it('reads the pack version from the scanner image, offline', () => {
    const calls: string[][] = [];
    const version = scannerRulesVersion('qualor/scanner:7.8.9', (command, args) => {
      calls.push([command, ...args]);
      return { code: 0, stdout: '{"version":"2030.1.0","rules":[]}', stderr: '' };
    });
    expect(version).toBe('2030.1.0');
    expect(calls).toEqual([
      [
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '--entrypoint',
        'cat',
        'qualor/scanner:7.8.9',
        '/opt/qualor/rules/qualor/manifest.json',
      ],
    ]);
    expect(() =>
      scannerRulesVersion('qualor/scanner:7.8.9', () => ({ code: 0, stdout: '{}', stderr: '' })),
    ).toThrow(
      'qualor/scanner:7.8.9: /opt/qualor/rules/qualor/manifest.json names no rules pack version',
    );
  });
});

describe('the packaged chart pins the server image by digest (ruling R-DIGEST)', () => {
  const values = readFileSync('deploy/helm/qualor/values.yaml', 'utf8');
  const digest = `sha256:${'ab'.repeat(32)}`;

  it('sets image.digest and changes nothing else', () => {
    const before = parse(values) as { image: Record<string, unknown> };
    const after = parse(pinServerDigest(values, digest)) as { image: Record<string, unknown> };
    expect(after.image['digest']).toBe(digest);
    expect({ ...after, image: { ...after.image, digest: '' } }).toEqual(before);
  });

  it('refuses something that is not a sha256 digest', () => {
    expect(() => pinServerDigest(values, 'sha256:abc')).toThrow(/not a sha256 digest/);
  });
});
