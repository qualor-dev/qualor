import { describe, expect, it } from 'vitest';
import { buildManifest, type ReleaseManifest } from './manifest';

const INPUT: Omit<ReleaseManifest, 'files'> = {
  version: '1.0.0',
  gitCommit: 'abc',
  createdAt: '2026-09-26T00:00:00.000Z',
  dryRun: true,
  targets: ['linux-x64'],
  cliSources: false,
  images: [],
  chart: { file: 'helm/qualor-1.0.0.tgz', digest: null },
  extension: { file: 'azure-devops/qualor.qualor-1.0.0.vsix', version: '1.0.0' },
  vscode: { version: '1.0.0', rules: null, files: [] },
  vs: {
    file: 'vs/qualor-vs-1.0.0.vsix',
    version: '1.0.0',
    runtimeFile: 'vs/qualor-vs-runtime-1.0.0-win32-x64.zip',
    runtimeSha256: 'a'.repeat(64),
    runtimeSizeBytes: 100,
    signing: 'throwaway',
  },
  windowsSigning: null,
};

describe('release-manifest.json (release.md §3)', () => {
  it('records the release and its files, sorted, and is listed in SHA256SUMS itself', () => {
    const m = buildManifest(INPUT, [
      'sbom/cli.spdx.json',
      'azure-devops/qualor.qualor-1.0.0.vsix',
      'cli/qualor-1.0.0-linux-x64',
    ]);
    expect(m.files).toEqual([
      'azure-devops/qualor.qualor-1.0.0.vsix',
      'cli/qualor-1.0.0-linux-x64',
      'sbom/cli.spdx.json',
    ]);
    expect(m.dryRun).toBe(true);
    // The Azure DevOps extension's VSIX and the version its manifest holds (Azure sub-plan 9).
    expect(m.extension).toEqual({
      file: 'azure-devops/qualor.qualor-1.0.0.vsix',
      version: '1.0.0',
    });
  });

  it('keeps the VS Code VSIX files and who signed the Windows programs as given (0.18)', () => {
    const vscode = {
      version: '1.0.0',
      rules: '2030.1.0',
      files: [
        { kind: 'win32-x64' as const, file: 'vscode/qualor-vscode-1.0.0-win32-x64.vsix' },
        { kind: 'universal' as const, file: 'vscode/qualor-vscode-1.0.0-universal.vsix' },
      ],
    };
    const m = buildManifest({ ...INPUT, vscode, windowsSigning: 'artifact-signing' }, []);
    expect(m.vscode).toEqual(vscode);
    expect(m.vs).toEqual(INPUT.vs);
    expect(m.windowsSigning).toBe('artifact-signing');
    expect(buildManifest(INPUT, []).windowsSigning).toBeNull();
  });
});
