import * as fs from 'node:fs';
import { chmodSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { useTempDirs, writeTree } from '../../test/tmp';
import { silentLogger, createLogger } from '../log';
import { discoverEngines, resolveSafeNode } from './engines';
import { defaultEngineCacheDir } from './install-engines';

vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof fs>();
  return {
    ...actual,
    readdirSync: vi.fn(actual.readdirSync),
    statSync: vi.fn(actual.statSync),
  };
});

const tempDir = useTempDirs();
const DELIM = process.platform === 'win32' ? ';' : ':';

function makeExe(dir: string, rel: string): string {
  writeTree(dir, { [rel]: '#!/bin/sh\necho ok\n' });
  const abs = path.join(dir, ...rel.split('/'));
  chmodSync(abs, 0o755);
  return abs;
}

function makeVsixTree(baseDir: string, platform: NodeJS.Platform): void {
  const exe = platform === 'win32' ? '.exe' : '';
  for (const tool of ['opengrep', 'ast-grep', 'gitleaks', 'ruff', 'staticcheck']) {
    makeExe(baseDir, `engines/${tool}${exe}`);
  }
  writeTree(baseDir, {
    'engines/sonarjs/worker.mjs': 'export {};',
    'engines/pmd/lib/pmd-cli-7.30.0.jar': 'jar',
    'engines/pmd/conf/simplelogger.properties': 'level=warn',
    'engines/golang/run.mjs': 'export {};',
    'rules/manifest.json': '{}',
  });
}

describe('discoverEngines', () => {
  it('prefers explicit --engines-dir / --rules-dir (and env vars) over scanner, cache, IDE, and PATH', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const explicitBase = path.join(work, 'explicit');
    const scanner = path.join(work, 'scanner');
    writeTree(root, { 'a.ts': 'export const a = 1;' });
    makeVsixTree(explicitBase, process.platform);
    makeExe(scanner, `bin/ruff${process.platform === 'win32' ? '.exe' : ''}`);
    writeTree(scanner, { 'rules/qualor/manifest.json': '{}' });

    const viaFlag = await discoverEngines({
      root,
      version: '1.2.3',
      enginesDir: path.join(explicitBase, 'engines'),
      rulesDir: path.join(explicitBase, 'rules'),
      offline: true,
      env: {},
      scannerRoot: scanner,
      homeDir: path.join(work, 'empty-home'),
      log: silentLogger,
    });
    expect(viaFlag.layout).toBe('vsix');
    expect(viaFlag.source).toBe(path.join(explicitBase, 'engines'));
    expect(viaFlag.ruff).toBe(
      path.join(explicitBase, 'engines', process.platform === 'win32' ? 'ruff.exe' : 'ruff'),
    );
    expect(viaFlag.rulesDir).toBe(path.join(explicitBase, 'rules'));
    expect(viaFlag.warnings).toEqual([]);

    const viaEnv = await discoverEngines({
      root,
      version: '1.2.3',
      offline: true,
      env: {
        QUALOR_ENGINES_DIR: path.join(explicitBase, 'engines'),
        QUALOR_RULES_DIR: path.join(explicitBase, 'rules'),
      },
      scannerRoot: scanner,
      homeDir: path.join(work, 'empty-home'),
      log: silentLogger,
    });
    expect(viaEnv.layout).toBe('vsix');
    expect(viaEnv.source).toBe(path.join(explicitBase, 'engines'));
    expect(viaEnv.rulesDir).toBe(path.join(explicitBase, 'rules'));
  });

  it('refuses explicit --engines-dir and --rules-dir inside the workspace root (Review Focus #1)', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    makeVsixTree(root, process.platform);

    const warnings: string[] = [];
    const log = createLogger('warn', (line) => warnings.push(line));
    let installCalled = false;

    const resolved = await discoverEngines({
      root,
      version: '1.2.3',
      enginesDir: path.join(root, 'engines'),
      rulesDir: path.join(root, 'rules'),
      offline: false,
      env: {
        PATH: '',
        XDG_CACHE_HOME: path.join(work, 'empty-cache'),
        LOCALAPPDATA: path.join(work, 'empty-cache'),
      },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: path.join(work, 'empty-home'),
      install: async () => {
        installCalled = true;
        throw new Error('must not auto-install when explicit dir is set');
      },
      log,
    });

    expect(installCalled).toBe(false);
    expect(resolved.layout).toBe('path');
    expect(resolved.ruff).toBeNull();
    expect(resolved.opengrep).toBeNull();
    expect(resolved.rulesDir).toBeNull();
    expect(resolved.warnings.length).toBeGreaterThanOrEqual(1);
    expect(warnings.some((w) => w.includes('inside'))).toBe(true);
  });

  it('resolves the /opt/qualor scanner layout when present', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const scanner = path.join(work, 'opt-qualor');
    writeTree(root, {});
    const exe = process.platform === 'win32' ? '.exe' : '';
    for (const tool of ['opengrep', 'ast-grep', 'gitleaks', 'ruff', 'staticcheck', 'pmd']) {
      makeExe(scanner, `bin/${tool}${tool === 'pmd' ? '' : exe}`);
    }
    writeTree(scanner, {
      'rules/qualor/manifest.json': '{}',
      'sonarjs/worker.mjs': 'export {};',
      'go/run.mjs': 'export {};',
      'lib/pmd-bin-7.30.0/lib/pmd-cli-7.30.0.jar': 'jar',
    });

    const resolved = await discoverEngines({
      root,
      version: '1.2.3',
      offline: true,
      env: {},
      scannerRoot: scanner,
      homeDir: path.join(work, 'empty-home'),
      log: silentLogger,
    });

    expect(resolved.layout).toBe('scanner');
    expect(resolved.source).toBe(scanner);
    expect(resolved.opengrep).toBe(path.join(scanner, 'bin', `opengrep${exe}`));
    expect(resolved.astGrep).toBe(path.join(scanner, 'bin', `ast-grep${exe}`));
    expect(resolved.gitleaks).toBe(path.join(scanner, 'bin', `gitleaks${exe}`));
    expect(resolved.ruff).toBe(path.join(scanner, 'bin', `ruff${exe}`));
    expect(resolved.staticcheck).toBe(path.join(scanner, 'bin', `staticcheck${exe}`));
    expect(resolved.pmdBin).toBe(path.join(scanner, 'bin', 'pmd'));
    expect(resolved.pmdDir).toBe(path.join(scanner, 'lib', 'pmd-bin-7.30.0'));
    expect(resolved.sonarjsWorker).toBe(path.join(scanner, 'sonarjs', 'worker.mjs'));
    expect(resolved.goRunner).toBe(path.join(scanner, 'go', 'run.mjs'));
    expect(resolved.rulesDir).toBe(path.join(scanner, 'rules', 'qualor'));
  });

  it('resolves a complete versioned user cache without triggering install', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const xdgCache = path.join(work, 'xdg-cache');
    const env = { XDG_CACHE_HOME: xdgCache, LOCALAPPDATA: xdgCache };
    const cacheDir = defaultEngineCacheDir('1.2.3', env, process.platform);
    writeTree(root, {});
    makeVsixTree(cacheDir, process.platform);
    writeTree(cacheDir, {
      '.complete.json': JSON.stringify({ version: '1.2.3' }),
    });

    let installed = false;
    const resolved = await discoverEngines({
      root,
      version: '1.2.3',
      offline: false,
      env,
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: path.join(work, 'empty-home'),
      install: async () => {
        installed = true;
        throw new Error('should not install');
      },
      log: silentLogger,
    });

    expect(installed).toBe(false);
    expect(resolved.layout).toBe('vsix');
    expect(resolved.source).toBe(cacheDir);
    expect(resolved.rulesDir).toBe(path.join(cacheDir, 'rules'));
  });

  it('discovers matching major.minor IDE installs (VS runtime + VS Code forks), picking newest patch and exposing VS node.exe', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const localAppData = path.join(work, 'localappdata');
    const home = path.join(work, 'home');
    writeTree(root, {});

    // Older VS Code extension (patch 1)
    const oldVsCode = path.join(
      home,
      '.vscode',
      'extensions',
      'qualor.qualor-vscode-1.2.1-win32-x64',
    );
    makeVsixTree(oldVsCode, 'win32');

    // Newer VS runtime (patch 4) with node.exe
    const vsRuntime = path.join(localAppData, 'Qualor', 'VisualStudio', 'runtime', '1.2.4');
    makeVsixTree(vsRuntime, 'win32');
    writeTree(vsRuntime, { 'node.exe': 'fake-node' });

    // Even newer minor (1.3.0) must be ignored
    const wrongMinor = path.join(
      home,
      '.cursor',
      'extensions',
      'qualor.qualor-vscode-1.3.0-win32-x64',
    );
    makeVsixTree(wrongMinor, 'win32');

    const resolvedVsWins = await discoverEngines({
      root,
      version: '1.2.3',
      offline: true,
      platform: 'win32',
      arch: 'x64',
      env: { LOCALAPPDATA: localAppData, HOME: home, PATH: '' },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: home,
      log: silentLogger,
    });

    expect(resolvedVsWins.layout).toBe('vsix');
    expect(resolvedVsWins.source).toBe(vsRuntime);
    expect(resolvedVsWins.node).toBe(path.join(vsRuntime, 'node.exe'));

    // Now place a newer VS Code fork extension (patch 10 > 4) in ~/.windsurf/extensions
    const windsurfExt = path.join(
      home,
      '.windsurf',
      'extensions',
      'qualor.qualor-vscode-1.2.10-win32-x64',
    );
    makeVsixTree(windsurfExt, 'win32');

    // Also place a mismatched target extension with an even higher patch (must be ignored)
    const wrongTargetExt = path.join(
      home,
      '.vscode-insiders',
      'extensions',
      'qualor.qualor-vscode-1.2.99-linux-x64',
    );
    makeVsixTree(wrongTargetExt, 'linux');

    const resolvedWindsurfWins = await discoverEngines({
      root,
      version: '1.2.3',
      offline: true,
      platform: 'win32',
      arch: 'x64',
      env: { LOCALAPPDATA: localAppData, HOME: home, PATH: '' },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: home,
      log: silentLogger,
    });

    expect(resolvedWindsurfWins.layout).toBe('vsix');
    expect(resolvedWindsurfWins.source).toBe(windsurfExt);
    expect(resolvedWindsurfWins.node).toBe(path.join(vsRuntime, 'node.exe'));
  });

  it('ignores LOCALAPPDATA Visual Studio runtime on non-Windows platforms', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const localAppData = path.join(work, 'localappdata');
    const home = path.join(work, 'home');
    writeTree(root, {});

    const vsRuntime = path.join(localAppData, 'Qualor', 'VisualStudio', 'runtime', '1.2.4');
    makeVsixTree(vsRuntime, 'win32');
    writeTree(vsRuntime, { 'node.exe': 'fake-node' });

    const resolved = await discoverEngines({
      root,
      version: '1.2.3',
      offline: true,
      platform: 'linux',
      arch: 'x64',
      env: { LOCALAPPDATA: localAppData, HOME: home, PATH: '' },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: home,
      log: silentLogger,
    });

    expect(resolved.layout).toBe('path');
    expect(resolved.source).toBe('path');
    expect(resolved.ruff).toBeNull();
    expect(resolved.node).not.toBe(path.join(vsRuntime, 'node.exe'));
  });

  it('skips unreadable or vanished IDE directories when readdirSync throws', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const localAppData = path.join(work, 'localappdata');
    const home = path.join(work, 'home');
    writeTree(root, {});

    const vsRoot = path.join(localAppData, 'Qualor', 'VisualStudio', 'runtime');
    const badExtRoot = path.join(home, '.vscode', 'extensions');
    const windsurfExt = path.join(
      home,
      '.windsurf',
      'extensions',
      'qualor.qualor-vscode-1.2.5-win32-x64',
    );
    writeTree(vsRoot, { placeholder: '' });
    writeTree(badExtRoot, { placeholder: '' });
    makeVsixTree(windsurfExt, 'win32');

    const mockReaddir = vi.mocked(fs.readdirSync);
    const originalImpl = mockReaddir.getMockImplementation();
    mockReaddir.mockImplementation(((target: fs.PathLike, ...rest: unknown[]) => {
      const targetStr = String(target);
      if (targetStr === vsRoot) {
        throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' });
      }
      if (targetStr === badExtRoot) {
        throw Object.assign(new Error('ENOENT: no such file or directory'), { code: 'ENOENT' });
      }
      return (originalImpl as (...args: unknown[]) => unknown)(target, ...rest);
    }) as typeof fs.readdirSync);

    try {
      const resolved = await discoverEngines({
        root,
        version: '1.2.3',
        offline: true,
        platform: 'win32',
        arch: 'x64',
        env: { LOCALAPPDATA: localAppData, HOME: home, PATH: '' },
        scannerRoot: path.join(work, 'no-scanner'),
        homeDir: home,
        log: silentLogger,
      });

      expect(resolved.layout).toBe('vsix');
      expect(resolved.source).toBe(windsurfExt);
    } finally {
      if (originalImpl) mockReaddir.mockImplementation(originalImpl);
    }
  });

  it('invokes install once when steps 1-4 miss and !offline, and falls back to PATH if install throws', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const installedDir = path.join(work, 'installed');
    const safeBin = path.join(work, 'safe-bin');
    writeTree(root, {});
    makeVsixTree(installedDir, process.platform);
    const exe = process.platform === 'win32' ? '.exe' : '';
    const pathRuff = makeExe(safeBin, `ruff${exe}`);

    let calls = 0;
    const ok = await discoverEngines({
      root,
      version: '1.2.3',
      offline: false,
      env: {
        PATH: safeBin,
        XDG_CACHE_HOME: path.join(work, 'empty-cache'),
        LOCALAPPDATA: path.join(work, 'empty-cache'),
      },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: path.join(work, 'empty-home'),
      install: async () => {
        calls++;
        return {
          dir: installedDir,
          enginesDir: path.join(installedDir, 'engines'),
          rulesDir: path.join(installedDir, 'rules'),
          cached: false,
        };
      },
      log: silentLogger,
    });

    expect(calls).toBe(1);
    expect(ok.layout).toBe('vsix');
    expect(ok.source).toBe(installedDir);

    const warnLines: string[] = [];
    const fallback = await discoverEngines({
      root,
      version: '1.2.3',
      offline: false,
      env: {
        PATH: safeBin,
        XDG_CACHE_HOME: path.join(work, 'empty-cache'),
        LOCALAPPDATA: path.join(work, 'empty-cache'),
      },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: path.join(work, 'empty-home'),
      install: async () => {
        throw new Error('network down');
      },
      log: createLogger('warn', (l) => warnLines.push(l)),
    });

    expect(fallback.layout).toBe('path');
    expect(fallback.ruff).toBe(pathRuff);
    expect(fallback.sonarjsWorker).toBeNull();
    expect(fallback.pmdDir).toBeNull();
    expect(fallback.goRunner).toBeNull();
    expect(fallback.staticcheck).toBeNull();
    expect(fallback.rulesDir).toBeNull();
    expect(fallback.warnings.some((w) => w.includes('network down'))).toBe(true);
    expect(fallback.warnings.at(-1)).toContain(
      '(run `qualor engines install` to retry, or set QUALOR_OFFLINE=1 to stop trying)',
    );
    expect(warnLines.some((w) => w.includes('network down'))).toBe(true);
  });

  it('never invokes install when offline or QUALOR_OFFLINE=1/true and excludes repo binaries from PATH (Review Focus #1)', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const safeBin = path.join(work, 'safe-bin');
    const exe = process.platform === 'win32' ? '.exe' : '';
    makeExe(root, `gitleaks${exe}`);
    makeExe(root, `ruff${exe}`);
    const safeRuff = makeExe(safeBin, `ruff${exe}`);

    let installCalls = 0;
    const envWithRepoFirst = {
      PATH: [root, safeBin].join(DELIM),
      QUALOR_OFFLINE: '1',
      XDG_CACHE_HOME: path.join(work, 'empty-cache'),
      LOCALAPPDATA: path.join(work, 'empty-cache'),
    };

    const resolved = await discoverEngines({
      root,
      version: '1.2.3',
      offline: false,
      env: envWithRepoFirst,
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: path.join(work, 'empty-home'),
      install: async () => {
        installCalls++;
        throw new Error('must not call install');
      },
      log: silentLogger,
    });

    expect(installCalls).toBe(0);
    expect(resolved.layout).toBe('path');
    expect(resolved.gitleaks).toBeNull();
    expect(resolved.ruff).toBe(safeRuff);

    const viaTrueEnv = await discoverEngines({
      root,
      version: '1.2.3',
      offline: false,
      env: { ...envWithRepoFirst, QUALOR_OFFLINE: 'true' },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: path.join(work, 'empty-home'),
      install: async () => {
        installCalls++;
        throw new Error('must not call install');
      },
      log: silentLogger,
    });
    expect(installCalls).toBe(0);
    expect(viaTrueEnv.layout).toBe('path');
  });

  it('skips auto-download and falls back to PATH when cacheDir lies inside root (Review Focus #1)', async () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const safeBin = path.join(work, 'safe-bin');
    const exe = process.platform === 'win32' ? '.exe' : '';
    const safeRuff = makeExe(safeBin, `ruff${exe}`);
    writeTree(root, {});

    const warnLines: string[] = [];
    let installCalls = 0;
    const resolved = await discoverEngines({
      root,
      version: '1.2.3',
      offline: false,
      env: {
        PATH: safeBin,
        XDG_CACHE_HOME: path.join(root, '.cache'),
        LOCALAPPDATA: path.join(root, '.local'),
      },
      scannerRoot: path.join(work, 'no-scanner'),
      homeDir: path.join(work, 'empty-home'),
      install: async () => {
        installCalls++;
        throw new Error('must not auto-install when cacheDir lies inside root');
      },
      log: createLogger('warn', (line) => warnLines.push(line)),
    });

    expect(installCalls).toBe(0);
    expect(resolved.layout).toBe('path');
    expect(resolved.ruff).toBe(safeRuff);
    expect(resolved.warnings.some((w) => w.includes('inside'))).toBe(true);
    expect(warnLines.some((w) => w.includes('inside'))).toBe(true);
  });
});

describe('resolveSafeNode', () => {
  const exe = process.platform === 'win32' ? '.exe' : '';

  it('refuses an explicit --node or PATH node inside the repository root (Review Focus #1)', () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const safeBin = path.join(work, 'safe-bin');
    const evilNode = makeExe(root, `node${exe}`);
    const safeNode = makeExe(safeBin, `node${exe}`);

    expect(
      resolveSafeNode({
        explicit: evilNode,
        root,
        env: { PATH: safeBin },
        isBun: true,
      }),
    ).toBeNull();

    expect(
      resolveSafeNode({
        root,
        env: { PATH: [root, safeBin].join(DELIM) },
        isBun: true,
      }),
    ).toBe(safeNode);

    expect(
      resolveSafeNode({
        root,
        env: { PATH: root },
        isBun: true,
      }),
    ).toBeNull();

    // Even under Node (!isBun), an execPath inside root must be refused.
    expect(
      resolveSafeNode({
        execPath: evilNode,
        isBun: false,
        root,
        env: { PATH: safeBin },
      }),
    ).toBe(safeNode);
  });

  it('ignores execPath when running under Bun (isBun: true) and prefers explicit -> runtimeNode -> execPath -> PATH', () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    const safeBin = path.join(work, 'safe-bin');
    writeTree(root, {});
    const explicitNode = makeExe(work, `explicit/node${exe}`);
    const runtimeNode = makeExe(work, 'vs/node.exe');
    const execNode = makeExe(work, `bin/node${exe}`);
    const pathNode = makeExe(safeBin, `node${exe}`);

    expect(
      resolveSafeNode({
        explicit: explicitNode,
        runtimeNode,
        execPath: execNode,
        isBun: false,
        root,
        env: { PATH: safeBin },
      }),
    ).toBe(explicitNode);

    expect(
      resolveSafeNode({
        runtimeNode,
        execPath: execNode,
        isBun: false,
        root,
        env: { PATH: safeBin },
      }),
    ).toBe(runtimeNode);

    expect(
      resolveSafeNode({
        execPath: execNode,
        isBun: false,
        root,
        env: { PATH: safeBin },
      }),
    ).toBe(execNode);

    expect(
      resolveSafeNode({
        execPath: execNode,
        isBun: true,
        root,
        env: { PATH: safeBin },
      }),
    ).toBe(pathNode);
  });

  it('enforces POSIX execute bit on runtimeNode even when it ends with .exe', () => {
    const work = tempDir();
    const root = path.join(work, 'repo');
    writeTree(root, {});
    const nonExecExe = path.join(work, 'vs', 'node.exe');
    writeTree(work, { 'vs/node.exe': 'not-executable' });

    const mockStat = vi.mocked(fs.statSync);
    const originalImpl = mockStat.getMockImplementation();
    mockStat.mockImplementation(((target: fs.PathLike, ...rest: unknown[]) => {
      if (String(target) === nonExecExe) {
        return { isFile: () => true, mode: 0o100644 } as fs.Stats;
      }
      return (originalImpl as (...args: unknown[]) => unknown)(target, ...rest);
    }) as typeof fs.statSync);

    try {
      expect(
        resolveSafeNode({
          runtimeNode: nonExecExe,
          root,
          env: { PATH: '' },
          platform: 'linux',
          isBun: true,
        }),
      ).toBeNull();
    } finally {
      if (originalImpl) mockStat.mockImplementation(originalImpl);
    }
  });
});
