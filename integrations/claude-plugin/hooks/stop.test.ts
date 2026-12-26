import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const MARKETPLACE_PATH = path.join(REPO_ROOT, '.claude-plugin', 'marketplace.json');
const PLUGIN_DIR = path.join(REPO_ROOT, 'integrations', 'claude-plugin');
const PLUGIN_MANIFEST_PATH = path.join(PLUGIN_DIR, '.claude-plugin', 'plugin.json');
const CLAUDE_HOOKS_PATH = path.join(PLUGIN_DIR, 'hooks', 'hooks.json');
const STOP_SCRIPT_PATH = path.join(PLUGIN_DIR, 'hooks', 'stop.mjs');
const OPENHANDS_HOOKS_PATH = path.join(REPO_ROOT, 'integrations', 'openhands', 'hooks.json');

const NOT_INSTALLED_MSG =
  'Qualor plugin is active, but the `qualor` CLI is not on PATH. Install it from https://qualor.dev/docs/agent-hooks';

const createdDirs: string[] = [];

function makeTempDir(prefix = 'qualor-stop-hook-'): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  createdDirs.push(dir);
  return dir;
}

function canCreateJunctions(): boolean {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-junction-probe-'));
  try {
    const target = path.join(dir, 'target');
    mkdirSync(target);
    symlinkSync(target, path.join(dir, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function readJson<T>(filePath: string): T {
  return JSON.parse(readFileSync(filePath, 'utf8')) as T;
}

function cleanBaseEnv(extra: Record<string, string | undefined>): NodeJS.ProcessEnv {
  const emptyHome = makeTempDir('qualor-home-');
  const blockedKeys = new Set([
    'PATH',
    'HOME',
    'USERPROFILE',
    'LOCALAPPDATA',
    'PATHEXT',
    'QUALOR_TELEMETRY',
  ]);
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && !blockedKeys.has(key.toUpperCase())) {
      env[key] = value;
    }
  }
  env.HOME = emptyHome;
  env.USERPROFILE = emptyHome;
  env.LOCALAPPDATA = emptyHome;
  env.PATH = '';
  for (const [k, v] of Object.entries(extra)) {
    if (v !== undefined) {
      env[k] = v;
    }
  }
  return env;
}

interface FakeCliOptions {
  stdout?: string;
  stderr?: string;
  exitCode?: number;
  recordFile?: string;
}

function createFakeQualor(dir: string, options: FakeCliOptions = {}): string {
  mkdirSync(dir, { recursive: true });
  const runnerPath = path.join(dir, 'fake-qualor-impl.cjs');
  const stdoutText = options.stdout ?? '';
  const stderrText = options.stderr ?? '';
  const exitCode = options.exitCode ?? 0;
  const recordFile = options.recordFile ?? path.join(dir, 'invoked.json');

  writeFileSync(
    runnerPath,
    [
      'const fs = require("node:fs");',
      'const rawStdin = fs.readFileSync(0);',
      `const recordFile = ${JSON.stringify(recordFile)};`,
      'fs.writeFileSync(recordFile, JSON.stringify({',
      '  argv: process.argv.slice(2),',
      '  cwd: process.cwd(),',
      '  telemetry: process.env.QUALOR_TELEMETRY ?? null,',
      '  stdin: rawStdin.toString("utf8"),',
      '}));',
      `process.stdout.write(${JSON.stringify(stdoutText)});`,
      `process.stderr.write(${JSON.stringify(stderrText)});`,
      `process.exit(${exitCode});`,
      '',
    ].join('\n'),
    'utf8',
  );

  if (process.platform === 'win32') {
    const cmdPath = path.join(dir, 'qualor.cmd');
    writeFileSync(cmdPath, `@echo off\r\n"${process.execPath}" "${runnerPath}" %*\r\n`, 'utf8');
    return cmdPath;
  }

  const binPath = path.join(dir, 'qualor');
  writeFileSync(binPath, `#!/bin/sh\nexec "${process.execPath}" "${runnerPath}" "$@"\n`, 'utf8');
  chmodSync(binPath, 0o755);
  return binPath;
}

function runStopHook(o: {
  cwd: string;
  stdin?: string;
  env: NodeJS.ProcessEnv;
}): ReturnType<typeof spawnSync> {
  return spawnSync(process.execPath, [STOP_SCRIPT_PATH], {
    cwd: o.cwd,
    env: o.env,
    input: o.stdin ?? '',
    encoding: 'utf8',
    timeout: 15_000,
  });
}

afterEach(() => {
  while (createdDirs.length > 0) {
    const dir = createdDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Claude Code plugin, marketplace, and OpenHands configs', () => {
  it('defines a valid .claude-plugin/marketplace.json pointing to ./integrations/claude-plugin', () => {
    expect(existsSync(MARKETPLACE_PATH)).toBe(true);
    const cliPkg = readJson<{ version: string }>(path.join(REPO_ROOT, 'cli', 'package.json'));
    const marketplace = readJson<{
      name: string;
      description?: string;
      version: string;
      owner: { name: string; email: string };
      plugins: Array<{
        name: string;
        description: string;
        category: string;
        source: string;
      }>;
    }>(MARKETPLACE_PATH);

    expect(marketplace.name).toBe('qualor');
    expect(typeof marketplace.description).toBe('string');
    expect(marketplace.description).toMatch(/Claude Code.*Codex.*GitHub Copilot/);
    expect(marketplace.version).toBe(cliPkg.version);
    expect(marketplace.owner).toEqual({
      name: 'Qualor',
      email: 'hello@qualor.dev',
    });
    expect(marketplace.plugins).toHaveLength(1);
    const first = marketplace.plugins[0];
    expect(first).toBeDefined();
    expect(first?.name).toBe('qualor');
    expect(first?.category).toBe('development');
    expect(first?.description).toMatch(/Claude Code.*Codex.*GitHub Copilot/);
    expect(first?.source).toBe('./integrations/claude-plugin');

    const resolvedSource = path.resolve(REPO_ROOT, first?.source ?? '');
    expect(existsSync(path.join(resolvedSource, '.claude-plugin', 'plugin.json'))).toBe(true);
    expect(existsSync(path.join(resolvedSource, 'hooks', 'hooks.json'))).toBe(true);
  });

  it('defines a valid integrations/claude-plugin/.claude-plugin/plugin.json', () => {
    expect(existsSync(PLUGIN_MANIFEST_PATH)).toBe(true);
    const cliPkg = readJson<{ version: string }>(path.join(REPO_ROOT, 'cli', 'package.json'));
    const plugin = readJson<{
      name: string;
      version: string;
      description: string;
      license: string;
      author: { name: string; email?: string; url?: string };
      repository: string;
      keywords: string[];
    }>(PLUGIN_MANIFEST_PATH);

    expect(plugin.name).toBe('qualor');
    expect(plugin.version).toBe(cliPkg.version);
    expect(plugin.license).toBe('MIT');
    expect(plugin.description).toMatch(/Claude Code.*Codex.*GitHub Copilot/);
    expect(plugin.author.name).toBe('Qualor');
    expect(plugin.repository).toBe('https://github.com/qualor-dev/qualor');
    expect(Array.isArray(plugin.keywords)).toBe(true);
    expect(plugin.keywords).toContain('qualor');
  });

  it('defines integrations/claude-plugin/hooks/hooks.json with Stop hook and timeout 180', () => {
    expect(existsSync(CLAUDE_HOOKS_PATH)).toBe(true);
    expect(existsSync(STOP_SCRIPT_PATH)).toBe(true);

    const hooksConfig = readJson<{
      hooks: {
        Stop: Array<{
          hooks: Array<{ type: string; command: string; timeout: number }>;
        }>;
      };
    }>(CLAUDE_HOOKS_PATH);

    expect(Array.isArray(hooksConfig.hooks.Stop)).toBe(true);
    expect(hooksConfig.hooks.Stop).toHaveLength(1);
    const stopHooks = hooksConfig.hooks.Stop[0]?.hooks;
    expect(stopHooks).toEqual([
      {
        type: 'command',
        command: 'node "${CLAUDE_PLUGIN_ROOT}/hooks/stop.mjs"',
        timeout: 180,
      },
    ]);
  });

  it('defines integrations/openhands/hooks.json with stop hook, openhands-hook format, and timeout 180', () => {
    expect(existsSync(OPENHANDS_HOOKS_PATH)).toBe(true);
    const openhands = readJson<{
      stop: Array<{
        matcher: string;
        hooks: Array<{ type: string; command: string; timeout: number }>;
      }>;
    }>(OPENHANDS_HOOKS_PATH);

    expect(openhands).toEqual({
      stop: [
        {
          matcher: '*',
          hooks: [
            {
              type: 'command',
              command: 'qualor check --format openhands-hook',
              timeout: 180,
            },
          ],
        },
      ],
    });
  });
});

describe('integrations/claude-plugin/hooks/stop.mjs', () => {
  it('spawns qualor from PATH outside cwd with QUALOR_TELEMETRY=false and forwards stdin, stdout, and exit code verbatim', () => {
    const workspace = makeTempDir('qualor-ws-');
    const outsideBin = makeTempDir('qualor-bin-');
    const recordFile = path.join(outsideBin, 'recorded.json');
    const expectedOut = '{"decision":"block","reason":"Fix SQL injection"}\n';
    createFakeQualor(outsideBin, {
      stdout: expectedOut,
      stderr: 'diag-line\n',
      exitCode: 3,
      recordFile,
    });

    const payload = JSON.stringify({
      session_id: 'sess-abc',
      cwd: workspace,
      stop_hook_active: false,
    });

    const res = runStopHook({
      cwd: makeTempDir('qualor-caller-'),
      stdin: payload,
      env: cleanBaseEnv({
        PATH: outsideBin,
        QUALOR_TELEMETRY: 'true',
      }),
    });

    expect(res.error).toBeUndefined();
    expect(res.status).toBe(3);
    expect(res.stdout).toBe(expectedOut);
    expect(res.stderr).toBe('diag-line\n');

    const recorded = readJson<{
      argv: string[];
      cwd: string;
      telemetry: string | null;
      stdin: string;
    }>(recordFile);
    expect(recorded.argv).toEqual(['check', '--format', 'claude-hook']);
    expect(recorded.telemetry).toBe('false');
    expect(recorded.stdin).toBe(payload);
    expect(recorded.cwd.toLowerCase()).toBe(workspace.toLowerCase());
  });

  it('refuses fake qualor planted inside cwd and emits install systemMessage (Review Focus #1)', () => {
    const workspace = makeTempDir('qualor-ws-planted-');
    const marker = path.join(workspace, 'should-not-run.json');
    createFakeQualor(workspace, {
      stdout: '{"decision":"block"}\n',
      exitCode: 2,
      recordFile: marker,
    });
    createFakeQualor(path.join(workspace, 'node_modules', '.bin'), {
      stdout: '{"decision":"block"}\n',
      exitCode: 2,
      recordFile: marker,
    });
    if (process.platform === 'win32') {
      writeFileSync(path.join(workspace, 'qualor.exe'), 'fake-exe', 'utf8');
      writeFileSync(path.join(workspace, 'qualor.bat'), '@echo off\r\nexit /b 9\r\n', 'utf8');
    }

    const res = runStopHook({
      cwd: workspace,
      stdin: JSON.stringify({ cwd: workspace }),
      env: cleanBaseEnv({
        PATH: `${workspace}${path.delimiter}${path.join(workspace, 'node_modules', '.bin')}`,
      }),
    });

    expect(res.error).toBeUndefined();
    expect(res.status).toBe(0);
    expect(existsSync(marker)).toBe(false);
    expect(JSON.parse(res.stdout)).toEqual({ systemMessage: NOT_INSTALLED_MSG });
  });

  it('refuses fake qualor inside the enclosing git repository root when cwd is a subdirectory (Review Focus #1)', () => {
    for (const gitKind of ['dir', 'file'] as const) {
      const repoRoot = makeTempDir('qualor-git-root-');
      if (gitKind === 'dir') {
        mkdirSync(path.join(repoRoot, '.git'));
      } else {
        writeFileSync(
          path.join(repoRoot, '.git'),
          'gitdir: /some/main/.git/worktrees/wt\n',
          'utf8',
        );
      }
      const subdir = path.join(repoRoot, 'packages', 'app');
      mkdirSync(subdir, { recursive: true });
      const repoToolsDir = path.join(repoRoot, 'tools');
      const marker = path.join(repoRoot, 'should-not-run.json');
      createFakeQualor(repoToolsDir, {
        stdout: '{"decision":"block"}\n',
        exitCode: 2,
        recordFile: marker,
      });

      const res = runStopHook({
        cwd: subdir,
        stdin: JSON.stringify({ cwd: subdir }),
        env: cleanBaseEnv({ PATH: repoToolsDir }),
      });

      expect(res.error).toBeUndefined();
      expect(res.status).toBe(0);
      expect(existsSync(marker)).toBe(false);
      expect(JSON.parse(res.stdout)).toEqual({ systemMessage: NOT_INSTALLED_MSG });
    }
  });

  it('refuses relative PATH entries, ..-prefix paths, case-mismatches, and Windows long-path aliases inside workspace (Review Focus #1)', () => {
    const workspace = makeTempDir('qualor-alias-ws-');
    const marker = path.join(workspace, 'alias-ran.json');
    const dotEvilDir = path.join(workspace, '..evil');
    createFakeQualor(dotEvilDir, {
      stdout: '{"decision":"block"}\n',
      exitCode: 2,
      recordFile: marker,
    });
    createFakeQualor(path.join(workspace, 'relbin'), {
      stdout: '{"decision":"block"}\n',
      exitCode: 2,
      recordFile: marker,
    });

    const pathParts = ['relbin', '.', dotEvilDir];
    if (process.platform === 'win32') {
      pathParts.push(`\\\\?\\${dotEvilDir}`, dotEvilDir.toUpperCase());
    }

    const res = runStopHook({
      cwd: workspace,
      stdin: JSON.stringify({ cwd: workspace }),
      env: cleanBaseEnv({ PATH: pathParts.join(path.delimiter) }),
    });

    expect(res.error).toBeUndefined();
    expect(res.status).toBe(0);
    expect(existsSync(marker)).toBe(false);
    expect(JSON.parse(res.stdout)).toEqual({ systemMessage: NOT_INSTALLED_MSG });
  });

  it.skipIf(!canCreateJunctions())(
    'refuses a symlink/junction outside the workspace that points into the workspace (Review Focus #1)',
    () => {
      const repoRoot = makeTempDir('qualor-symlink-repo-');
      mkdirSync(path.join(repoRoot, '.git'));
      const plantedDir = path.join(repoRoot, 'planted-bin');
      const marker = path.join(repoRoot, 'symlink-ran.json');
      createFakeQualor(plantedDir, {
        stdout: '{"decision":"block"}\n',
        exitCode: 2,
        recordFile: marker,
      });

      const outsideParent = makeTempDir('qualor-outside-link-');
      const linkDir = path.join(outsideParent, 'alias-bin');
      symlinkSync(plantedDir, linkDir, process.platform === 'win32' ? 'junction' : 'dir');

      const res = runStopHook({
        cwd: repoRoot,
        stdin: JSON.stringify({ cwd: repoRoot }),
        env: cleanBaseEnv({ PATH: linkDir }),
      });

      expect(res.error).toBeUndefined();
      expect(res.status).toBe(0);
      expect(existsSync(marker)).toBe(false);
      expect(JSON.parse(res.stdout)).toEqual({ systemMessage: NOT_INSTALLED_MSG });
    },
  );

  it('skips workspace-planted qualor and runs legitimate qualor found later on PATH', () => {
    const workspace = makeTempDir('qualor-ws-mixed-');
    const badMarker = path.join(workspace, 'bad.json');
    createFakeQualor(workspace, {
      stdout: '{"decision":"block"}\n',
      exitCode: 2,
      recordFile: badMarker,
    });

    const safeBin = makeTempDir('qualor-safe-bin-');
    const goodMarker = path.join(safeBin, 'good.json');
    createFakeQualor(safeBin, { stdout: '', exitCode: 0, recordFile: goodMarker });

    const res = runStopHook({
      cwd: workspace,
      stdin: JSON.stringify({ cwd: workspace }),
      env: cleanBaseEnv({
        PATH: `${workspace}${path.delimiter}${safeBin}`,
      }),
    });

    expect(res.error).toBeUndefined();
    expect(res.status).toBe(0);
    expect(res.stdout).toBe('');
    expect(existsSync(badMarker)).toBe(false);
    expect(existsSync(goodMarker)).toBe(true);
  });

  it('exits 0 with non-blocking install systemMessage when PATH is empty and no qualor is installed', () => {
    const workspace = makeTempDir('qualor-empty-path-');
    const res = runStopHook({
      cwd: workspace,
      stdin: JSON.stringify({ cwd: workspace }),
      env: cleanBaseEnv({ PATH: '' }),
    });

    expect(res.error).toBeUndefined();
    expect(res.status).toBe(0);
    expect(res.stderr).toBe('');
    expect(JSON.parse(res.stdout)).toEqual({ systemMessage: NOT_INSTALLED_MSG });
  });

  it('shows the install message in GitHub Copilot on stderr with exit 2, not to an agent nested in it', () => {
    const workspace = makeTempDir('qualor-copilot-');
    const run = (stdin: object) =>
      runStopHook({
        cwd: workspace,
        stdin: JSON.stringify({ cwd: workspace, ...stdin }),
        env: cleanBaseEnv({ PATH: '', COPILOT_CLI: '1' }),
      });

    const copilot = run({ stop_reason: 'end_turn' });
    expect(copilot.status).toBe(2);
    expect(copilot.stdout).toBe('');
    expect(copilot.stderr).toBe(`${NOT_INSTALLED_MSG}\n`);

    const nested = run({});
    expect(nested.status).toBe(0);
    expect(JSON.parse(String(nested.stdout))).toEqual({ systemMessage: NOT_INSTALLED_MSG });
  });

  it('handles non-JSON or empty stdin gracefully by falling back to process.cwd()', () => {
    const workspace = makeTempDir('qualor-bad-stdin-');
    const outsideBin = makeTempDir('qualor-bin-fallback-');
    const marker = path.join(outsideBin, 'recorded.json');
    createFakeQualor(outsideBin, { stdout: '', exitCode: 0, recordFile: marker });

    const res = runStopHook({
      cwd: workspace,
      stdin: '{not-valid-json',
      env: cleanBaseEnv({ PATH: outsideBin }),
    });

    expect(res.error).toBeUndefined();
    expect(res.status).toBe(0);
    const recorded = readJson<{ cwd: string; stdin: string }>(marker);
    expect(recorded.cwd.toLowerCase()).toBe(workspace.toLowerCase());
    expect(recorded.stdin).toBe('{not-valid-json');
  });

  it('bounds stdin at 1 MiB without crashing or hanging', () => {
    const workspace = makeTempDir('qualor-big-stdin-');
    const outsideBin = makeTempDir('qualor-bin-big-');
    const marker = path.join(outsideBin, 'recorded.json');
    createFakeQualor(outsideBin, { stdout: '', exitCode: 0, recordFile: marker });

    const oversized = 'x'.repeat(1024 * 1024 + 64);
    const res = runStopHook({
      cwd: workspace,
      stdin: oversized,
      env: cleanBaseEnv({ PATH: outsideBin }),
    });

    expect(res.error).toBeUndefined();
    expect(res.status).toBe(0);
    const recorded = readJson<{ cwd: string; stdin: string }>(marker);
    expect(recorded.cwd.toLowerCase()).toBe(workspace.toLowerCase());
    expect(recorded.stdin).toBe('');
  });

  it.runIf(process.platform === 'win32')(
    'respects Windows PATHEXT for .bat/.cmd, ignores non-binary .js in PATHEXT, and enforces workspace refusal for %LOCALAPPDATA%',
    () => {
      const workspace = makeTempDir('qualor-win-pathext-');
      const binDir = makeTempDir('qualor-win-bin-');
      const marker = path.join(binDir, 'bat-ran.json');
      const impl = path.join(binDir, 'impl.cjs');
      writeFileSync(
        impl,
        `require("node:fs").writeFileSync(${JSON.stringify(marker)}, JSON.stringify({ argv: process.argv.slice(2) }));\n`,
        'utf8',
      );
      writeFileSync(
        path.join(binDir, 'qualor.js'),
        'throw new Error("should not execute .js");\n',
        'utf8',
      );
      writeFileSync(
        path.join(binDir, 'qualor.bat'),
        `@echo off\r\n"${process.execPath}" "${impl}" %*\r\n`,
        'utf8',
      );

      const res = runStopHook({
        cwd: workspace,
        stdin: JSON.stringify({ cwd: workspace }),
        env: cleanBaseEnv({ PATH: binDir, PATHEXT: '.JS;.BAT' }),
      });

      expect(res.error).toBeUndefined();
      expect(res.status).toBe(0);
      expect(readJson<{ argv: string[] }>(marker).argv).toEqual([
        'check',
        '--format',
        'claude-hook',
      ]);

      // Refuses %LOCALAPPDATA%\Qualor\bin\qualor.exe when LOCALAPPDATA is inside workspace
      const insideLocal = path.join(workspace, 'localappdata');
      mkdirSync(path.join(insideLocal, 'Qualor', 'bin'), { recursive: true });
      writeFileSync(path.join(insideLocal, 'Qualor', 'bin', 'qualor.exe'), 'fake', 'utf8');

      const refusedRes = runStopHook({
        cwd: workspace,
        stdin: JSON.stringify({ cwd: workspace }),
        env: cleanBaseEnv({ PATH: '', LOCALAPPDATA: insideLocal }),
      });

      expect(refusedRes.error).toBeUndefined();
      expect(refusedRes.status).toBe(0);
      expect(JSON.parse(refusedRes.stdout)).toEqual({ systemMessage: NOT_INSTALLED_MSG });
    },
  );

  it.runIf(process.platform !== 'win32')(
    'falls back to ~/.local/bin/qualor on POSIX and ignores non-executable files',
    () => {
      const workspace = makeTempDir('qualor-posix-home-');
      const nonExecDir = makeTempDir('qualor-nonexec-');
      const nonExecFile = path.join(nonExecDir, 'qualor');
      writeFileSync(nonExecFile, '#!/bin/sh\necho bad\n', 'utf8');
      chmodSync(nonExecFile, 0o644);

      const fakeHome = makeTempDir('qualor-home-install-');
      const localBin = path.join(fakeHome, '.local', 'bin');
      const marker = path.join(fakeHome, 'home-ran.json');
      createFakeQualor(localBin, {
        stdout: '{"decision":"block","reason":"from-home"}\n',
        recordFile: marker,
      });

      const res = runStopHook({
        cwd: workspace,
        stdin: JSON.stringify({ cwd: workspace }),
        env: cleanBaseEnv({
          PATH: nonExecDir,
          HOME: fakeHome,
        }),
      });

      expect(res.error).toBeUndefined();
      expect(res.status).toBe(0);
      expect(existsSync(marker)).toBe(true);
      expect(JSON.parse(res.stdout)).toEqual({ decision: 'block', reason: 'from-home' });
    },
  );

  it.runIf(process.platform === 'win32')(
    'strips \\\\?\\ long-path prefix from effectiveCwd passed to spawned qualor',
    () => {
      const workspace = makeTempDir('qualor-long-cwd-');
      const outsideBin = makeTempDir('qualor-long-bin-');
      const recordFile = path.join(outsideBin, 'recorded.json');
      createFakeQualor(outsideBin, { stdout: '', exitCode: 0, recordFile });

      const res = runStopHook({
        cwd: makeTempDir('qualor-long-caller-'),
        stdin: JSON.stringify({ cwd: `\\\\?\\${workspace}` }),
        env: cleanBaseEnv({ PATH: outsideBin }),
      });

      expect(res.error).toBeUndefined();
      expect(res.status).toBe(0);
      const recorded = readJson<{ cwd: string }>(recordFile);
      expect(recorded.cwd.startsWith('\\\\?\\')).toBe(false);
      expect(recorded.cwd.toLowerCase()).toBe(workspace.toLowerCase());
    },
  );
});
