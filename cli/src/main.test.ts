import { existsSync, fstatSync, openSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import { captureIO } from '../test/io';
import { commitAll, initRepo, SCAN_TEST_ENV } from '../test/git';
import { useTempDirs, writeTree } from '../test/tmp';
import { main, startLogLevel } from './main';
import { GRAMMARS } from './parse/grammars';
import { VERSION } from './index';

const tmp = useTempDirs();
// Assembled at run time, so the repository's own Gitleaks check finds no fake secret here (.gitleaks.toml).
const SQU_MAIN = ['squ_main', '0123456789'].join('');
const QLR_PAT_MAIN = ['qlr_pat_main', '0123456789'].join('');

describe('startLogLevel', () => {
  it('keeps progress lines out of hook output, which GitHub Copilot shows to the person', () => {
    expect(startLogLevel(['check', '--format', 'claude-hook'], {})).toBe('warn');
    expect(startLogLevel(['check', '--format=openhands-hook'], {})).toBe('warn');
    expect(startLogLevel(['check'], {})).toBe('info');
    expect(startLogLevel(['scan'], {})).toBe('info');
  });

  it('follows QUALOR_LOG_LEVEL when it is set', () => {
    expect(startLogLevel(['check', '--format', 'claude-hook'], { QUALOR_LOG_LEVEL: 'debug' })).toBe(
      'debug',
    );
  });
});

describe('main', () => {
  it('prints the version, the platform and the embedded grammar ABI versions', async () => {
    const c = captureIO();
    expect(await main(['version'], c.io)).toBe(0);
    const grammars = GRAMMARS.map((g) => `${g} \\(ABI 1[3-5]\\)`).join(', ');
    expect(c.stdout()).toMatch(
      new RegExp(
        `^qualor ${VERSION.replaceAll('.', '\\.')} \\(${process.platform}-${process.arch}\\)\\n` +
          `grammars: ${grammars}\\n$`,
      ),
    );
    expect(GRAMMARS).toContain('python');
    expect(c.stdout()).toContain(
      'html (ABI 14), css (ABI 15), kotlin (ABI 14), swift (ABI 15), php (ABI 15), ruby (ABI 14), go (ABI 15), c (ABI 15), cpp (ABI 14)',
    );
  });

  it('prints the usage for help', async () => {
    const c = captureIO();
    expect(await main([], c.io)).toBe(0);
    expect(c.stdout()).toContain('qualor scan');
  });

  it('prints the usage on stdout and exits 0 for a command with --help', async () => {
    const c = captureIO();
    expect(await main(['import', 'sonarqube', '--help'], c.io)).toBe(0);
    expect(c.stdout()).toContain('qualor import sonarqube --url URL');
    expect(c.stderr()).toBe('');
  });

  it('exits 2 on an unknown command and explains why on stderr', async () => {
    const c = captureIO();
    expect(await main(['scna'], c.io)).toBe(2);
    expect(c.stderr()).toContain('error: unknown command "scna"');
  });

  it('runs qualor import sonarqube, which refuses plain http to a remote host before any request', async () => {
    const c = captureIO({
      cwd: tmp(),
      env: {
        SONAR_TOKEN: SQU_MAIN,
        QUALOR_URL: 'https://q.test',
        QUALOR_TOKEN: QLR_PAT_MAIN,
      },
    });
    expect(await main(['import', 'sonarqube', '--url', 'http://sonar.example.test'], c.io)).toBe(2);
    expect(c.stderr()).toContain('--allow-insecure-http');
    expect(c.stderr()).not.toContain('not available in this build');
    expect(c.stderr()).not.toMatch(/squ_main|qlr_pat_main/);
  });

  it('exits 2 on an invalid QUALOR_LOG_LEVEL', async () => {
    const c = captureIO({ env: { QUALOR_LOG_LEVEL: 'loud' } });
    expect(await main(['version'], c.io)).toBe(2);
    expect(c.stderr()).toContain('QUALOR_LOG_LEVEL');
  });

  it('validate prints the resolved config and exits 0', async () => {
    const root = tmp();
    writeTree(root, { 'qualor.yml': 'version: 1\nproject:\n  key: acme/app\n' });
    const c = captureIO({ cwd: root, env: { QUALOR_TOKEN: 'qlr_pat_x' } });
    expect(await main(['validate'], c.io)).toBe(0);
    expect(c.stdout()).toContain('key: acme/app');
    expect(c.stdout()).toContain('token: «redacted»');
    expect(c.stdout()).not.toContain('qlr_pat_x');
  });

  it('validate exits 2 on an invalid qualor.yml', async () => {
    const root = tmp();
    writeTree(root, { 'qualor.yml': 'version: 2\n' });
    const c = captureIO({ cwd: root });
    expect(await main(['validate'], c.io)).toBe(2);
    expect(c.stderr()).toContain('version');
  });

  describe('QUALOR_TOKEN_FD at start-up (FW6)', () => {
    const isOpen = (fd: number): boolean => {
      try {
        fstatSync(fd);
        return true;
      } catch {
        return false;
      }
    };
    const descriptor = (root: string): number => {
      writeTree(root, { '.token': 'qlr_prj_from_fd\n' });
      return openSync(path.join(root, '.token'), 'r');
    };

    it('closes the descriptor before any command runs, even one that fails on its qualor.yml', async () => {
      const root = tmp();
      writeTree(root, { 'qualor.yml': 'version: 2\n' });
      const fd = descriptor(root);
      const c = captureIO({ cwd: root, env: { QUALOR_TOKEN_FD: String(fd) } });
      expect(await main(['validate'], c.io)).toBe(2);
      expect(c.stderr()).toContain('version');
      expect(isOpen(fd)).toBe(false);
    });

    it('closes it for a command that reads no token, and keeps the token for one that does', async () => {
      const root = tmp();
      const fd = descriptor(root);
      const env = { QUALOR_TOKEN_FD: String(fd) };
      expect(await main(['version'], captureIO({ cwd: root, env }).io)).toBe(0);
      expect(isOpen(fd)).toBe(false);
      // The same process environment: a later read gets the token read at start-up.
      writeTree(root, { 'qualor.yml': 'version: 1\nproject:\n  key: acme/app\n' });
      const c = captureIO({ cwd: root, env });
      expect(await main(['validate'], c.io)).toBe(0);
      expect(c.stdout()).toContain('token: «redacted»');
    });

    it('a descriptor that cannot be read fails only a command that needs the token, with its own words', async () => {
      const root = tmp();
      writeTree(root, { 'qualor.yml': 'version: 1\nproject:\n  key: acme/app\n' });
      const env = { QUALOR_TOKEN_FD: 'three' };
      expect(await main(['version'], captureIO({ cwd: root, env }).io)).toBe(0);
      const c = captureIO({ cwd: root, env });
      expect(await main(['validate'], c.io)).toBe(2);
      expect(c.stderr()).toContain('QUALOR_TOKEN_FD must be a descriptor number of 3 or more');
    });
  });

  it('validate never leaks the token through a ${QUALOR_TOKEN} reference elsewhere in qualor.yml', async () => {
    const root = tmp();
    writeTree(root, { 'qualor.yml': 'version: 1\nproject:\n  version: ${QUALOR_TOKEN}\n' });
    const c = captureIO({ cwd: root, env: { QUALOR_TOKEN: 'qlr_pat_should_not_leak' } });
    expect(await main(['validate'], c.io)).toBe(0);
    expect(c.stdout()).not.toContain('qlr_pat_should_not_leak');
    expect(c.stderr()).toContain('refers to a secret variable and is not interpolated');
  });

  describe('qualor check hook fail-open & command dispatch (Review Focus #4)', () => {
    it('fails open with exit 0 and {"systemMessage":...} on stdout for invalid qualor.yml under claude-hook', async () => {
      const root = tmp();
      initRepo(root);
      writeTree(root, { 'qualor.yml': 'version: 1\n', 'src/a.ts': 'export const a = 1;\n' });
      commitAll(root, 'init');
      writeTree(root, { 'qualor.yml': 'version: 2\n' });

      const fakeToken = ['qlr', 'pat', 'secret', '123456'].join('_');
      const c = captureIO({
        cwd: root,
        env: { ...SCAN_TEST_ENV, QUALOR_TOKEN: fakeToken },
      });
      expect(await main(['check', '--format', 'claude-hook'], c.io)).toBe(0);
      expect(c.stderr()).toBe('');
      const parsed = JSON.parse(c.stdout().trim()) as { systemMessage?: string };
      expect(parsed.systemMessage).toBeDefined();
      expect(parsed.systemMessage).toContain('version');
      expect(parsed.systemMessage).not.toContain(fakeToken);
    });

    it('shows a failure in GitHub Copilot on stderr with exit 2, never to an agent nested in it', async () => {
      const root = tmp();
      initRepo(root);
      writeTree(root, { 'qualor.yml': 'version: 1\n', 'src/a.ts': 'export const a = 1;\n' });
      commitAll(root, 'init');
      writeTree(root, { 'qualor.yml': 'version: 2\n' });
      const run = async (stdin: object, ...flags: string[]) => {
        const stream = new PassThrough();
        stream.end(JSON.stringify(stdin));
        vi.spyOn(process, 'stdin', 'get').mockReturnValue(
          stream as unknown as typeof process.stdin,
        );
        const c = captureIO({ cwd: root, env: { ...SCAN_TEST_ENV, COPILOT_CLI: '1' } });
        const code = await main(['check', '--format', 'claude-hook', ...flags], c.io);
        vi.restoreAllMocks();
        return { code, stdout: c.stdout(), stderr: c.stderr() };
      };

      const copilot = await run({ session_id: 'a', stop_reason: 'end_turn' });
      expect(copilot.code).toBe(2);
      expect(copilot.stdout).toBe('');
      expect(copilot.stderr).toMatch(
        /^Qualor check failed \(failing open\): .*invalid qualor\.yml/,
      );

      const badFlag = await run(
        { session_id: 'a', stop_reason: 'end_turn' },
        '--min-severity=hgih',
      );
      expect(badFlag.code).toBe(2);
      expect(badFlag.stderr).toMatch(/^Qualor check failed \(failing open\): .*min-severity/);

      const nested = await run({ session_id: 'b' });
      expect(nested.code).toBe(0);
      expect(JSON.parse(nested.stdout)).toHaveProperty('systemMessage');
    });

    it('fails open with exit 0 and {"systemMessage":...} on bad flags under --format=claude-hook', async () => {
      const c = captureIO({ cwd: tmp(), env: SCAN_TEST_ENV });
      expect(await main(['check', '--format=claude-hook', '--no-such-flag'], c.io)).toBe(0);
      expect(c.stderr()).toBe('');
      const parsed = JSON.parse(c.stdout().trim()) as { systemMessage?: string };
      expect(parsed.systemMessage).toContain('--no-such-flag');
      expect(parsed.systemMessage).not.toContain('Usage:');
    });

    it('fails open with exit 0 and stderr warning under openhands-hook on invalid qualor.yml', async () => {
      const root = tmp();
      initRepo(root);
      writeTree(root, { 'qualor.yml': 'version: 1\n', 'src/a.ts': 'export const a = 1;\n' });
      commitAll(root, 'init');
      writeTree(root, { 'qualor.yml': 'version: 2\n' });

      const c = captureIO({ cwd: root, env: SCAN_TEST_ENV });
      expect(await main(['check', '--format', 'openhands-hook'], c.io)).toBe(0);
      expect(c.stdout()).toBe('');
      expect(c.stderr()).toContain('version');
    });

    it('fails open on non-git folder in hook mode, while text mode still exits 2', async () => {
      const nonGit = tmp();
      const hookCapture = captureIO({ cwd: nonGit, env: SCAN_TEST_ENV });
      expect(await main(['check', '--format', 'claude-hook'], hookCapture.io)).toBe(0);
      const parsed = JSON.parse(hookCapture.stdout().trim()) as { systemMessage?: string };
      expect(parsed.systemMessage).toMatch(/git work tree/i);

      const cliCapture = captureIO({ cwd: nonGit, env: SCAN_TEST_ENV });
      expect(await main(['check', '--format', 'text'], cliCapture.io)).toBe(2);
      expect(cliCapture.stderr()).toMatch(/git work tree/i);
    });

    it('exits 2 on invalid qualor.yml when --format is text', async () => {
      const root = tmp();
      initRepo(root);
      writeTree(root, { 'qualor.yml': 'version: 1\n', 'src/a.ts': 'export const a = 1;\n' });
      commitAll(root, 'init');
      writeTree(root, { 'qualor.yml': 'version: 2\n' });

      const c = captureIO({ cwd: root, env: SCAN_TEST_ENV });
      expect(await main(['check', '--format', 'text'], c.io)).toBe(2);
      expect(c.stderr()).toContain('version');
    });

    it('runs zero-change check cleanly via main without hanging on stdin', async () => {
      const root = tmp();
      initRepo(root);
      writeTree(root, { 'a.ts': 'export const x = 1;\n' });
      commitAll(root, 'init');

      const c = captureIO({ cwd: root, env: SCAN_TEST_ENV });
      expect(await main(['check', '--format', 'claude-hook'], c.io)).toBe(0);
      expect(c.stdout()).toBe('');
    });

    it('dispatches hook init and engines install subcommands', async () => {
      const dir = tmp();
      const hookCapture = captureIO({ cwd: dir });
      expect(await main(['hook', 'init', '--agent', 'claude', '--offline'], hookCapture.io)).toBe(
        0,
      );
      expect(existsSync(path.join(dir, '.claude', 'settings.json'))).toBe(true);
      expect(readFileSync(path.join(dir, '.claude', 'settings.json'), 'utf8')).toContain(
        'qualor check --format claude-hook',
      );

      const missingVsix = path.join(dir, 'missing.vsix');
      const installCapture = captureIO({ cwd: dir });
      expect(
        await main(['engines', 'install', '--from-file', missingVsix], installCapture.io),
      ).toBe(2);
      expect(installCapture.stderr()).toContain('--from-file');
    });
  });
});
