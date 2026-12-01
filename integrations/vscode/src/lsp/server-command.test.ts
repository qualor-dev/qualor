import { describe, expect, it } from 'vitest';
import { launchChanged } from './client-logic';
import { lspEnv, serverCommand, type ServerCommandInput } from './server-command';

function linux(over: Partial<ServerCommandInput> = {}): ServerCommandInput {
  return {
    extensionPath: '/ext',
    platform: 'linux',
    enginesPath: '',
    cliPath: '',
    trusted: true,
    workspaceFolders: ['/work/repo'],
    storageDir: '/storage',
    logFile: '/logs/lsp.log',
    env: { PATH: '/bin' },
    exists: (p) => p === '/ext/cli/qualor.mjs',
    testStub: null,
    nodePath: '/node',
    ...over,
  };
}

function windows(over: Partial<ServerCommandInput> = {}): ServerCommandInput {
  return linux({
    extensionPath: 'C:\\ext',
    platform: 'win32',
    workspaceFolders: ['e:\\repo'],
    storageDir: 'C:\\storage',
    logFile: 'C:\\logs\\lsp.log',
    exists: (p) => p === 'C:\\ext\\cli\\qualor.mjs',
    nodePath: 'C:\\vscode\\Code.exe',
    ...over,
  });
}

/** The LSP arguments; `node` (the editor's Node) is passed in a trusted workspace only. */
const tail = (engines: string, rules: string, log: string, node: string | null = '/node') => [
  'lsp',
  '--stdio',
  '--engines-dir',
  engines,
  '--rules-dir',
  rules,
  ...(node === null ? [] : ['--node', node]),
  '--log-file',
  log,
];

/** The bundled JavaScript CLI's arguments on Linux: the bundle, then the LSP arguments. */
const js = (engines: string, rules: string, log: string, node: string | null = '/node') => [
  '/ext/cli/qualor.mjs',
  ...tail(engines, rules, log, node),
];

describe('serverCommand', () => {
  it("runs the bundled JavaScript CLI on the editor's runtime with the bundled engines and rules", () =>
    expect(serverCommand(linux())).toEqual({
      ok: true,
      command: '/node',
      cli: 'bundledJs',
      env: { PATH: '/bin', QUALOR_TELEMETRY: 'false', ELECTRON_RUN_AS_NODE: '1' },
      args: js('/ext/engines', '/ext/rules', '/logs/lsp.log'),
    }));

  it("passes --node, the editor's Node, only in a trusted workspace", () => {
    const trusted = serverCommand(linux({ nodePath: '/editor/node' }));
    const untrusted = serverCommand(linux({ nodePath: '/editor/node', trusted: false }));
    if (!trusted.ok || !untrusted.ok) throw new Error('no command');
    expect(trusted.args).toEqual(js('/ext/engines', '/ext/rules', '/logs/lsp.log', '/editor/node'));
    expect(untrusted.args).toEqual(js('/ext/engines', '/ext/rules', '/logs/lsp.log', null));
    expect(untrusted.args).not.toContain('--node');
  });

  it('restarts the LSP when trust is granted: the launch command gains --node', () => {
    const untrusted = serverCommand(linux({ trusted: false }));
    const log = (): void => undefined;
    expect(launchChanged(untrusted, () => serverCommand(linux({ trusted: true })), log)).toBe(true);
    expect(launchChanged(untrusted, () => serverCommand(linux({ trusted: false })), log)).toBe(
      false,
    );
  });

  it('runs the JavaScript CLI on Windows with the editor, so no other program can be blocked', () => {
    const r = serverCommand(windows());
    expect(r).toMatchObject({ ok: true, command: 'C:\\vscode\\Code.exe', cli: 'bundledJs' });
    if (r.ok) {
      const node = 'C:\\vscode\\Code.exe';
      expect(r.args).toEqual([
        'C:\\ext\\cli\\qualor.mjs',
        ...tail('C:\\ext\\engines', 'C:\\ext\\rules', 'C:\\logs\\lsp.log', node),
      ]);
      expect(r.env.ELECTRON_RUN_AS_NODE).toBe('1');
    }
  });

  it('uses bin\\qualor.exe on Windows when the extension bundles only the binary', () => {
    const r = serverCommand(windows({ exists: (p) => p === 'C:\\ext\\bin\\qualor.exe' }));
    expect(r).toMatchObject({ ok: true, command: 'C:\\ext\\bin\\qualor.exe', cli: 'bundled' });
    if (r.ok) {
      const node = 'C:\\vscode\\Code.exe';
      expect(r.args).toEqual(tail('C:\\ext\\engines', 'C:\\ext\\rules', 'C:\\logs\\lsp.log', node));
      expect(r.env.ELECTRON_RUN_AS_NODE).toBeUndefined();
    }
  });

  it('uses qualor.enginesPath for the engines in a trusted workspace', () => {
    const r = serverCommand(linux({ enginesPath: '/opt/engines' }));
    expect(r).toMatchObject({ ok: true });
    if (r.ok) expect(r.args).toEqual(js('/opt/engines', '/ext/rules', '/logs/lsp.log'));
  });

  it('keeps the bundled engines in an untrusted workspace', () => {
    const r = serverCommand(linux({ enginesPath: '/work/repo/evil', trusted: false }));
    expect(r).toMatchObject({ ok: true });
    if (r.ok) expect(r.args).toEqual(js('/ext/engines', '/ext/rules', '/logs/lsp.log', null));
  });

  it('refuses an engines or CLI path inside a workspace folder, ignoring case on Windows', () => {
    expect(serverCommand(windows({ enginesPath: 'E:\\Repo\\tools' }))).toEqual({
      ok: false,
      reason: 'inside-workspace',
      message:
        'qualor.enginesPath is inside the workspace; Qualor runs only engines from outside it.',
    });
    expect(serverCommand(windows({ enginesPath: 'E:\\Repo' }))).toMatchObject({
      reason: 'inside-workspace',
    });
    expect(serverCommand(windows({ enginesPath: 'E:\\Repo2\\tools' }))).toMatchObject({
      ok: true,
    });
    expect(serverCommand(windows({ enginesPath: 'E:\\other\\..\\repo\\x' }))).toMatchObject({
      reason: 'inside-workspace',
    });
    expect(serverCommand(linux({ exists: () => false, cliPath: '/work/repo/bin/qualor' }))).toEqual(
      {
        ok: false,
        reason: 'inside-workspace',
        message: 'qualor.cliPath is inside the workspace; Qualor runs only a CLI from outside it.',
      },
    );
    expect(serverCommand(linux({ enginesPath: '/work/Repo/x' }))).toMatchObject({ ok: true });
  });

  it('refuses a Windows long-path spelling inside a workspace folder and a device path', () => {
    const L = String.raw`\\?\ `.trim();
    for (const p of [`${L}E:\\Repo\\bin`, `${L}e:/repo/bin`, '//?/E:/Repo/bin']) {
      expect(serverCommand(windows({ enginesPath: p }))).toMatchObject({
        reason: 'inside-workspace',
      });
    }
    expect(
      serverCommand(
        windows({
          workspaceFolders: [`${L}UNC\\srv\\share\\w`],
          enginesPath: '\\\\SRV\\share\\w\\x',
        }),
      ),
    ).toMatchObject({ reason: 'inside-workspace' });
    expect(serverCommand(windows({ enginesPath: `${L}D:\\engines` }))).toMatchObject({ ok: true });
    expect(serverCommand(windows({ enginesPath: '\\\\.\\C:\\engines' }))).toEqual({
      ok: false,
      reason: 'not-absolute',
      message: 'qualor.enginesPath must be a plain absolute path.',
    });
    expect(
      serverCommand(windows({ exists: () => false, cliPath: '\\\\.\\C:\\qualor.exe' })),
    ).toMatchObject({ message: 'qualor.cliPath must be a plain absolute path.' });
  });

  it('handles forward slashes and trailing separators on Windows', () => {
    expect(serverCommand(windows({ enginesPath: 'e:/repo/tools/' }))).toMatchObject({
      reason: 'inside-workspace',
    });
    expect(
      serverCommand(windows({ workspaceFolders: ['E:\\Repo\\'], enginesPath: 'e:\\repo' })),
    ).toMatchObject({ reason: 'inside-workspace' });
  });

  it('compares case-insensitively on macOS', () => {
    const mac = linux({
      platform: 'darwin',
      workspaceFolders: ['/Users/me/Repo'],
      enginesPath: '/users/me/repo/engines',
    });
    expect(serverCommand(mac)).toMatchObject({ reason: 'inside-workspace' });
  });

  it('honours qualor.cliPath in an untrusted workspace on the universal build', () => {
    const r = serverCommand(linux({ trusted: false, cliPath: '/usr/local/bin/qualor' }));
    expect(r).toMatchObject({ ok: true, command: '/usr/local/bin/qualor', cli: 'cliPath' });
  });

  it('checks qualor.enginesPath even with the test stub', () => {
    expect(serverCommand(linux({ testStub: '/stub.js', enginesPath: 'rel' }))).toMatchObject({
      ok: false,
      reason: 'not-absolute',
    });
  });

  it('refuses a relative path', () => {
    expect(serverCommand(linux({ enginesPath: 'engines' }))).toMatchObject({
      ok: false,
      reason: 'not-absolute',
    });
    expect(serverCommand(linux({ exists: () => false, cliPath: 'qualor' }))).toMatchObject({
      reason: 'not-absolute',
    });
  });

  it('on the universal build, starts the CLI named by qualor.cliPath with empty engine and rule folders', () => {
    const r = serverCommand(linux({ cliPath: '/usr/local/bin/qualor' }));
    expect(r).toMatchObject({ ok: true, command: '/usr/local/bin/qualor', cli: 'cliPath' });
    if (r.ok) {
      expect(r.args).toEqual(tail('/storage/no-engines', '/storage/no-rules', '/logs/lsp.log'));
      expect(r.env.ELECTRON_RUN_AS_NODE).toBeUndefined();
    }
  });

  it('on the universal build without qualor.cliPath, runs the JavaScript CLI on any platform', () => {
    for (const platform of ['linux', 'darwin', 'freebsd', 'aix'] as const) {
      const r = serverCommand(linux({ platform }));
      expect(r).toMatchObject({ ok: true, command: '/node', cli: 'bundledJs' });
      if (r.ok) expect(r.args).toEqual(js('/ext/engines', '/ext/rules', '/logs/lsp.log'));
    }
  });

  it('without a bundled CLI and without qualor.cliPath, says the extension has no CLI', () =>
    expect(serverCommand(linux({ exists: () => false }))).toEqual({
      ok: false,
      reason: 'no-cli',
      message:
        'This Qualor extension has no CLI. Reinstall it, or set qualor.cliPath to a Qualor CLI.',
    }));

  describe('which CLI runs: the test stub, qualor.cliPath, the JavaScript CLI, the binary (F5)', () => {
    const bundle = ['/ext/cli/qualor.mjs', '/ext/bin/qualor', '/ext/engines', '/ext/rules'];
    const platform = (over: Partial<ServerCommandInput> = {}) =>
      linux({ exists: (p) => bundle.includes(p), ...over });

    it('runs the test stub before qualor.cliPath and the bundled CLIs', () => {
      const r = serverCommand(platform({ testStub: '/stub.js', cliPath: '/opt/qualor' }));
      expect(r).toMatchObject({ ok: true, command: '/node', cli: 'stub' });
      if (r.ok) {
        expect(r.args).toEqual([
          '/stub.js',
          ...tail('/ext/engines', '/ext/rules', '/logs/lsp.log'),
        ]);
      }
    });

    it('runs qualor.cliPath instead of the bundled CLIs, with the bundled engines and rules', () => {
      const r = serverCommand(platform({ cliPath: '/opt/qualor' }));
      expect(r).toMatchObject({ ok: true, command: '/opt/qualor', cli: 'cliPath' });
      if (r.ok) {
        expect(r.args).toEqual(tail('/ext/engines', '/ext/rules', '/logs/lsp.log'));
        expect(r.env.ELECTRON_RUN_AS_NODE).toBeUndefined();
      }
    });

    it('gives qualor.cliPath the empty folder for a bundled folder that is missing', () => {
      const r = serverCommand(
        linux({ exists: (p) => p === '/ext/engines', cliPath: '/opt/qualor' }),
      );
      expect(r).toMatchObject({ ok: true, cli: 'cliPath' });
      if (r.ok) expect(r.args).toEqual(tail('/ext/engines', '/storage/no-rules', '/logs/lsp.log'));
    });

    it('uses qualor.enginesPath with qualor.cliPath in a trusted workspace only', () => {
      const own = serverCommand(platform({ cliPath: '/opt/qualor', enginesPath: '/opt/engines' }));
      expect(own).toMatchObject({ ok: true, cli: 'cliPath' });
      if (own.ok) expect(own.args).toEqual(tail('/opt/engines', '/ext/rules', '/logs/lsp.log'));
      const untrusted = serverCommand(
        platform({ cliPath: '/opt/qualor', enginesPath: '/opt/engines', trusted: false }),
      );
      if (untrusted.ok) {
        expect(untrusted.args).toEqual(tail('/ext/engines', '/ext/rules', '/logs/lsp.log', null));
      }
      expect(untrusted).toMatchObject({ ok: true, cli: 'cliPath' });
    });

    it('checks qualor.cliPath on a platform build too', () => {
      expect(serverCommand(platform({ cliPath: '/work/repo/bin/qualor' }))).toMatchObject({
        ok: false,
        reason: 'inside-workspace',
      });
      expect(serverCommand(platform({ cliPath: 'qualor' }))).toMatchObject({
        ok: false,
        reason: 'not-absolute',
      });
    });

    it('runs the JavaScript CLI without qualor.cliPath, before a bundled binary', () => {
      expect(serverCommand(platform())).toEqual({
        ok: true,
        command: '/node',
        cli: 'bundledJs',
        env: { PATH: '/bin', QUALOR_TELEMETRY: 'false', ELECTRON_RUN_AS_NODE: '1' },
        args: js('/ext/engines', '/ext/rules', '/logs/lsp.log'),
      });
    });

    it('runs the bundled binary when only bin/ exists, and refuses with neither', () => {
      const binary = (p: string) => p !== '/ext/cli/qualor.mjs' && bundle.includes(p);
      expect(serverCommand(linux({ exists: binary }))).toEqual({
        ok: true,
        command: '/ext/bin/qualor',
        cli: 'bundled',
        env: { PATH: '/bin', QUALOR_TELEMETRY: 'false' },
        args: tail('/ext/engines', '/ext/rules', '/logs/lsp.log'),
      });
      expect(serverCommand(linux({ exists: () => false }))).toMatchObject({
        ok: false,
        reason: 'no-cli',
      });
    });
  });

  it("runs the test stub with the editor's Node", () => {
    const r = serverCommand(linux({ testStub: '/stub.js', exists: () => false }));
    expect(r).toMatchObject({ ok: true, command: '/node' });
    if (r.ok) {
      expect(r.args[0]).toBe('/stub.js');
      expect(r.args.slice(1, 3)).toEqual(['lsp', '--stdio']);
      expect(r.env.ELECTRON_RUN_AS_NODE).toBe('1');
    }
  });
});

describe('lspEnv', () => {
  it('passes no QUALOR_ variable except QUALOR_TELEMETRY=false', () => {
    const env = lspEnv({
      PATH: '/bin',
      QUALOR_TOKEN: 'x',
      QUALOR_URL: 'y',
      QUALOR_TELEMETRY: 'true',
    });
    expect(Object.keys(env).filter((k) => k.startsWith('QUALOR_'))).toEqual(['QUALOR_TELEMETRY']);
    expect(env.QUALOR_TELEMETRY).toBe('false');
    expect(env.PATH).toBe('/bin');
  });

  it('drops undefined values and matches the prefix case-insensitively', () => {
    const env = lspEnv({ A: undefined, Qualor_Url: 'y', B: '1' });
    expect(env).toEqual({ B: '1', QUALOR_TELEMETRY: 'false' });
  });
});
