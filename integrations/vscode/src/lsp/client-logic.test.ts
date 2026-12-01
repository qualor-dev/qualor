import { describe, expect, it } from 'vitest';
import {
  blockedStartMessage,
  closeAction,
  launchChanged,
  mergeConfiguration,
  otherSections,
  sameLaunch,
  STOPPED_AFTER_CRASHES,
  versionRefusal,
} from './client-logic';
import { RestartPolicy } from './restart-policy';
import type { ServerCommand } from './server-command';

describe('workspace/configuration', () => {
  const items = [
    { scopeUri: 'file:///a', section: 'qualor' },
    { scopeUri: 'file:///a', section: 'editor' },
    { scopeUri: 'file:///b', section: 'qualor' },
    { section: 'files.exclude' },
  ];

  it('passes every section but qualor to the default handler, in request order', () => {
    expect(otherSections(items)).toEqual([
      { scopeUri: 'file:///a', section: 'editor' },
      { section: 'files.exclude' },
    ]);
  });

  it('answers qualor per folder and keeps the other answers in their places', () => {
    const settingsFor = (scopeUri: string | undefined): unknown => ({ folder: scopeUri });
    expect(mergeConfiguration(items, ['editor of a', 'excludes'], settingsFor)).toEqual([
      { folder: 'file:///a' },
      'editor of a',
      { folder: 'file:///b' },
      'excludes',
    ]);
  });

  it('answers null for an item the default handler left out', () => {
    expect(mergeConfiguration(items, ['editor of a'], () => 'q')).toEqual([
      'q',
      'editor of a',
      'q',
      null,
    ]);
  });
});

describe('versionRefusal (E11)', () => {
  it('refuses a qualor.cliPath CLI with another major.minor', () => {
    expect(versionRefusal({ cli: 'cliPath', expectVersion: '1.2.0', serverVersion: '1.1.4' })).toBe(
      "Qualor's analysis stopped: qualor.cliPath runs Qualor 1.1.4, and this extension (1.2.0) needs 1.2.x.",
    );
  });

  it('accepts a qualor.cliPath CLI with the same major.minor', () => {
    expect(
      versionRefusal({ cli: 'cliPath', expectVersion: '1.2.0', serverVersion: '1.2.5' }),
    ).toBeNull();
  });

  it('does not check the bundled CLIs or the test stub', () => {
    for (const cli of ['bundledJs', 'bundled', 'stub'] as const) {
      expect(versionRefusal({ cli, expectVersion: '1.2.0', serverVersion: '1.1.4' })).toBeNull();
      expect(versionRefusal({ cli, expectVersion: '1.2.0', serverVersion: undefined })).toBeNull();
    }
  });
});

describe('closeAction', () => {
  const counting = (): { policy: { onClosed(): 'restart' | 'stop' }; calls: () => number } => {
    let n = 0;
    return {
      policy: {
        onClosed: () => {
          n += 1;
          return 'restart';
        },
      },
      calls: () => n,
    };
  };

  it('ignores a client that is no longer the current one, without counting a crash', () => {
    const { policy, calls } = counting();
    expect(closeAction({ current: false, stopped: false, policy })).toBe('ignore');
    expect(calls()).toBe(0);
  });

  it('ignores a close after a stop, without counting a crash', () => {
    const { policy, calls } = counting();
    expect(closeAction({ current: true, stopped: true, policy })).toBe('ignore');
    expect(calls()).toBe(0);
  });

  it('restarts the current client four times in the window, then stops', () => {
    const policy = new RestartPolicy(() => 0);
    const actions = [1, 2, 3, 4, 5].map(() =>
      closeAction({ current: true, stopped: false, policy }),
    );
    expect(actions).toEqual(['restart', 'restart', 'restart', 'restart', 'stop']);
    expect(STOPPED_AFTER_CRASHES).toBe("Qualor's analysis stopped after it crashed 5 times.");
  });
});

describe('sameLaunch', () => {
  const run = (args: string[], over: Partial<Extract<ServerCommand, { ok: true }>> = {}) =>
    ({
      ok: true,
      command: '/ext/bin/qualor',
      args,
      env: { QUALOR_TELEMETRY: 'false' },
      cli: 'bundled',
      ...over,
    }) satisfies ServerCommand;
  const refused = (message: string): ServerCommand => ({ ok: false, reason: 'no-cli', message });
  const bundled = ['lsp', '--stdio', '--engines-dir', '/ext/engines'];

  it('is the same launch when the command and its arguments are', () => {
    expect(sameLaunch(run(bundled), run([...bundled]))).toBe(true);
    // The environment is the editor's own: a difference there does not restart.
    expect(sameLaunch(run(bundled), run(bundled, { env: { PATH: '/bin' } }))).toBe(true);
  });

  it('is another launch when the engines folder, the command or the CLI kind changes', () => {
    expect(sameLaunch(run(bundled), run(['lsp', '--stdio', '--engines-dir', '/mine']))).toBe(false);
    expect(sameLaunch(run(bundled), run(bundled, { command: '/opt/qualor' }))).toBe(false);
    expect(sameLaunch(run(bundled), run(bundled, { cli: 'cliPath' }))).toBe(false);
  });

  it('compares a refusal by its message, and a refusal with a launch as different', () => {
    expect(sameLaunch(refused('no CLI'), refused('no CLI'))).toBe(true);
    expect(sameLaunch(refused('no CLI'), refused('other'))).toBe(false);
    expect(sameLaunch(refused('no CLI'), run(bundled))).toBe(false);
    expect(sameLaunch(null, run(bundled))).toBe(false);
  });
});

describe('launchChanged', () => {
  const command = (engines: string): ServerCommand => ({
    ok: true,
    command: '/ext/bin/qualor',
    args: ['lsp', '--stdio', '--engines-dir', engines],
    env: {},
    cli: 'bundled',
  });

  it('logs a launch command that cannot be built, message only, and keeps the running LSP', () => {
    const logged: string[] = [];
    const error = new Error("EACCES: permission denied, mkdir '/storage/no-engines'");
    const changed = launchChanged(
      command('/ext/engines'),
      () => {
        throw error;
      },
      (line) => logged.push(line),
    );
    expect(changed).toBe(false);
    expect(logged).toEqual([
      "Qualor did not apply the changed settings: EACCES: permission denied, mkdir '/storage/no-engines'",
    ]);
    // The message only: no stack frame.
    expect(logged.join('\n')).not.toContain('    at ');
  });

  it('restarts only for another launch', () => {
    const log = (): void => undefined;
    expect(launchChanged(command('/a'), () => command('/a'), log)).toBe(false);
    expect(launchChanged(command('/a'), () => command('/b'), log)).toBe(true);
    expect(launchChanged(null, () => command('/a'), log)).toBe(true);
  });
});

describe('blockedStartMessage', () => {
  const exe = { command: 'C:\\ext\\bin\\qualor.exe', cli: 'bundled' } as const;
  const message =
    'Windows blocked qualor.exe (Smart App Control or an application control policy), so Qualor does not run in this editor.';

  it('names the program when spawn failed with UNKNOWN for an existing file on Windows', () => {
    const error = Object.assign(new Error('spawn UNKNOWN'), { code: 'UNKNOWN' });
    expect(blockedStartMessage(error, exe, 'win32', () => true)).toBe(message);
    const own = { command: 'D:\\tools\\qualor.exe', cli: 'cliPath' } as const;
    expect(blockedStartMessage(error, own, 'win32', () => true)).toBe(message);
  });

  it('also reads the message when there is no code', () => {
    expect(blockedStartMessage(new Error('spawn UNKNOWN'), exe, 'win32', () => true)).toBe(message);
    expect(blockedStartMessage(new Error('spawn EUNKNOWN'), exe, 'win32', () => true)).toBe(
      message,
    );
  });

  it('is null for ENOENT, on another platform and for a missing file', () => {
    const missing = Object.assign(new Error('spawn qualor ENOENT'), { code: 'ENOENT' });
    const blocked = Object.assign(new Error('spawn UNKNOWN'), { code: 'UNKNOWN' });
    expect(blockedStartMessage(missing, exe, 'win32', () => true)).toBeNull();
    expect(blockedStartMessage(blocked, exe, 'linux', () => true)).toBeNull();
    expect(blockedStartMessage(blocked, exe, 'win32', () => false)).toBeNull();
  });

  it("is null for the JavaScript CLI and the test stub: their program is the editor's runtime", () => {
    const blocked = Object.assign(new Error('spawn UNKNOWN'), { code: 'UNKNOWN' });
    for (const cli of ['bundledJs', 'stub'] as const) {
      const editor = { command: 'C:\\vscode\\Code.exe', cli };
      expect(blockedStartMessage(blocked, editor, 'win32', () => true)).toBeNull();
    }
  });
});
