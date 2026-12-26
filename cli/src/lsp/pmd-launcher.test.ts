import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { DEAD_PROXY_PROPERTIES } from '../analyzers/jvm';
import type { ProcessResult } from '../analyzers/process';
import { fakeContext, probeCachingExec } from '../../test/analyzers';
import { PMD_EDITOR_JARS, PMD_MAIN_CLASS, editorPmdLaunch, pmdEngineProblem } from './pmd-launcher';

const made: string[] = [];
function tmp(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-pmd-launcher-test-'));
  made.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true });
});

function engines(skip?: string): string {
  const dir = tmp();
  const lib = path.join(dir, 'pmd', 'lib');
  mkdirSync(lib, { recursive: true });
  mkdirSync(path.join(dir, 'pmd', 'conf'), { recursive: true });
  writeFileSync(path.join(dir, 'pmd', 'conf', 'simplelogger.properties'), '');
  for (const jar of PMD_EDITOR_JARS) if (jar !== skip) writeFileSync(path.join(lib, jar), '');
  return dir;
}

function javaFile(): string {
  const file = path.join(tmp(), 'java');
  writeFileSync(file, '');
  return file;
}

function ctxPrinting(stderr: string, calls: string[] = []) {
  return fakeContext(tmp(), {
    exec: (command, args) => {
      calls.push([command, ...args].join(' '));
      return { exitCode: 0, timedOut: false, durationMs: 1, stdout: '', stderr };
    },
  });
}

describe('PMD_EDITOR_JARS', () => {
  it('lists the Java-only jars', () => {
    expect(PMD_EDITOR_JARS).toHaveLength(21);
    expect(new Set(PMD_EDITOR_JARS).size).toBe(21);
    expect(PMD_EDITOR_JARS).toContain('pmd-java-7.30.0.jar');
    expect(PMD_EDITOR_JARS).toContain('commons-io-2.22.0.jar');
    expect(PMD_EDITOR_JARS).toContain('jline-terminal-3.29.0.jar');
    expect(PMD_EDITOR_JARS).toContain('jline-native-3.29.0.jar');
    expect(PMD_EDITOR_JARS).toContain('xmlresolver-5.3.3-data.jar');
  });
});

describe('pmdEngineProblem', () => {
  it('is null when pmd/lib and the logger configuration are complete', () => {
    expect(pmdEngineProblem(engines())).toBeNull();
  });
  it('names a missing pmd/lib and a missing jar', () => {
    expect(pmdEngineProblem(tmp())).toBe('pmd/lib is not in the engines directory');
    expect(pmdEngineProblem(engines('asm-9.11.1.jar'))).toBe('pmd/lib lacks asm-9.11.1.jar');
  });
  it('names a missing simplelogger.properties', () => {
    const dir = engines();
    rmSync(path.join(dir, 'pmd', 'conf'), { recursive: true });
    expect(pmdEngineProblem(dir)).toBe(
      'pmd/conf/simplelogger.properties is not in the engines directory',
    );
  });
});

describe('editorPmdLaunch', () => {
  it('puts javaOpts before its own properties', async () => {
    const launch = await editorPmdLaunch({
      pmdDir: path.join(tmp(), 'pmd'),
      java: { path: javaFile() },
      javaOpts: ['-Xmx2g', '-Dx=1'],
    })(ctxPrinting('openjdk version "17.0.20" 2026-04-21'));
    const args = 'args' in launch ? launch.args : [];
    expect(args.slice(0, 2 + DEAD_PROXY_PROPERTIES.length)).toEqual([
      '-Xmx2g',
      '-Dx=1',
      ...DEAD_PROXY_PROPERTIES,
    ]);
  });

  it('starts Java with PMD classpath', async () => {
    const java = javaFile();
    const pmdDir = path.join(tmp(), 'pmd');
    const launch = await editorPmdLaunch({ pmdDir, java: { path: java } })(
      ctxPrinting('openjdk version "17.0.20" 2026-04-21'),
    );
    expect(launch).toEqual({
      command: java,
      args: [
        ...DEAD_PROXY_PROPERTIES,
        '-cp',
        `${path.join(pmdDir, 'conf')}${path.delimiter}${path.join(pmdDir, 'lib', '*')}`,
        PMD_MAIN_CLASS,
      ],
      env: {},
    });
  });

  it("builds the classpath with the platform's path rules, a drive or a UNC directory on Windows", async () => {
    const cases: [NodeJS.Platform, string, string][] = [
      ['win32', 'C:\\e\\pmd', 'C:\\e\\pmd\\conf;C:\\e\\pmd\\lib\\*'],
      [
        'win32',
        '\\\\server\\share\\engines\\pmd',
        '\\\\server\\share\\engines\\pmd\\conf;\\\\server\\share\\engines\\pmd\\lib\\*',
      ],
      ['linux', '/e/pmd', '/e/pmd/conf:/e/pmd/lib/*'],
    ];
    for (const [platform, pmdDir, classpath] of cases) {
      const launch = await editorPmdLaunch({ pmdDir, java: { path: javaFile() }, platform })(
        ctxPrinting('openjdk version "21" 2023-09-19'),
      );
      expect(launch, pmdDir).toMatchObject({ args: expect.arrayContaining([classpath]) });
    }
  });

  it('skips PMD below Java 17 and reports a missing version or Java', async () => {
    const old = javaFile();
    const pmdDir = tmp();
    expect(
      await editorPmdLaunch({ pmdDir, java: { path: old } })(
        ctxPrinting('java version "1.8.0_391"'),
      ),
    ).toEqual({ skip: `PMD needs Java 17 or newer; ${old} is Java 8` });
    const mute = javaFile();
    expect(await editorPmdLaunch({ pmdDir, java: { path: mute } })(ctxPrinting(''))).toEqual({
      unavailable: `${mute} printed no Java version`,
    });
    expect(await editorPmdLaunch({ pmdDir, java: { reason: 'nope' } })(ctxPrinting(''))).toEqual({
      skip: 'nope',
    });
  });

  it("probes through the runner's probe cache: a java that answered is probed once", async () => {
    const java = javaFile();
    const calls: { line: string; reuse: boolean | undefined }[] = [];
    const ctx = fakeContext(tmp(), {
      exec: probeCachingExec((command, args, options) => {
        calls.push({ line: [command, ...args].join(' '), reuse: options.reuse });
        return answered('openjdk version "17.0.20"');
      }),
    });
    const launch = editorPmdLaunch({ pmdDir: tmp(), java: { path: java } });
    expect(await launch(ctx)).toMatchObject({ command: java });
    expect(await launch(ctx)).toMatchObject({ command: java });
    expect(calls).toEqual([{ line: `${java} -version`, reuse: true }]);
  });

  it('probes the same java again after a cancelled, timed-out or failed probe', async () => {
    const java = javaFile();
    const quiet = { exitCode: null, durationMs: 1, stdout: '', stderr: '' };
    const answers: ProcessResult[] = [
      { ...quiet, timedOut: false, cancelled: true },
      { ...quiet, timedOut: true },
      { ...quiet, timedOut: false, spawnError: 'spawn EACCES', spawnErrorCode: 'EACCES' },
      { ...answered('No Java runtime present, requesting install.'), exitCode: 1 },
      answered('openjdk version "21" 2023-09-19'),
    ];
    let calls = 0;
    const ctx = fakeContext(tmp(), {
      exec: probeCachingExec(() => {
        calls++;
        return answers.shift() ?? answered('');
      }),
    });
    const launch = editorPmdLaunch({ pmdDir: tmp(), java: { path: java } });
    for (let i = 0; i < 4; i++) {
      expect(await launch(ctx), `probe ${i + 1}`).toEqual({
        unavailable: `${java} printed no Java version`,
      });
    }
    expect(await launch(ctx)).toMatchObject({ command: java });
    expect(calls).toBe(5);
  });
});

/** A probe that exited 0 and printed `stderr`, as `java -version` prints its version. */
function answered(stderr: string): ProcessResult {
  return { exitCode: 0, timedOut: false, durationMs: 1, stdout: '', stderr };
}
