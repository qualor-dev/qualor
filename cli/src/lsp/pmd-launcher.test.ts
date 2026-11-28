import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { DEAD_PROXY_PROPERTIES } from '../analyzers/jvm';
import { fakeContext } from '../../test/analyzers';
import {
  PMD_EDITOR_JARS,
  PMD_MAIN_CLASS,
  editorPmdLaunch,
  pmdEngineProblem,
  resetJavaProbeCacheForTests,
} from './pmd-launcher';

const made: string[] = [];
function tmp(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-pmd-launcher-test-'));
  made.push(dir);
  return dir;
}
afterEach(() => {
  resetJavaProbeCacheForTests();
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
    expect(PMD_EDITOR_JARS).toHaveLength(19);
    expect(new Set(PMD_EDITOR_JARS).size).toBe(19);
    expect(PMD_EDITOR_JARS).toContain('pmd-java-7.27.0.jar');
    expect(PMD_EDITOR_JARS).toContain('jline-3.21.0.jar');
    expect(PMD_EDITOR_JARS).toContain('xmlresolver-5.3.3-data.jar');
  });
});

describe('pmdEngineProblem', () => {
  it('is null when pmd/lib and the logger configuration are complete', () => {
    expect(pmdEngineProblem(engines())).toBeNull();
  });
  it('names a missing pmd/lib and a missing jar', () => {
    expect(pmdEngineProblem(tmp())).toBe('pmd/lib is not in the engines directory');
    expect(pmdEngineProblem(engines('asm-9.10.1.jar'))).toBe('pmd/lib lacks asm-9.10.1.jar');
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

  it('builds a Windows classpath from a Windows directory', async () => {
    const launch = await editorPmdLaunch({
      pmdDir: 'C:\\e\\pmd',
      java: { path: javaFile() },
    })(ctxPrinting('openjdk version "21" 2023-09-19'));
    expect(launch).toMatchObject({
      args: expect.arrayContaining(['C:\\e\\pmd\\conf;C:\\e\\pmd\\lib\\*']),
    });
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

  it('probes each java path and mtime once', async () => {
    const java = javaFile();
    const calls: string[] = [];
    const ctx = ctxPrinting('openjdk version "17.0.20"', calls);
    const launch = editorPmdLaunch({ pmdDir: tmp(), java: { path: java } });
    await launch(ctx);
    await launch(ctx);
    expect(calls).toEqual([`${java} -version`]);
  });
});
