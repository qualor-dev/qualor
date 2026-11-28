import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { findGo, findJava, goCaches, parseJavaFeature } from './toolchains';

const made: string[] = [];
function tmp(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-toolchains-test-'));
  made.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true });
});

const win = process.platform === 'win32';
function touchBin(home: string, name: 'java' | 'go'): string {
  const file = path.join(home, 'bin', win ? `${name}.exe` : name);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, '');
  return file;
}
function pathOf(...dirs: string[]): string {
  return dirs.join(path.delimiter);
}

/**
 * `home/bin/<target's name>` resolving to `target`: a file link, else (Windows without the right
 * to make one) `home/bin` a junction to `target`'s directory.
 */
function linkBin(home: string, target: string): void {
  const bin = path.join(home, 'bin');
  try {
    mkdirSync(bin, { recursive: true });
    symlinkSync(target, path.join(bin, path.basename(target)), 'file');
  } catch {
    rmSync(bin, { recursive: true, force: true });
    symlinkSync(path.dirname(target), bin, 'junction');
  }
}

/** Whether this host lets `linkBin` make either link. */
const canLink = ((): boolean => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-toolchains-link-'));
  try {
    const target = path.join(dir, 'target', 'bin', 'tool');
    mkdirSync(path.dirname(target), { recursive: true });
    writeFileSync(target, '');
    linkBin(path.join(dir, 'home'), target);
    return realpathSync(path.join(dir, 'home', 'bin', 'tool')) === realpathSync(target);
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();

describe('findJava and findGo', () => {
  it('refuses a JAVA_HOME or GOROOT inside a workspace folder and skips PATH entries inside one', () => {
    const repo = tmp();
    const outside = tmp();
    const folders = [{ root: repo, uri: 'file:///repo' }];
    const inside = path.join(repo, 'jdk');
    touchBin(inside, 'java');
    touchBin(inside, 'go');
    const out = touchBin(outside, 'java');
    const outGo = touchBin(outside, 'go');

    expect(findJava({ JAVA_HOME: inside }, folders)).toEqual({
      reason:
        'JAVA_HOME lies inside the workspace folder file:///repo; the editor never runs a Java from a repository',
    });
    expect(
      findJava({ PATH: pathOf(path.join(inside, 'bin'), path.join(outside, 'bin')) }, folders),
    ).toEqual({ path: out });
    expect(findJava({}, folders)).toEqual({
      reason: 'PMD needs Java 17 or newer: set JAVA_HOME or put java on PATH',
    });

    expect(findGo({ GOROOT: inside }, folders)).toEqual({
      reason:
        'GOROOT lies inside the workspace folder file:///repo; the editor never runs a Go toolchain from a repository',
    });
    expect(
      findGo({ PATH: pathOf(path.join(inside, 'bin'), path.join(outside, 'bin')) }, folders),
    ).toEqual({ path: outGo });
    expect(findGo({}, folders)).toEqual({
      reason: 'staticcheck and go vet need the Go toolchain: set GOROOT or put go on PATH',
    });
  });

  it.skipIf(!canLink)(
    'refuses a JAVA_HOME or GOROOT outside the folders whose bin/<tool> resolves into one',
    () => {
      const repo = tmp();
      const folders = [{ root: repo, uri: 'file:///repo' }];
      const planted = path.join(repo, 'sdk');
      const other = tmp();
      touchBin(other, 'java');
      touchBin(other, 'go');
      for (const [tool, homeVar, find, kind] of [
        ['java', 'JAVA_HOME', findJava, 'Java'],
        ['go', 'GOROOT', findGo, 'Go toolchain'],
      ] as const) {
        const home = tmp();
        linkBin(home, touchBin(planted, tool));
        expect(find({ [homeVar]: home, PATH: path.join(other, 'bin') }, folders), tool).toEqual({
          reason: `${homeVar} lies inside the workspace folder file:///repo; the editor never runs a ${kind} from a repository`,
        });
      }
    },
  );

  it('uses JAVA_HOME outside the folders before PATH', () => {
    const repo = tmp();
    const home = tmp();
    const other = tmp();
    const java = touchBin(home, 'java');
    touchBin(other, 'java');
    expect(
      findJava({ JAVA_HOME: home, PATH: path.join(other, 'bin') }, [{ root: repo, uri: 'u' }]),
    ).toEqual({ path: java });
  });

  it.skipIf(!win)('builds the Windows lookup: java.exe only, Path read case-insensitively', () => {
    const home = tmp();
    mkdirSync(path.join(home, 'bin'), { recursive: true });
    writeFileSync(path.join(home, 'bin', 'java.cmd'), '');
    expect(findJava({ Path: path.join(home, 'bin') }, [], 'win32')).toEqual({
      reason: 'PMD needs Java 17 or newer: set JAVA_HOME or put java on PATH',
    });
    const exe = touchBin(home, 'java');
    expect(findJava({ pAtH: path.join(home, 'bin') }, [], 'win32')).toEqual({ path: exe });
  });
});

describe('goCaches', () => {
  const work = path.join(os.tmpdir(), 'qualor-work');

  it('builds the Windows classpath and cache paths', () => {
    expect(goCaches({ LOCALAPPDATA: 'C:\\Users\\dev\\AppData\\Local' }, [], work, 'win32')).toEqual(
      {
        GOCACHE: 'C:\\Users\\dev\\AppData\\Local\\go-build',
        STATICCHECK_CACHE: 'C:\\Users\\dev\\AppData\\Local\\staticcheck',
      },
    );
  });

  it('uses the platform cache directory', () => {
    expect(goCaches({ HOME: '/Users/dev' }, [], work, 'darwin')).toEqual({
      GOCACHE: '/Users/dev/Library/Caches/go-build',
      STATICCHECK_CACHE: '/Users/dev/Library/Caches/staticcheck',
    });
    expect(goCaches({ XDG_CACHE_HOME: '/x/cache', HOME: '/home/d' }, [], work, 'linux')).toEqual({
      GOCACHE: '/x/cache/go-build',
      STATICCHECK_CACHE: '/x/cache/staticcheck',
    });
    expect(goCaches({ XDG_CACHE_HOME: 'rel', HOME: '/home/d' }, [], work, 'linux')).toEqual({
      GOCACHE: '/home/d/.cache/go-build',
      STATICCHECK_CACHE: '/home/d/.cache/staticcheck',
    });
  });

  it('keeps an absolute cache outside every folder and falls back otherwise', () => {
    const repo = tmp();
    const outside = tmp();
    const folders = [{ root: repo, uri: 'u' }];
    const host = process.platform;
    const env = { HOME: '/home/d', LOCALAPPDATA: path.join(tmp(), 'cache') };
    const kept = goCaches(
      { ...env, GOCACHE: path.join(outside, 'gc'), STATICCHECK_CACHE: path.join(outside, 'sc') },
      folders,
      work,
      host,
    );
    expect(kept).toEqual({
      GOCACHE: path.join(outside, 'gc'),
      STATICCHECK_CACHE: path.join(outside, 'sc'),
    });
    const fallback = goCaches(env, folders, work, host);
    for (const own of [path.join(repo, 'gc'), 'relative/gc', 'off']) {
      expect(
        goCaches({ ...env, GOCACHE: own, STATICCHECK_CACHE: own }, folders, work, host),
      ).toEqual(fallback);
    }
  });

  it('falls back to the work directory with no user cache directory', () => {
    expect(goCaches({}, [], work, 'win32')).toEqual({
      GOCACHE: path.join(work, 'go-build'),
      STATICCHECK_CACHE: path.join(work, 'staticcheck'),
    });
    expect(goCaches({}, [], work, 'darwin').GOCACHE).toBe(path.join(work, 'go-build'));
    expect(goCaches({}, [], work, 'linux').STATICCHECK_CACHE).toBe(path.join(work, 'staticcheck'));
  });
});

describe('parseJavaFeature', () => {
  it('reads the feature release', () => {
    expect(parseJavaFeature('openjdk version "17.0.20" 2026-04-21')).toBe(17);
    expect(parseJavaFeature('java version "1.8.0_391"')).toBe(8);
    expect(parseJavaFeature('openjdk version "21" 2023-09-19')).toBe(21);
    expect(parseJavaFeature('')).toBeNull();
  });
});
