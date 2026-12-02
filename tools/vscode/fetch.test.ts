import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { fetchPinned, redirectTarget } from './fetch';

const sha = (b: Buffer): string => createHash('sha256').update(b).digest('hex');
const ASSET_URL =
  'https://github.com/opengrep/opengrep/releases/download/v9.9.9/opengrep_osx_arm64';
const pinned = Buffer.from('the pinned bytes');

let dir = '';
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const cache = (): string => (dir = mkdtempSync(path.join(tmpdir(), 'qualor-fetch-')));

describe('fetchPinned', () => {
  it('returns bytes whose SHA-256 is the pin and caches them under that hash', async () => {
    const cacheDir = cache();
    const data = await fetchPinned({
      url: ASSET_URL,
      sha256: sha(pinned),
      pinName: 'OPENGREP_SHA256_DARWIN_ARM64',
      cacheDir,
      get: () => Promise.resolve(pinned),
    });
    expect(data.equals(pinned)).toBe(true);
    expect(existsSync(path.join(cacheDir, sha(pinned)))).toBe(true);
    expect(readdirSync(cacheDir)).toEqual([sha(pinned)]);
  });

  it('refuses other bytes, naming the asset and the pin, and caches nothing', async () => {
    const cacheDir = cache();
    const run = fetchPinned({
      url: ASSET_URL,
      sha256: '0f5bc3de' + '0'.repeat(56),
      pinName: 'OPENGREP_SHA256_DARWIN_ARM64',
      cacheDir,
      get: () => Promise.resolve(pinned),
    });
    await expect(run).rejects.toThrow(
      /opengrep_osx_arm64: SHA-256 [0-9a-f]{64} is not OPENGREP_SHA256_DARWIN_ARM64 \(0f5bc3de…\) of tools\/analyzers\/install\.sh: upstream replaced the file or the pin is wrong/,
    );
    expect(readdirSync(cacheDir)).toEqual([]);
  });

  it('tries a failed download again, three times in all', async () => {
    let calls = 0;
    const flaky = (): Promise<Buffer> => {
      calls += 1;
      return calls < 3 ? Promise.reject(new TypeError('fetch failed')) : Promise.resolve(pinned);
    };
    const data = await fetchPinned({
      url: ASSET_URL,
      sha256: sha(pinned),
      pinName: 'OPENGREP_SHA256_DARWIN_ARM64',
      cacheDir: cache(),
      get: flaky,
      retryDelayMs: 0,
    });
    expect(data.equals(pinned)).toBe(true);
    expect(calls).toBe(3);
  });

  it('gives up after the third failed download with its error', async () => {
    let calls = 0;
    const down = (): Promise<Buffer> => {
      calls += 1;
      return Promise.reject(new TypeError(`fetch failed ${calls}`));
    };
    const run = fetchPinned({
      url: ASSET_URL,
      sha256: sha(pinned),
      pinName: 'OPENGREP_SHA256_DARWIN_ARM64',
      cacheDir: cache(),
      get: down,
      retryDelayMs: 0,
    });
    await expect(run).rejects.toThrow('fetch failed 3');
    expect(calls).toBe(3);
  });

  it('does not download again when the bytes do not match the pin', async () => {
    let calls = 0;
    const run = fetchPinned({
      url: ASSET_URL,
      sha256: '2'.repeat(64),
      pinName: 'OPENGREP_SHA256_DARWIN_ARM64',
      cacheDir: cache(),
      get: () => {
        calls += 1;
        return Promise.resolve(pinned);
      },
      retryDelayMs: 0,
    });
    await expect(run).rejects.toThrow(/upstream replaced the file or the pin is wrong/);
    expect(calls).toBe(1);
  });

  it('names the file that holds the pin when it is not install.sh', async () => {
    const run = fetchPinned({
      url: ASSET_URL,
      sha256: '1'.repeat(64),
      pinName: 'JSIGN_SHA256',
      pinFile: 'tools/release/authenticode.ts',
      cacheDir: cache(),
      get: () => Promise.resolve(pinned),
    });
    await expect(run).rejects.toThrow(
      /is not JSIGN_SHA256 \(11111111…\) of tools\/release\/authenticode\.ts: upstream/,
    );
  });

  it('replaces a cached copy whose hash no longer matches', async () => {
    const cacheDir = cache();
    writeFileSync(path.join(cacheDir, sha(pinned)), 'something else');
    let calls = 0;
    const data = await fetchPinned({
      url: ASSET_URL,
      sha256: sha(pinned),
      pinName: 'X',
      cacheDir,
      get: () => {
        calls += 1;
        return Promise.resolve(pinned);
      },
    });
    expect(calls).toBe(1);
    expect(data.equals(pinned)).toBe(true);
    expect(readdirSync(cacheDir)).toEqual([sha(pinned)]);
  });

  it('uses a good cached copy without downloading', async () => {
    const cacheDir = cache();
    writeFileSync(path.join(cacheDir, sha(pinned)), pinned);
    const data = await fetchPinned({
      url: ASSET_URL,
      sha256: sha(pinned),
      pinName: 'X',
      cacheDir,
      get: () => Promise.reject(new Error('no network in tests')),
    });
    expect(data.equals(pinned)).toBe(true);
  });
});

describe('redirectTarget', () => {
  it('follows https only, five hops at most', () => {
    expect(redirectTarget('https://a.example/x', 'https://b.example/y', 1)).toBe(
      'https://b.example/y',
    );
    expect(() => redirectTarget('https://a.example/x', 'http://b.example/y', 1)).toThrow(
      'redirect to http: refused',
    );
    expect(redirectTarget('https://a.example/x', 'https://b.example/y', 5)).toBe(
      'https://b.example/y',
    );
    expect(() => redirectTarget('https://a.example/x', 'https://b.example/y', 6)).toThrow(
      'more than 5 redirects',
    );
    expect(redirectTarget('https://a.example/d/x', '../z', 1)).toBe('https://a.example/z');
  });
});
