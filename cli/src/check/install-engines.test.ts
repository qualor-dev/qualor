import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import * as fs from 'node:fs';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { hostname, tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { crc32, deflateRawSync } from 'node:zlib';
import { describe, expect, it, vi } from 'vitest';
import { captureIO } from '../../test/io';
import { useTempDirs, writeTree } from '../../test/tmp';
import { EXIT } from '../errors';
import { silentLogger } from '../log';
import {
  currentPlatformTarget,
  defaultEngineCacheDir,
  extractEnginesFromVsix,
  installEngines,
  MAX_VSIX_ENTRIES,
  MAX_VSIX_UNCOMPRESSED_BYTES,
  processSpace,
  reclaimStaleLock,
  runEnginesInstall,
} from './install-engines';

vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof fs>();
  return {
    ...actual,
    rmSync: vi.fn(actual.rmSync),
  };
});

function canCreateDirLinks(): boolean {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-install-link-probe-'));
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

const tempDir = useTempDirs();

/** The id of a process that has ended. */
const endedPid = (): number => spawnSync(process.execPath, ['-e', '']).pid;

interface TestZipEntry {
  name: string;
  data: Buffer;
  deflate?: boolean;
  madeBy?: number;
  externalAttr?: number;
  overrideUncompressedSize?: number;
}

function buildZip(entries: readonly TestZipEntry[]): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const method = entry.deflate ? 8 : 0;
    const payload = entry.deflate ? deflateRawSync(entry.data) : entry.data;
    const crc = crc32(entry.data);
    const uncompressedSize = entry.overrideUncompressedSize ?? entry.data.length;

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(uncompressedSize, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);

    localParts.push(local, payload);

    const cd = Buffer.alloc(46 + nameBuf.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(entry.madeBy ?? 20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0x0800, 8);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(payload.length, 20);
    cd.writeUInt32LE(uncompressedSize, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(entry.externalAttr ?? 0, 38);
    cd.writeUInt32LE(offset, 42);
    nameBuf.copy(cd, 46);

    cdParts.push(cd);
    offset += local.length + payload.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function unixAttr(mode: number): number {
  return ((mode & 0o177777) << 16) >>> 0;
}

function makeSampleVsix(): Buffer {
  return buildZip([
    { name: 'extension.vsixmanifest', data: Buffer.from('<PackageManifest/>') },
    { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
    { name: 'extension/package.json', data: Buffer.from('{"name":"qualor-vscode"}') },
    { name: 'extension/dist/extension.js', data: Buffer.from('console.log("hi");') },
    {
      name: 'extension/engines/ruff',
      data: Buffer.from('#!/bin/sh\necho ruff\n'),
      deflate: true,
      madeBy: 0x0314,
      externalAttr: unixAttr(0o100755),
    },
    {
      name: 'extension/engines/manifest.json',
      data: Buffer.from('{"qualor":"1.2.3"}'),
      deflate: true,
      madeBy: 0x0314,
      externalAttr: unixAttr(0o100644),
    },
    {
      name: 'extension/engines/sonarjs/worker.mjs',
      data: Buffer.from('export {};\n'),
    },
    {
      name: 'extension/rules/manifest.json',
      data: Buffer.from('{"version":"2026.1.1"}'),
      deflate: true,
    },
    {
      name: 'extension/rules/rules/js/test.yml',
      data: Buffer.from('rules: []\n'),
    },
    {
      name: 'extension/THIRD-PARTY-NOTICES.txt',
      data: Buffer.from('Notices\n'),
      deflate: true,
    },
  ]);
}

function makeSigningBundle(sumsBytes: Uint8Array) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }) as string;
  const digest = createHash('sha256').update(sumsBytes).digest('base64');
  const signature = sign('sha256', sumsBytes, privateKey).toString('base64');
  const bundle = JSON.stringify({
    mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
    messageSignature: {
      messageDigest: { algorithm: 'SHA2_256', digest },
      signature,
    },
  });
  return { publicKeyPem, bundle };
}

describe('currentPlatformTarget', () => {
  it('maps all five supported platform/arch pairs and returns null otherwise', () => {
    expect(currentPlatformTarget('win32', 'x64')).toBe('win32-x64');
    expect(currentPlatformTarget('darwin', 'arm64')).toBe('darwin-arm64');
    expect(currentPlatformTarget('darwin', 'x64')).toBe('darwin-x64');
    expect(currentPlatformTarget('linux', 'x64')).toBe('linux-x64');
    expect(currentPlatformTarget('linux', 'arm64')).toBe('linux-arm64');

    expect(currentPlatformTarget('win32', 'arm64')).toBeNull();
    expect(currentPlatformTarget('linux', 'ia32')).toBeNull();
    expect(currentPlatformTarget('freebsd', 'x64')).toBeNull();
  });
});

describe('defaultEngineCacheDir', () => {
  it('uses platform-standard cache directories and validates version', () => {
    expect(
      defaultEngineCacheDir(
        '1.2.3',
        { XDG_CACHE_HOME: '/var/cache/user', HOME: '/home/alice' },
        'linux',
      ),
    ).toBe('/var/cache/user/qualor/engines/1.2.3');
    expect(
      defaultEngineCacheDir(
        '1.2.3',
        { XDG_CACHE_HOME: 'relative/path', HOME: '/home/alice' },
        'linux',
      ),
    ).toBe('/home/alice/.cache/qualor/engines/1.2.3');
    expect(defaultEngineCacheDir('1.2.3', { HOME: '/Users/alice' }, 'darwin')).toBe(
      '/Users/alice/Library/Caches/Qualor/engines/1.2.3',
    );
    expect(
      defaultEngineCacheDir('1.2.3', { LocalAppData: 'C:\\Users\\alice\\AppData\\Local' }, 'win32'),
    ).toBe('C:\\Users\\alice\\AppData\\Local\\Qualor\\engines\\1.2.3');

    expect(() => defaultEngineCacheDir('../evil', { HOME: '/home/alice' }, 'linux')).toThrow();
    expect(() => defaultEngineCacheDir('1.2/3', { HOME: '/home/alice' }, 'linux')).toThrow();
  });
});

describe('extractEnginesFromVsix', () => {
  it('extracts only engines/, rules/, and THIRD-PARTY-NOTICES.txt, writes .complete.json, and restores Unix mode', () => {
    const parent = tempDir();
    const destDir = path.join(parent, 'cache-1.2.3');
    const vsix = makeSampleVsix();
    const vsixSha256 = createHash('sha256').update(vsix).digest('hex');

    extractEnginesFromVsix(vsix, destDir, {
      version: '1.2.3',
      target: 'linux-x64',
      vsixSha256,
    });

    expect(readFileSync(path.join(destDir, 'engines', 'ruff'), 'utf8')).toBe(
      '#!/bin/sh\necho ruff\n',
    );
    expect(readFileSync(path.join(destDir, 'engines', 'sonarjs', 'worker.mjs'), 'utf8')).toBe(
      'export {};\n',
    );
    expect(readFileSync(path.join(destDir, 'rules', 'rules', 'js', 'test.yml'), 'utf8')).toBe(
      'rules: []\n',
    );
    expect(readFileSync(path.join(destDir, 'THIRD-PARTY-NOTICES.txt'), 'utf8')).toBe('Notices\n');

    expect(existsSync(path.join(destDir, 'package.json'))).toBe(false);
    expect(existsSync(path.join(destDir, 'dist'))).toBe(false);
    expect(existsSync(path.join(destDir, 'extension.vsixmanifest'))).toBe(false);

    const complete = JSON.parse(readFileSync(path.join(destDir, '.complete.json'), 'utf8')) as {
      version: string;
      target: string;
      vsixSha256: string;
    };
    expect(complete.version).toBe('1.2.3');
    expect(complete.target).toBe('linux-x64');
    expect(complete.vsixSha256).toBe(vsixSha256);

    if (process.platform !== 'win32') {
      expect(statSync(path.join(destDir, 'engines', 'ruff')).mode & 0o777).toBe(0o755);
      expect(statSync(path.join(destDir, 'engines', 'manifest.json')).mode & 0o777).toBe(0o644);
    }
  });

  it.each([
    ['zip-slip', 'extension/engines/../../evil'],
    ['absolute path', '/etc/passwd'],
    ['backslash traversal', 'extension\\engines\\..\\evil'],
    ['Windows drive path', 'C:evil.txt'],
    ['double slash', 'extension/engines//ruff'],
  ])('rejects %s (%s) without creating staging dir or .complete.json', (_label, badName) => {
    const parent = tempDir();
    const destDir = path.join(parent, 'staging');
    const vsix = buildZip([
      { name: 'extension/engines/ruff', data: Buffer.from('ok') },
      { name: 'extension/rules/manifest.json', data: Buffer.from('{}') },
      { name: badName, data: Buffer.from('evil') },
    ]);

    expect(() =>
      extractEnginesFromVsix(vsix, destDir, {
        version: '1.2.3',
        target: 'linux-x64',
        vsixSha256: 'a'.repeat(64),
      }),
    ).toThrow();
    expect(existsSync(destDir)).toBe(false);
    expect(existsSync(path.join(destDir, '.complete.json'))).toBe(false);
  });

  it('rejects Unix symlinks (mode 0o120000) without writing anything', () => {
    const parent = tempDir();
    const destDir = path.join(parent, 'staging');
    const vsix = buildZip([
      { name: 'extension/engines/ruff', data: Buffer.from('ok') },
      { name: 'extension/rules/manifest.json', data: Buffer.from('{}') },
      {
        name: 'extension/engines/link',
        data: Buffer.from('/etc/passwd'),
        madeBy: 0x0314,
        externalAttr: unixAttr(0o120777),
      },
    ]);

    expect(() =>
      extractEnginesFromVsix(vsix, destDir, {
        version: '1.2.3',
        target: 'linux-x64',
        vsixSha256: 'a'.repeat(64),
      }),
    ).toThrow(/symbolic link|symlink/i);
    expect(existsSync(destDir)).toBe(false);
  });

  it('rejects entry count > MAX_VSIX_ENTRIES without writing anything', () => {
    const parent = tempDir();
    const destDir = path.join(parent, 'staging');
    const entries: TestZipEntry[] = [
      { name: 'extension/engines/ruff', data: Buffer.from('x') },
      { name: 'extension/rules/manifest.json', data: Buffer.from('{}') },
    ];
    for (let i = entries.length; i <= MAX_VSIX_ENTRIES; i++) {
      entries.push({ name: `extension/dist/f${i}.txt`, data: Buffer.alloc(0) });
    }
    const vsix = buildZip(entries);

    expect(() =>
      extractEnginesFromVsix(vsix, destDir, {
        version: '1.2.3',
        target: 'linux-x64',
        vsixSha256: 'a'.repeat(64),
      }),
    ).toThrow();
    expect(existsSync(destDir)).toBe(false);
  });

  it('rejects declared uncompressed size > MAX_VSIX_UNCOMPRESSED_BYTES and lying deflate bombs', () => {
    const parent = tempDir();
    const destDir1 = path.join(parent, 'staging1');
    const declaredBomb = buildZip([
      {
        name: 'extension/engines/ruff',
        data: Buffer.from('tiny'),
        overrideUncompressedSize: MAX_VSIX_UNCOMPRESSED_BYTES + 1,
      },
      { name: 'extension/rules/manifest.json', data: Buffer.from('{}') },
    ]);
    expect(() =>
      extractEnginesFromVsix(declaredBomb, destDir1, {
        version: '1.2.3',
        target: 'linux-x64',
        vsixSha256: 'a'.repeat(64),
      }),
    ).toThrow();
    expect(existsSync(destDir1)).toBe(false);

    const destDir2 = path.join(parent, 'staging2');
    const lyingBomb = buildZip([
      {
        name: 'extension/engines/ruff',
        data: Buffer.alloc(4096, 0x41),
        deflate: true,
        overrideUncompressedSize: 10,
      },
      { name: 'extension/rules/manifest.json', data: Buffer.from('{}') },
    ]);
    expect(() =>
      extractEnginesFromVsix(lyingBomb, destDir2, {
        version: '1.2.3',
        target: 'linux-x64',
        vsixSha256: 'a'.repeat(64),
      }),
    ).toThrow();
    expect(existsSync(destDir2)).toBe(false);
  });

  it('rejects a universal VSIX with no engines/ or rules/', () => {
    const parent = tempDir();
    const destDir = path.join(parent, 'staging');
    const universal = buildZip([
      { name: 'extension/package.json', data: Buffer.from('{}') },
      { name: 'extension/THIRD-PARTY-NOTICES.txt', data: Buffer.from('x') },
    ]);
    expect(() =>
      extractEnginesFromVsix(universal, destDir, {
        version: '1.2.3',
        target: 'linux-x64',
        vsixSha256: 'a'.repeat(64),
      }),
    ).toThrow();
    expect(existsSync(destDir)).toBe(false);
  });
});

describe('installEngines', () => {
  it('downloads, verifies Cosign bundle + SHA-256, caches atomically, and hits cache on second call', async () => {
    const cacheRoot = tempDir();
    const destDir = path.join(cacheRoot, '1.2.3');
    const vsix = makeSampleVsix();
    const vsixSha256 = createHash('sha256').update(vsix).digest('hex');
    const vsixAssetName = 'qualor-vscode-1.2.3-linux-x64.vsix';
    const sumsBytes = Buffer.from(`${vsixSha256}  ${vsixAssetName}\n`, 'utf8');
    const { publicKeyPem, bundle } = makeSigningBundle(sumsBytes);

    let bufferCalls = 0;
    let fileCalls = 0;
    const seenUrls: string[] = [];

    const downloadBuffer = async (o: { url: URL }) => {
      bufferCalls++;
      seenUrls.push(o.url.href);
      if (o.url.pathname.endsWith('/SHA256SUMS')) return sumsBytes;
      if (o.url.pathname.endsWith('/SHA256SUMS.bundle')) return Buffer.from(bundle, 'utf8');
      throw new Error(`unexpected URL ${o.url.href}`);
    };
    const downloadFile = async (o: { url: URL; destPath: string }) => {
      fileCalls++;
      seenUrls.push(o.url.href);
      expect(o.url.pathname.endsWith(`/${vsixAssetName}`)).toBe(true);
      mkdirSync(path.dirname(o.destPath), { recursive: true });
      writeFileSync(o.destPath, vsix);
      return { bytes: vsix.length, sha256: vsixSha256 };
    };

    const first = await installEngines({
      version: '1.2.3',
      destDir,
      platform: 'linux',
      arch: 'x64',
      publicKeyPem,
      downloadBuffer: downloadBuffer as never,
      downloadFile: downloadFile as never,
      log: silentLogger,
    });

    expect(first).toEqual({
      dir: destDir,
      enginesDir: path.join(destDir, 'engines'),
      rulesDir: path.join(destDir, 'rules'),
      cached: false,
    });
    expect(bufferCalls).toBe(2);
    expect(fileCalls).toBe(1);
    expect(seenUrls).toEqual([
      'https://github.com/qualor-dev/qualor/releases/download/v1.2.3/SHA256SUMS',
      'https://github.com/qualor-dev/qualor/releases/download/v1.2.3/SHA256SUMS.bundle',
      `https://github.com/qualor-dev/qualor/releases/download/v1.2.3/${vsixAssetName}`,
    ]);
    expect(readdirSync(cacheRoot)).toEqual(['1.2.3']);
    expect(existsSync(path.join(destDir, '.complete.json'))).toBe(true);

    const second = await installEngines({
      version: '1.2.3',
      destDir,
      platform: 'linux',
      arch: 'x64',
      publicKeyPem,
      downloadBuffer: (async () => {
        throw new Error('must not call network when cached');
      }) as never,
      downloadFile: (async () => {
        throw new Error('must not call network when cached');
      }) as never,
      log: silentLogger,
    });
    expect(second).toEqual({
      dir: destDir,
      enginesDir: path.join(destDir, 'engines'),
      rulesDir: path.join(destDir, 'rules'),
      cached: true,
    });
  });

  it('rejects invalid Cosign bundle before downloading VSIX and leaves no cache or .install.lock', async () => {
    const cacheRoot = tempDir();
    const destDir = path.join(cacheRoot, '1.2.3');
    const sumsBytes = Buffer.from(
      `${'a'.repeat(64)}  qualor-vscode-1.2.3-linux-x64.vsix\n`,
      'utf8',
    );
    const signer = makeSigningBundle(sumsBytes);
    const verifier = makeSigningBundle(sumsBytes);

    await expect(
      installEngines({
        version: '1.2.3',
        destDir,
        platform: 'linux',
        arch: 'x64',
        publicKeyPem: verifier.publicKeyPem,
        downloadBuffer: (async (o: { url: URL }) =>
          o.url.pathname.endsWith('.bundle')
            ? Buffer.from(signer.bundle, 'utf8')
            : sumsBytes) as never,
        downloadFile: (async () => {
          throw new Error('should not download VSIX if bundle fails');
        }) as never,
        log: silentLogger,
      }),
    ).rejects.toThrow(/cosign/i);

    expect(readdirSync(cacheRoot)).toEqual([]);
    expect(existsSync(destDir)).toBe(false);
    expect(existsSync(path.join(cacheRoot, '.install.lock'))).toBe(false);
  });

  it('rejects tampered VSIX SHA-256 and leaves no cache, staging dir, or .install.lock', async () => {
    const cacheRoot = tempDir();
    const destDir = path.join(cacheRoot, '1.2.3');
    const vsix = makeSampleVsix();
    const wrongSha = '0'.repeat(64);
    const sumsBytes = Buffer.from(`${wrongSha}  qualor-vscode-1.2.3-linux-x64.vsix\n`, 'utf8');
    const { publicKeyPem, bundle } = makeSigningBundle(sumsBytes);

    await expect(
      installEngines({
        version: '1.2.3',
        destDir,
        platform: 'linux',
        arch: 'x64',
        publicKeyPem,
        downloadBuffer: (async (o: { url: URL }) =>
          o.url.pathname.endsWith('.bundle') ? Buffer.from(bundle, 'utf8') : sumsBytes) as never,
        downloadFile: (async (o: { destPath: string }) => {
          mkdirSync(path.dirname(o.destPath), { recursive: true });
          writeFileSync(o.destPath, vsix);
          return { bytes: vsix.length, sha256: 'bad' };
        }) as never,
        log: silentLogger,
      }),
    ).rejects.toThrow(/sha-?256/i);

    expect(readdirSync(cacheRoot)).toEqual([]);
    expect(existsSync(destDir)).toBe(false);
    expect(existsSync(path.join(cacheRoot, '.install.lock'))).toBe(false);
  });

  it('supports --from-file extraction with zero network calls', async () => {
    const work = tempDir();
    const vsixPath = path.join(work, 'local.vsix');
    const destDir = path.join(work, 'cache', '1.2.3');
    writeFileSync(vsixPath, makeSampleVsix());

    const result = await installEngines({
      version: '1.2.3',
      destDir,
      fromFile: vsixPath,
      platform: 'linux',
      arch: 'x64',
      downloadBuffer: (async () => {
        throw new Error('network forbidden');
      }) as never,
      downloadFile: (async () => {
        throw new Error('network forbidden');
      }) as never,
      log: silentLogger,
    });

    expect(result.cached).toBe(false);
    expect(existsSync(path.join(result.enginesDir, 'ruff'))).toBe(true);
    expect(existsSync(path.join(result.rulesDir, 'manifest.json'))).toBe(true);
    expect(existsSync(path.join(work, 'cache', '.install.lock'))).toBe(false);
  });

  it('recovers a stale .install.lock older than 5 minutes and cleans up after completion', async () => {
    const cacheRoot = tempDir();
    const destDir = path.join(cacheRoot, '1.2.3');
    const lockPath = path.join(cacheRoot, '.install.lock');
    writeFileSync(lockPath, JSON.stringify({ pid: 999999, token: 'dead', createdAt: 1 }));
    const sixMinutesAgo = new Date(Date.now() - 6 * 60 * 1000);
    utimesSync(lockPath, sixMinutesAgo, sixMinutesAgo);
    expect(lstatSync(lockPath).isFile()).toBe(true);

    const vsixPath = path.join(cacheRoot, 'local.vsix');
    writeFileSync(vsixPath, makeSampleVsix());

    const res = await installEngines({
      version: '1.2.3',
      destDir,
      fromFile: vsixPath,
      platform: 'linux',
      arch: 'x64',
      log: silentLogger,
    });

    expect(res.cached).toBe(false);
    expect(existsSync(lockPath)).toBe(false);
    expect(existsSync(path.join(destDir, '.complete.json'))).toBe(true);
  });

  it('does not delete a fresh live .install.lock replaced before hard-link or fallback reclamation', () => {
    const dir = tempDir();
    const lockPath = path.join(dir, '.install.lock');
    const staleToken = JSON.stringify({ pid: 111, token: 'dead', createdAt: 1 });
    const liveToken = JSON.stringify({ pid: 222, token: 'live', createdAt: Date.now() });
    writeFileSync(lockPath, staleToken);
    const sixMinutesAgo = new Date(Date.now() - 6 * 60 * 1000);
    utimesSync(lockPath, sixMinutesAgo, sixMinutesAgo);

    // Case 1: Between noticing the stale lock and calling link(), Process B removed it and wrote liveToken.
    const outcomeAfterSwap = reclaimStaleLock(lockPath, staleToken, (from, to) => {
      writeFileSync(from, liveToken);
      copyFileSync(from, to);
    });
    expect(outcomeAfterSwap).toBe('wait');
    expect(readFileSync(lockPath, 'utf8')).toBe(liveToken);
    expect(readdirSync(dir)).toEqual(['.install.lock']);

    // Case 2: Post-link swap (lock replaced after link() was created) leaves live lock intact.
    writeFileSync(lockPath, staleToken);
    utimesSync(lockPath, sixMinutesAgo, sixMinutesAgo);
    const outcomePostLinkSwap = reclaimStaleLock(lockPath, staleToken, (from, to) => {
      copyFileSync(from, to);
      utimesSync(to, sixMinutesAgo, sixMinutesAgo);
      writeFileSync(from, liveToken);
    });
    expect(outcomePostLinkSwap).toBe('wait');
    expect(readFileSync(lockPath, 'utf8')).toBe(liveToken);
    expect(readdirSync(dir)).toEqual(['.install.lock']);

    // Case 3: Same race on the non-hardlink fallback (when link throws EPERM/ENOTSUP).
    const epermLink = () => {
      throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' });
    };
    writeFileSync(lockPath, liveToken);
    expect(reclaimStaleLock(lockPath, staleToken, epermLink)).toBe('wait');
    expect(readFileSync(lockPath, 'utf8')).toBe(liveToken);
    expect(readdirSync(dir)).toEqual(['.install.lock']);

    // Case 4: Fallback also refuses to remove a lock with matching content whose mtime is fresh.
    writeFileSync(lockPath, staleToken);
    expect(reclaimStaleLock(lockPath, staleToken, epermLink)).toBe('wait');
    expect(readFileSync(lockPath, 'utf8')).toBe(staleToken);
    expect(readdirSync(dir)).toEqual(['.install.lock']);

    // Case 5: Fallback reclaims a verified genuine stale lock cleanly.
    utimesSync(lockPath, sixMinutesAgo, sixMinutesAgo);
    expect(reclaimStaleLock(lockPath, staleToken, epermLink)).toBe('retry');
    expect(readdirSync(dir)).toEqual([]);

    // Case 6: EPERM from link() falls back on all platforms and reclaims stale lock cleanly.
    const rawEpermLink = () => {
      throw Object.assign(new Error('EPERM'), { code: 'EPERM' });
    };
    writeFileSync(lockPath, staleToken);
    utimesSync(lockPath, sixMinutesAgo, sixMinutesAgo);
    expect(reclaimStaleLock(lockPath, staleToken, rawEpermLink)).toBe('retry');
    expect(readdirSync(dir)).toEqual([]);

    // Case 7: Windows EBUSY from link() returns 'wait' without removing the lock.
    const ebusyLink = () => {
      throw Object.assign(new Error('EBUSY'), { code: 'EBUSY' });
    };
    writeFileSync(lockPath, staleToken);
    utimesSync(lockPath, sixMinutesAgo, sixMinutesAgo);
    expect(reclaimStaleLock(lockPath, staleToken, ebusyLink, 'win32')).toBe('wait');
    expect(readdirSync(dir)).toEqual(['.install.lock']);
  });

  it('tolerates backup rmSync failure after swapIntoPlace succeeds and replaces dangling symlinks', async () => {
    const work = tempDir();
    const cacheRoot = path.join(work, 'cache');
    const destDir = path.join(cacheRoot, '1.2.3');
    const vsixPath = path.join(work, 'local.vsix');
    writeFileSync(vsixPath, makeSampleVsix());
    mkdirSync(destDir, { recursive: true });
    writeFileSync(path.join(destDir, 'old.txt'), 'stale');

    const mockRmSync = vi.mocked(fs.rmSync);
    const originalImpl = mockRmSync.getMockImplementation();
    mockRmSync.mockImplementation(((target: fs.PathLike, ...rest: unknown[]) => {
      if (String(target).includes('.old-')) {
        throw Object.assign(new Error('EPERM: backup dir locked'), { code: 'EPERM' });
      }
      return (originalImpl as (...args: unknown[]) => unknown)?.(target, ...rest);
    }) as typeof fs.rmSync);

    try {
      const res = await installEngines({
        version: '1.2.3',
        destDir,
        fromFile: vsixPath,
        platform: 'linux',
        arch: 'x64',
        log: silentLogger,
      });
      expect(res.cached).toBe(false);
      expect(existsSync(path.join(destDir, '.complete.json'))).toBe(true);
      expect(existsSync(path.join(destDir, 'old.txt'))).toBe(false);
    } finally {
      if (originalImpl) mockRmSync.mockImplementation(originalImpl);
      else mockRmSync.mockReset();
    }

    if (canCreateDirLinks()) {
      const danglingDest = path.join(cacheRoot, '1.2.4');
      const goneTarget = path.join(work, 'vanished-target');
      mkdirSync(goneTarget);
      symlinkSync(goneTarget, danglingDest, process.platform === 'win32' ? 'junction' : 'dir');
      rmSync(goneTarget, { recursive: true, force: true });

      const res2 = await installEngines({
        version: '1.2.4',
        destDir: danglingDest,
        fromFile: vsixPath,
        platform: 'linux',
        arch: 'x64',
        log: silentLogger,
      });
      expect(res2.cached).toBe(false);
      expect(lstatSync(danglingDest).isSymbolicLink()).toBe(false);
      expect(existsSync(path.join(danglingDest, '.complete.json'))).toBe(true);
    }
  });

  it(
    'takes over at once from an install that was killed on this machine, and removes what it left',
    { timeout: 10_000 },
    async () => {
      const work = tempDir();
      const cacheRoot = path.join(work, 'cache');
      const pid = endedPid();
      writeTree(cacheRoot, {
        '.install.lock': JSON.stringify({ pid, space: processSpace(), token: 'a', createdAt: 1 }),
        [`.download-1.2.3-${pid}-a.vsix`]: 'half',
        [`.staging-1.2.3-${pid}-a/engines/ruff`]: 'half',
      });
      const vsixPath = path.join(work, 'local.vsix');
      writeFileSync(vsixPath, makeSampleVsix());

      await installEngines({
        version: '1.2.3',
        destDir: path.join(cacheRoot, '1.2.3'),
        fromFile: vsixPath,
        platform: 'linux',
        arch: 'x64',
        log: silentLogger,
      });

      expect(readdirSync(cacheRoot)).toEqual(['1.2.3']);
    },
  );

  it('leaves a new lock alone unless its owner ran among the same processes and has ended', () => {
    const lockPath = path.join(tempDir(), '.install.lock');
    const outcome = (owner: object) => {
      const content = JSON.stringify({ token: 'a', createdAt: Date.now(), ...owner });
      writeFileSync(lockPath, content);
      return reclaimStaleLock(lockPath, content);
    };
    const pid = endedPid();
    const space = processSpace();
    expect(outcome({ pid: process.pid, space })).toBe('wait');
    expect(outcome({ pid, space: `${space} other` })).toBe('wait');
    expect(outcome({ pid })).toBe('wait');
    expect(outcome({ pid, space: null })).toBe('wait');
    expect(outcome({ pid, space })).toBe('retry');
  });

  it('tells containers of one name apart: each has its own process ids', () => {
    const space = processSpace();
    expect(space).toContain(hostname());
    if (process.platform === 'linux') {
      expect(space).toContain(readlinkSync('/proc/self/ns/pid'));
      expect(space).toContain(readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim());
    }
  });

  it('says once that it waits for another install', async () => {
    const work = tempDir();
    const cacheRoot = path.join(work, 'cache');
    const lockPath = path.join(cacheRoot, '.install.lock');
    writeTree(cacheRoot, {
      '.install.lock': JSON.stringify({ pid: process.pid, space: processSpace(), token: 'a' }),
    });
    const vsixPath = path.join(work, 'local.vsix');
    writeFileSync(vsixPath, makeSampleVsix());
    const lines: string[] = [];
    setTimeout(() => rmSync(lockPath), 450);

    await installEngines({
      version: '1.2.3',
      destDir: path.join(cacheRoot, '1.2.3'),
      fromFile: vsixPath,
      platform: 'linux',
      arch: 'x64',
      log: { ...silentLogger, info: (line: string) => lines.push(line) },
    });

    expect(lines).toEqual(['waiting for another Qualor process that installs the engines']);
  });

  // Windows ends a cancelled job without a signal: there the next install finds that the owner is gone.
  it.skipIf(process.platform === 'win32')(
    'removes its lock and its half download when the job is cancelled',
    { timeout: 30_000 },
    async () => {
      const work = tempDir();
      const cacheRoot = path.join(work, 'cache');
      const sums = Buffer.from(`${'0'.repeat(64)}  qualor-vscode-1.2.3-linux-x64.vsix\n`, 'utf8');
      const { publicKeyPem, bundle } = makeSigningBundle(sums);
      const script = path.join(work, 'install.mjs');
      writeFileSync(
        script,
        `import { writeFileSync } from 'node:fs';
        const { installEngines } = await import(${JSON.stringify(new URL('./install-engines.ts', import.meta.url).href)});
        const log = { debug() {}, info() {}, warn() {}, error() {} };
        await installEngines({
          version: '1.2.3', destDir: ${JSON.stringify(path.join(cacheRoot, '1.2.3'))},
          platform: 'linux', arch: 'x64', publicKeyPem: ${JSON.stringify(publicKeyPem)}, log,
          downloadBuffer: async (o) => Buffer.from(o.url.pathname.endsWith('.bundle')
            ? ${JSON.stringify(bundle)} : ${JSON.stringify(sums.toString('utf8'))}),
          downloadFile: (o) => {
            writeFileSync(o.destPath, 'half');
            console.log('downloading');
            return new Promise((resolve) => setTimeout(resolve, 60_000));
          },
        });`,
      );
      const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href;
      const child = spawn(process.execPath, ['--import', tsx, script], {
        stdio: ['ignore', 'pipe', 'inherit'],
      });
      const ended = new Promise((resolve) => child.once('exit', resolve));
      await new Promise((resolve) => child.stdout.once('data', resolve));
      expect(readdirSync(cacheRoot)).toHaveLength(2);
      child.kill('SIGTERM');

      expect(await ended).toBe(143);
      expect(readdirSync(cacheRoot)).toEqual([]);
    },
  );

  it('serializes concurrent installEngines callers racing on a stale .install.lock', async () => {
    const cacheRoot = tempDir();
    const destDir = path.join(cacheRoot, '1.2.3');
    const lockPath = path.join(cacheRoot, '.install.lock');
    writeFileSync(lockPath, JSON.stringify({ pid: 999999, token: 'dead', createdAt: 1 }));
    const sixMinutesAgo = new Date(Date.now() - 6 * 60 * 1000);
    utimesSync(lockPath, sixMinutesAgo, sixMinutesAgo);

    const vsix = makeSampleVsix();
    const vsixSha256 = createHash('sha256').update(vsix).digest('hex');
    const vsixAssetName = 'qualor-vscode-1.2.3-linux-x64.vsix';
    const sumsBytes = Buffer.from(`${vsixSha256}  ${vsixAssetName}\n`, 'utf8');
    const { publicKeyPem, bundle } = makeSigningBundle(sumsBytes);

    let downloads = 0;
    const downloadBuffer = async (o: { url: URL }) => {
      await new Promise((resolve) => setTimeout(resolve, 40));
      if (o.url.pathname.endsWith('/SHA256SUMS')) {
        downloads++;
        return sumsBytes;
      }
      if (o.url.pathname.endsWith('/SHA256SUMS.bundle')) return Buffer.from(bundle, 'utf8');
      throw new Error(`unexpected URL ${o.url.href}`);
    };
    const downloadFile = async (o: { destPath: string }) => {
      await new Promise((resolve) => setTimeout(resolve, 40));
      mkdirSync(path.dirname(o.destPath), { recursive: true });
      writeFileSync(o.destPath, vsix);
      return { bytes: vsix.length, sha256: vsixSha256 };
    };

    const opts = {
      version: '1.2.3',
      destDir,
      platform: 'linux' as const,
      arch: 'x64',
      publicKeyPem,
      downloadBuffer: downloadBuffer as never,
      downloadFile: downloadFile as never,
      log: silentLogger,
    };

    const [first, second] = await Promise.all([installEngines(opts), installEngines(opts)]);
    expect(downloads).toBe(1);
    expect([first.cached, second.cached].sort()).toEqual([false, true]);
    expect(readdirSync(cacheRoot)).toEqual(['1.2.3']);
  });
});

describe('runEnginesInstall', () => {
  it('installs from --from-file and prints destination on stdout', async () => {
    const work = tempDir();
    const vsixPath = path.join(work, 'local.vsix');
    const destDir = path.join(work, 'out');
    writeTree(work, {});
    writeFileSync(vsixPath, makeSampleVsix());

    const cap = captureIO({ cwd: work, env: {} });
    const code = await runEnginesInstall(
      { version: '1.2.3', dir: destDir, fromFile: vsixPath },
      cap.io,
      silentLogger,
    );

    expect(code).toBe(EXIT.OK);
    expect(cap.stdout()).toContain(destDir);
    expect(existsSync(path.join(destDir, '.complete.json'))).toBe(true);
  });

  it('rejects missing --from-file with EXIT.USAGE', async () => {
    const work = tempDir();
    const cap = captureIO({ cwd: work, env: {} });
    await expect(
      runEnginesInstall({ fromFile: path.join(work, 'missing.vsix') }, cap.io, silentLogger),
    ).rejects.toMatchObject({ exitCode: EXIT.USAGE });
  });
});
