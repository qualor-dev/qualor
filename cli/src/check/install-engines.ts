import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  type Stats,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { inflateRawSync } from 'node:zlib';
import { within } from '../analyzers/binary';
import { trackWorkDir, untrackWorkDir, withEmergencyCleanup } from '../analyzers/runner';
import { CliError, EXIT, type ExitCode } from '../errors';
import { VERSION } from '../index';
import type { CliIO } from '../io';
import type { Logger } from '../log';
import { pidAlive } from '../pid';
import { parseSha256Sums, verifyCosignBundle, verifySha256File } from './cosign-verify';
import {
  DEFAULT_DOWNLOAD_TIMEOUT_MS,
  DownloadError,
  downloadToBuffer,
  downloadToFile,
  MAX_DOWNLOAD_BYTES,
} from './download';
import { trustedDownloadCa } from './download-ca';
import type { EnginesInstallFlags } from './types';

export const MAX_VSIX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024;
export const MAX_VSIX_ENTRIES = 50_000;

export type PlatformTarget =
  'win32-x64' | 'darwin-arm64' | 'darwin-x64' | 'linux-x64' | 'linux-arm64';

const DEFAULT_RELEASE_BASE_URL = 'https://github.com/qualor-dev/qualor/releases/download';
const MAX_SUMS_BYTES = 1024 * 1024;
const STALE_LOCK_MS = 5 * 60 * 1000;
const LOCK_POLL_MS = 100;
const SAFE_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/;

const END_OF_DIRECTORY = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
const LOCAL_HEADER_SIGNATURE = 0x04034b50;
const CENTRAL_ENTRY_SIGNATURE = 0x02014b50;
const OS_UNIX = 3;
const OS_OSX = 19;
const S_IFMT = 0o170000;
const S_IFDIR = 0o040000;
const S_IFREG = 0o100000;
const S_IFLNK = 0o120000;

const ENGINES_PREFIX = 'extension/engines/';
const RULES_PREFIX = 'extension/rules/';
const NOTICES_ENTRY = 'extension/THIRD-PARTY-NOTICES.txt';
const COMPLETE_MARKER = '.complete.json';

function nonEmpty(value: string | undefined): string | undefined {
  return value === undefined || value.trim() === '' ? undefined : value.trim();
}

function envCaseInsensitive(
  env: Readonly<Record<string, string | undefined>>,
  name: string,
): string | undefined {
  const direct = nonEmpty(env[name]);
  if (direct !== undefined) return direct;
  const lower = name.toLowerCase();
  const key = Object.keys(env).find((k) => k.toLowerCase() === lower);
  return key === undefined ? undefined : nonEmpty(env[key]);
}

function errorCode(err: unknown): string {
  return typeof err === 'object' && err !== null && 'code' in err ? String(err.code) : '';
}

function versionProblem(version: string): string | null {
  if (!SAFE_VERSION.test(version) || version.includes('..')) {
    return `invalid Qualor version: ${JSON.stringify(version)}`;
  }
  return null;
}

function assertSafeVersion(version: string): void {
  const problem = versionProblem(version);
  if (problem !== null) throw new Error(problem);
}

export function currentPlatformTarget(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): PlatformTarget | null {
  if (platform === 'win32' && arch === 'x64') return 'win32-x64';
  if (platform === 'darwin' && arch === 'arm64') return 'darwin-arm64';
  if (platform === 'darwin' && arch === 'x64') return 'darwin-x64';
  if (platform === 'linux' && arch === 'x64') return 'linux-x64';
  if (platform === 'linux' && arch === 'arm64') return 'linux-arm64';
  return null;
}

export function defaultEngineCacheDir(
  version: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  assertSafeVersion(version);
  if (platform === 'win32') {
    const localAppData =
      envCaseInsensitive(env, 'LOCALAPPDATA') ??
      path.win32.join(envCaseInsensitive(env, 'USERPROFILE') ?? os.homedir(), 'AppData', 'Local');
    return path.win32.join(localAppData, 'Qualor', 'engines', version);
  }
  const home = nonEmpty(env['HOME']) ?? os.homedir();
  if (platform === 'darwin') {
    const p =
      process.platform === 'win32' && /^[A-Za-z]:[\\/]/.test(home) ? path.win32 : path.posix;
    return p.join(home, 'Library', 'Caches', 'Qualor', 'engines', version);
  }
  const xdg = nonEmpty(env['XDG_CACHE_HOME']);
  const xdgOk =
    xdg !== undefined &&
    (path.posix.isAbsolute(xdg) || (process.platform === 'win32' && path.win32.isAbsolute(xdg)));
  const cacheBase = xdgOk ? xdg : path.posix.join(home, '.cache');
  const p =
    process.platform === 'win32' && /^[A-Za-z]:[\\/]/.test(cacheBase) ? path.win32 : path.posix;
  return p.join(cacheBase, 'qualor', 'engines', version);
}

interface ParsedZipEntry {
  name: string;
  relDest: string | null;
  section: 'engines' | 'rules' | 'notices' | null;
  isDir: boolean;
  method: number;
  compressedSize: number;
  size: number;
  dataStart: number;
  unixMode: number | null;
}

function validateZipEntryPath(rawName: string): { clean: string; isDir: boolean } {
  if (rawName === '' || rawName.includes('\0')) {
    throw new Error('VSIX contains an empty or NUL-byte entry name');
  }
  if (rawName.includes('\\')) {
    throw new Error(`VSIX entry contains backslash path separator: ${rawName}`);
  }
  if (rawName.startsWith('/')) {
    throw new Error(`VSIX entry has an absolute path: ${rawName}`);
  }
  const isDir = rawName.endsWith('/');
  const clean = isDir ? rawName.slice(0, -1) : rawName;
  if (clean === '') {
    throw new Error(`VSIX entry has an invalid empty path: ${rawName}`);
  }
  const segments = clean.split('/');
  if (segments[0]?.includes(':')) {
    throw new Error(`VSIX entry contains a drive prefix: ${rawName}`);
  }
  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..') {
      throw new Error(`VSIX entry escapes destination directory: ${rawName}`);
    }
  }
  return { clean, isDir };
}

function mapDestination(
  cleanName: string,
): { relDest: string; section: 'engines' | 'rules' | 'notices' } | null {
  if (cleanName === 'extension/engines' || cleanName.startsWith(ENGINES_PREFIX)) {
    return { relDest: cleanName.slice('extension/'.length), section: 'engines' };
  }
  if (cleanName === 'extension/rules' || cleanName.startsWith(RULES_PREFIX)) {
    return { relDest: cleanName.slice('extension/'.length), section: 'rules' };
  }
  if (cleanName === NOTICES_ENTRY) {
    return { relDest: 'THIRD-PARTY-NOTICES.txt', section: 'notices' };
  }
  return null;
}

function readZipEndRecord(zip: Buffer): { count: number; cdOffset: number; end: number } {
  const end = zip.lastIndexOf(END_OF_DIRECTORY);
  if (end < 0 || end + 22 > zip.length) {
    throw new Error('not a valid VSIX ZIP archive');
  }
  const commentLen = zip.readUInt16LE(end + 20);
  if (end + 22 + commentLen > zip.length) {
    throw new Error('truncated VSIX ZIP end record');
  }
  const diskNumber = zip.readUInt16LE(end + 4);
  const cdDisk = zip.readUInt16LE(end + 6);
  const diskEntries = zip.readUInt16LE(end + 8);
  const count = zip.readUInt16LE(end + 10);
  const cdSize = zip.readUInt32LE(end + 12);
  const cdOffset = zip.readUInt32LE(end + 16);
  if (
    diskNumber !== 0 ||
    cdDisk !== 0 ||
    diskEntries !== count ||
    count === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new Error('multi-disk and ZIP64 VSIX archives are not supported');
  }
  if (count > MAX_VSIX_ENTRIES) {
    throw new Error(`VSIX exceeds maximum entry count (${count} > ${MAX_VSIX_ENTRIES})`);
  }
  if (cdOffset + cdSize > end) {
    throw new Error('corrupted VSIX central directory bounds');
  }
  return { count, cdOffset, end };
}

function parseCentralEntry(
  zip: Buffer,
  at: number,
  end: number,
  cdOffset: number,
): { entry: ParsedZipEntry; nextAt: number; mapped: ReturnType<typeof mapDestination> } {
  if (at + 46 > end || zip.readUInt32LE(at) !== CENTRAL_ENTRY_SIGNATURE) {
    throw new Error('corrupted VSIX central directory header');
  }
  const madeBy = zip.readUInt16LE(at + 4);
  const flags = zip.readUInt16LE(at + 8);
  const method = zip.readUInt16LE(at + 10);
  const compressedSize = zip.readUInt32LE(at + 20);
  const size = zip.readUInt32LE(at + 24);
  const nameLen = zip.readUInt16LE(at + 28);
  const extraLen = zip.readUInt16LE(at + 30);
  const commentLenEntry = zip.readUInt16LE(at + 32);
  const externalAttr = zip.readUInt32LE(at + 38);
  const localOffset = zip.readUInt32LE(at + 42);
  const recordEnd = at + 46 + nameLen + extraLen + commentLenEntry;
  if (recordEnd > end) throw new Error('truncated VSIX central directory entry');
  if ((flags & 0x0001) !== 0) throw new Error('encrypted VSIX entries are not supported');

  const rawName = zip.toString('utf8', at + 46, at + 46 + nameLen);
  const { clean, isDir: trailingSlash } = validateZipEntryPath(rawName);
  const rawMode = (externalAttr >>> 16) & 0o177777;
  const fileType = rawMode & S_IFMT;
  const madeByOs = madeBy >>> 8;
  const isUnixMade = madeByOs === OS_UNIX || madeByOs === OS_OSX;

  if (fileType === S_IFLNK) throw new Error(`VSIX contains symbolic link: ${rawName}`);
  const isDir = trailingSlash || (isUnixMade && fileType === S_IFDIR);
  if (isUnixMade && fileType !== 0 && fileType !== S_IFREG && !(isDir && fileType === S_IFDIR)) {
    throw new Error(`VSIX contains unsupported special file type: ${rawName}`);
  }
  if (localOffset + 30 > cdOffset || zip.readUInt32LE(localOffset) !== LOCAL_HEADER_SIGNATURE) {
    throw new Error(`corrupted VSIX local file header for ${rawName}`);
  }
  const localNameLen = zip.readUInt16LE(localOffset + 26);
  const localExtraLen = zip.readUInt16LE(localOffset + 28);
  const dataStart = localOffset + 30 + localNameLen + localExtraLen;
  if (dataStart + compressedSize > cdOffset) {
    throw new Error(`truncated VSIX entry payload for ${rawName}`);
  }

  const mapped = mapDestination(clean);
  const unixMode = isUnixMade ? rawMode & 0o7777 : null;
  return {
    entry: {
      name: rawName,
      relDest: mapped?.relDest ?? null,
      section: mapped?.section ?? null,
      isDir,
      method,
      compressedSize,
      size,
      dataStart,
      unixMode,
    },
    nextAt: recordEnd,
    mapped,
  };
}

function trackMappedEntry(
  entry: ParsedZipEntry,
  mapped: NonNullable<ReturnType<typeof mapDestination>>,
  seenFiles: Set<string>,
  counts: { engines: number; rules: number },
): void {
  if (entry.method !== 0 && entry.method !== 8) {
    throw new Error(`${entry.name}: unsupported compression method ${entry.method}`);
  }
  if (seenFiles.has(mapped.relDest)) {
    throw new Error(`VSIX contains duplicate entry: ${entry.name}`);
  }
  seenFiles.add(mapped.relDest);
  if (mapped.section === 'engines') counts.engines++;
  else if (mapped.section === 'rules') counts.rules++;
}

function parseCentralDirectory(zip: Buffer): {
  entries: ParsedZipEntry[];
  enginesFileCount: number;
  rulesFileCount: number;
} {
  const { count, cdOffset, end } = readZipEndRecord(zip);
  const entries: ParsedZipEntry[] = [];
  const seenFiles = new Set<string>();
  const counts = { engines: 0, rules: 0 };
  let totalDeclaredUncompressed = 0;
  let at = cdOffset;

  for (let i = 0; i < count; i++) {
    const { entry, nextAt, mapped } = parseCentralEntry(zip, at, end, cdOffset);
    totalDeclaredUncompressed += entry.size;
    if (totalDeclaredUncompressed > MAX_VSIX_UNCOMPRESSED_BYTES) {
      throw new Error(`VSIX uncompressed size exceeds ${MAX_VSIX_UNCOMPRESSED_BYTES} byte limit`);
    }
    if (mapped !== null && !entry.isDir) trackMappedEntry(entry, mapped, seenFiles, counts);
    entries.push(entry);
    at = nextAt;
  }

  return { entries, enginesFileCount: counts.engines, rulesFileCount: counts.rules };
}

function readEntryData(zip: Buffer, entry: ParsedZipEntry, remainingBudget: number): Buffer {
  const raw = zip.subarray(entry.dataStart, entry.dataStart + entry.compressedSize);
  let data: Buffer;
  if (entry.method === 0) {
    if (raw.length > remainingBudget) {
      throw new Error(`VSIX uncompressed size exceeds ${MAX_VSIX_UNCOMPRESSED_BYTES} byte limit`);
    }
    data = Buffer.from(raw);
  } else if (entry.method === 8) {
    data = inflateRawSync(raw, { maxOutputLength: Math.min(remainingBudget, entry.size) + 1 });
    if (data.length > remainingBudget) {
      throw new Error(`VSIX uncompressed size exceeds ${MAX_VSIX_UNCOMPRESSED_BYTES} byte limit`);
    }
  } else {
    throw new Error(`${entry.name}: unsupported compression method ${entry.method}`);
  }
  if (data.length !== entry.size) {
    throw new Error(
      `${entry.name}: uncompressed size (${data.length}) does not match ZIP header (${entry.size})`,
    );
  }
  return data;
}

function extractSingleEntry(
  vsixBuffer: Buffer,
  entry: ParsedZipEntry,
  resolvedDest: string,
  remaining: number,
  createdRoots: string[],
): number {
  if (entry.relDest === null) return 0;
  const targetPath = path.join(resolvedDest, ...entry.relDest.split('/'));
  if (!within(resolvedDest, targetPath)) {
    throw new Error(`VSIX entry resolves outside destination: ${entry.name}`);
  }
  if (entry.isDir) {
    if (!existsSync(targetPath)) {
      mkdirSync(targetPath, { recursive: true });
      createdRoots.push(targetPath);
    }
    return 0;
  }
  const data = readEntryData(vsixBuffer, entry, remaining);
  mkdirSync(path.dirname(targetPath), { recursive: true });
  writeFileSync(targetPath, data);
  createdRoots.push(targetPath);
  const mode =
    entry.section === 'engines' && entry.unixMode !== null && (entry.unixMode & 0o111) !== 0
      ? 0o755
      : 0o644;
  chmodSync(targetPath, mode);
  return data.length;
}

function rollbackExtraction(
  destExisted: boolean,
  resolvedDest: string,
  createdRoots: readonly string[],
): void {
  if (!destExisted) {
    rmSync(resolvedDest, { recursive: true, force: true });
    return;
  }
  rmSync(path.join(resolvedDest, COMPLETE_MARKER), { force: true });
  for (const created of [...createdRoots].reverse()) {
    rmSync(created, { recursive: true, force: true });
  }
}

export function extractEnginesFromVsix(
  vsixBuffer: Buffer,
  destDir: string,
  meta: { version: string; target: string; vsixSha256: string },
): void {
  const parsed = parseCentralDirectory(vsixBuffer);
  if (parsed.enginesFileCount === 0 || parsed.rulesFileCount === 0) {
    throw new Error('VSIX archive does not contain both extension/engines/ and extension/rules/');
  }

  const resolvedDest = path.resolve(destDir);
  const destExisted = existsSync(resolvedDest);
  if (destExisted && !statSync(resolvedDest).isDirectory()) {
    throw new Error(`VSIX extraction destination is not a directory: ${resolvedDest}`);
  }

  const createdRoots: string[] = [];
  if (!destExisted) mkdirSync(resolvedDest, { recursive: true });

  let extractedBytes = 0;
  try {
    for (const entry of parsed.entries) {
      extractedBytes += extractSingleEntry(
        vsixBuffer,
        entry,
        resolvedDest,
        MAX_VSIX_UNCOMPRESSED_BYTES - extractedBytes,
        createdRoots,
      );
    }

    writeFileSync(
      path.join(resolvedDest, COMPLETE_MARKER),
      `${JSON.stringify(
        {
          version: meta.version,
          target: meta.target,
          vsixSha256: meta.vsixSha256,
          extractedAt: new Date().toISOString(),
        },
        null,
        2,
      )}\n`,
    );
  } catch (err) {
    rollbackExtraction(destExisted, resolvedDest, createdRoots);
    throw err;
  }
}

export function isCompleteEngineCache(
  cacheDir: string,
  version: string,
  target: PlatformTarget | null,
  expectedVsixSha256?: string,
): boolean {
  const markerPath = path.join(cacheDir, COMPLETE_MARKER);
  try {
    if (!statSync(cacheDir).isDirectory() || !statSync(markerPath).isFile()) return false;
    const raw: unknown = JSON.parse(readFileSync(markerPath, 'utf8'));
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return false;
    const record = raw as Record<string, unknown>;
    if (record['version'] !== version) return false;
    if (target !== null && typeof record['target'] === 'string' && record['target'] !== target) {
      return false;
    }
    if (
      expectedVsixSha256 !== undefined &&
      record['vsixSha256'] !== expectedVsixSha256.toLowerCase()
    ) {
      return false;
    }
    return statSync(path.join(cacheDir, 'engines')).isDirectory();
  } catch {
    return false;
  }
}

const activeInstallLocks = new Map<string, string>();
let exitCleanupRegistered = false;

function releaseOwnLock(lockPath: string, expectedContent: string): void {
  activeInstallLocks.delete(lockPath);
  try {
    if (readFileSync(lockPath, 'utf8') === expectedContent) {
      unlinkSync(lockPath);
    }
  } catch {
    // Lock already gone or replaced after becoming stale.
  }
}

function registerExitCleanup(): void {
  if (exitCleanupRegistered) return;
  exitCleanupRegistered = true;
  process.on('exit', () => {
    for (const [lockPath, content] of [...activeInstallLocks]) {
      releaseOwnLock(lockPath, content);
    }
  });
}

function tryAcquireLockFile(lockPath: string, content: string): 'acquired' | 'busy' {
  try {
    writeFileSync(lockPath, content, { flag: 'wx', mode: 0o600 });
    return 'acquired';
  } catch (err) {
    const code = errorCode(err);
    if (
      code === 'EEXIST' ||
      (process.platform === 'win32' && (code === 'EPERM' || code === 'EBUSY'))
    ) {
      return 'busy';
    }
    throw err;
  }
}

function lstatLockOrNull(lockPath: string): Stats | null {
  try {
    return lstatSync(lockPath);
  } catch (err) {
    if (errorCode(err) === 'ENOENT') return null;
    throw err;
  }
}

function readLockContentOrNull(lockPath: string): string | null {
  try {
    return readFileSync(lockPath, 'utf8');
  } catch (err) {
    const code = errorCode(err);
    if (
      code === 'ENOENT' ||
      (process.platform === 'win32' && (code === 'EPERM' || code === 'EBUSY'))
    ) {
      return null;
    }
    throw err;
  }
}

/**
 * Names the processes among which a process id of ours means something. Containers can share the
 * cache directory and even a host name, and each has its own ids, so on Linux it holds the id
 * namespace and the boot too. Null: not known, and then no lock is taken over early.
 */
export function processSpace(): string | null {
  if (process.platform !== 'linux') return os.hostname();
  try {
    const boot = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
    return `${os.hostname()} ${boot} ${readlinkSync('/proc/self/ns/pid')}`;
  } catch {
    return null;
  }
}

/** The process that took the lock ran beside this one and has ended: it was killed. */
function ownerEnded(content: string): boolean {
  let owner: { pid?: unknown; space?: unknown } | null;
  try {
    owner = JSON.parse(content) as typeof owner;
  } catch {
    return false;
  }
  const pid = owner?.pid;
  if (typeof pid !== 'number' || pid <= 0) return false;
  const space = processSpace();
  if (space === null || owner?.space !== space) return false;
  return !pidAlive(pid);
}

function isAbandoned(lock: Stats, content: string): boolean {
  return Date.now() - lock.mtimeMs > STALE_LOCK_MS || ownerEnded(content);
}

function claimHash(content: string): string {
  return createHash('sha256').update(content).digest('hex').slice(0, 16);
}

function handleExistingClaim(claimPath: string): 'wait' | 'retry' {
  const claimStat = lstatLockOrNull(claimPath);
  if (claimStat === null) return 'retry';
  if (Date.now() - claimStat.ctimeMs > STALE_LOCK_MS) {
    const deadPath = `${claimPath}.dead-${process.pid}-${randomUUID()}`;
    try {
      renameSync(claimPath, deadPath);
      rmSync(deadPath, { force: true });
      return 'retry';
    } catch {
      // Another process already moved or removed the abandoned claim.
    }
  }
  return 'wait';
}

function isSameInode(a: Stats, b: Stats): boolean {
  if (a.ino === 0 || b.ino === 0) return true;
  return a.ino === b.ino && a.dev === b.dev;
}

function isHardLinkFallbackError(code: string): boolean {
  return (
    code === 'ENOTSUP' ||
    code === 'EOPNOTSUPP' ||
    code === 'ENOSYS' ||
    code === 'EXDEV' ||
    code === 'EPERM'
  );
}

function reclaimWithoutHardLink(
  lockPath: string,
  expectedContent: string,
  platform: NodeJS.Platform,
): 'retry' | 'wait' {
  const guardPath = `${lockPath}.${claimHash(expectedContent)}.claim`;
  if (tryAcquireLockFile(guardPath, `${process.pid}:${randomUUID()}`) === 'busy') {
    return handleExistingClaim(guardPath);
  }
  try {
    const currentStat = lstatLockOrNull(lockPath);
    if (currentStat === null) return 'retry';
    const currentContent = readLockContentOrNull(lockPath);
    if (
      !currentStat.isFile() ||
      currentContent !== expectedContent ||
      !isAbandoned(currentStat, currentContent)
    ) {
      return 'wait';
    }
    const tempClaim = `${lockPath}.${process.pid}-${randomUUID()}.stale`;
    try {
      renameSync(lockPath, tempClaim);
    } catch (err) {
      const code = errorCode(err);
      if (code === 'ENOENT') return 'retry';
      if (platform === 'win32' && (code === 'EPERM' || code === 'EBUSY')) return 'wait';
      throw err;
    }
    try {
      const movedStat = lstatLockOrNull(tempClaim);
      const movedContent = readLockContentOrNull(tempClaim);
      if (
        movedStat !== null &&
        movedContent !== null &&
        (movedContent !== expectedContent || !isAbandoned(movedStat, movedContent))
      ) {
        try {
          writeFileSync(lockPath, movedContent, { flag: 'wx', mode: 0o600 });
        } catch {
          // Another process already holds or restored lockPath.
        }
        return 'wait';
      }
      return 'retry';
    } finally {
      try {
        rmSync(tempClaim, { force: true });
      } catch {
        // Best-effort cleanup of claimed lock backup.
      }
    }
  } finally {
    try {
      rmSync(guardPath, { force: true });
    } catch {
      // Best-effort cleanup of reclamation guard.
    }
  }
}

function unlinkClaimedLock(lockPath: string, platform: NodeJS.Platform): 'retry' | 'wait' {
  try {
    unlinkSync(lockPath);
    return 'retry';
  } catch (err) {
    const code = errorCode(err);
    if (code === 'ENOENT') return 'retry';
    if (platform === 'win32' && (code === 'EPERM' || code === 'EBUSY')) return 'wait';
    throw err;
  }
}

function verifyAndUnlinkClaim(
  lockPath: string,
  claimPath: string,
  expectedContent: string,
  platform: NodeJS.Platform,
): 'retry' | 'wait' {
  const claimStat = lstatLockOrNull(claimPath);
  if (claimStat === null) return 'retry';
  const claimContent = readLockContentOrNull(claimPath);
  if (claimContent !== expectedContent || !isAbandoned(claimStat, claimContent)) {
    return 'wait';
  }
  const currentStat = lstatLockOrNull(lockPath);
  if (currentStat === null) return 'retry';
  if (!isSameInode(claimStat, currentStat) || currentStat.mtimeMs !== claimStat.mtimeMs) {
    return 'wait';
  }
  return unlinkClaimedLock(lockPath, platform);
}

export function reclaimStaleLock(
  lockPath: string,
  expectedContent: string,
  link: (from: string, to: string) => void = linkSync,
  platform: NodeJS.Platform = process.platform,
): 'retry' | 'wait' {
  const claimPath = `${lockPath}.${claimHash(expectedContent)}.stale`;
  try {
    link(lockPath, claimPath);
  } catch (err) {
    const code = errorCode(err);
    if (code === 'ENOENT') return 'retry';
    if (code === 'EEXIST') return handleExistingClaim(claimPath);
    if (platform === 'win32' && code === 'EBUSY') return 'wait';
    if (isHardLinkFallbackError(code)) {
      return reclaimWithoutHardLink(lockPath, expectedContent, platform);
    }
    throw err;
  }

  try {
    return verifyAndUnlinkClaim(lockPath, claimPath, expectedContent, platform);
  } finally {
    try {
      rmSync(claimPath, { force: true });
    } catch {
      // Best-effort cleanup of claim link.
    }
  }
}

async function withInstallLock<T>(
  lockPath: string,
  timeoutMs: number,
  log: Logger,
  work: () => Promise<T>,
): Promise<T> {
  const content = JSON.stringify({
    pid: process.pid,
    space: processSpace(),
    token: randomUUID(),
    createdAt: Date.now(),
  });
  const deadline = Date.now() + timeoutMs;
  let waiting = false;

  for (;;) {
    if (tryAcquireLockFile(lockPath, content) === 'acquired') break;
    const stat = lstatLockOrNull(lockPath);
    if (stat === null) continue;
    if (!stat.isFile()) {
      throw new Error(`install lock path is not a regular file: ${lockPath}`);
    }
    const owner = readLockContentOrNull(lockPath);
    if (
      owner !== null &&
      isAbandoned(stat, owner) &&
      reclaimStaleLock(lockPath, owner) === 'retry'
    ) {
      continue;
    }
    if (Date.now() >= deadline) {
      throw new Error(`timed out waiting for engine install lock (${lockPath})`);
    }
    if (!waiting) log.info('waiting for another Qualor process that installs the engines');
    waiting = true;
    await sleep(LOCK_POLL_MS);
  }

  activeInstallLocks.set(lockPath, content);
  registerExitCleanup();
  try {
    return await withEmergencyCleanup(log, work);
  } finally {
    releaseOwnLock(lockPath, content);
  }
}

function pathExists(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return true;
  } catch (err) {
    if (errorCode(err) === 'ENOENT') return false;
    throw err;
  }
}

function swapIntoPlace(stagingDir: string, destDir: string): void {
  const backupDir = `${destDir}.old-${process.pid}-${randomUUID()}`;
  const hadDest = pathExists(destDir);
  if (hadDest) {
    renameSync(destDir, backupDir);
  }
  try {
    renameSync(stagingDir, destDir);
  } catch (err) {
    if (hadDest && !pathExists(destDir) && pathExists(backupDir)) {
      try {
        renameSync(backupDir, destDir);
      } catch {
        // Best-effort restore.
      }
    }
    throw err;
  }
  if (hadDest) {
    try {
      rmSync(backupDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch {
      // Best-effort cleanup of old cache backup after swap succeeded.
    }
  }
}

/** Removes what killed installs left. Only the owner of the lock may call it. */
function removeLeftovers(parentDir: string): void {
  for (const name of readdirSync(parentDir)) {
    if (!name.startsWith('.staging-') && !name.startsWith('.download-')) continue;
    try {
      rmSync(path.join(parentDir, name), { recursive: true, force: true });
    } catch {
      // Best-effort: the next install tries again.
    }
  }
}

function buildResult(
  dir: string,
  cached: boolean,
): {
  dir: string;
  enginesDir: string;
  rulesDir: string;
  cached: boolean;
} {
  return {
    dir,
    enginesDir: path.join(dir, 'engines'),
    rulesDir: path.join(dir, 'rules'),
    cached,
  };
}

export async function installEngines(o: {
  version: string;
  destDir?: string;
  fromFile?: string;
  ca?: string[];
  env?: Readonly<Record<string, string | undefined>>;
  platform?: NodeJS.Platform;
  arch?: string;
  baseUrl?: string;
  publicKeyPem?: string;
  downloadFile?: typeof downloadToFile;
  downloadBuffer?: typeof downloadToBuffer;
  log: Logger;
}): Promise<{ dir: string; enginesDir: string; rulesDir: string; cached: boolean }> {
  assertSafeVersion(o.version);
  const platform = o.platform ?? process.platform;
  const arch = o.arch ?? process.arch;
  const env = o.env ?? process.env;
  const target = currentPlatformTarget(platform, arch);
  if (o.fromFile === undefined && target === null) {
    throw new Error(`unsupported platform for Qualor engine bundle: ${platform}-${arch}`);
  }

  const destDir = path.resolve(o.destDir ?? defaultEngineCacheDir(o.version, env, platform));
  const parentDir = path.dirname(destDir);
  if (parentDir === destDir) {
    throw new Error(`invalid engine cache directory: ${destDir}`);
  }

  let localVsixSha: string | undefined;
  let localVsixBuf: Buffer | undefined;
  if (o.fromFile !== undefined) {
    const stat = statSync(o.fromFile);
    if (!stat.isFile()) {
      throw new Error(`--from-file is not a regular file: ${o.fromFile}`);
    }
    if (stat.size > MAX_DOWNLOAD_BYTES) {
      throw new Error(`--from-file exceeds maximum VSIX size (${MAX_DOWNLOAD_BYTES} bytes)`);
    }
    localVsixBuf = readFileSync(o.fromFile);
    localVsixSha = createHash('sha256').update(localVsixBuf).digest('hex');
  }

  if (isCompleteEngineCache(destDir, o.version, target, localVsixSha)) {
    return buildResult(destDir, true);
  }

  mkdirSync(parentDir, { recursive: true });
  const lockPath = path.join(parentDir, '.install.lock');

  return withInstallLock(lockPath, DEFAULT_DOWNLOAD_TIMEOUT_MS + 10_000, o.log, async () => {
    removeLeftovers(parentDir);
    if (isCompleteEngineCache(destDir, o.version, target, localVsixSha)) {
      return buildResult(destDir, true);
    }

    const token = `${process.pid}-${randomUUID()}`;
    const baseName = path.basename(destDir);
    const stagingDir = path.join(parentDir, `.staging-${baseName}-${token}`);
    const tempVsixPath = path.join(parentDir, `.download-${baseName}-${token}.vsix`);
    trackWorkDir(tempVsixPath);

    try {
      if (localVsixBuf !== undefined && localVsixSha !== undefined) {
        extractEnginesFromVsix(localVsixBuf, stagingDir, {
          version: o.version,
          target: target ?? `${platform}-${arch}`,
          vsixSha256: localVsixSha,
        });
        swapIntoPlace(stagingDir, destDir);
        return buildResult(destDir, false);
      }

      if (target === null) {
        throw new Error(`unsupported platform for Qualor engine bundle: ${platform}-${arch}`);
      }

      const fetchBuffer = o.downloadBuffer ?? downloadToBuffer;
      const fetchFile = o.downloadFile ?? downloadToFile;
      const rawBase = o.baseUrl ?? DEFAULT_RELEASE_BASE_URL;
      let baseEnd = rawBase.length;
      while (baseEnd > 0 && rawBase.charCodeAt(baseEnd - 1) === 47) baseEnd--;
      const base = baseEnd === rawBase.length ? rawBase : rawBase.slice(0, baseEnd);
      const releaseDir = base.endsWith(`/v${o.version}`) ? base : `${base}/v${o.version}`;
      const deadlineAt = Date.now() + DEFAULT_DOWNLOAD_TIMEOUT_MS;
      const remainingMs = () => {
        const left = deadlineAt - Date.now();
        if (left <= 0) {
          throw new DownloadError(`download timed out after ${DEFAULT_DOWNLOAD_TIMEOUT_MS} ms`);
        }
        return left;
      };

      o.log.info(`downloading Qualor engines ${o.version} (${target})...`);
      const sumsUrl = new URL(`${releaseDir}/SHA256SUMS`);
      const bundleUrl = new URL(`${releaseDir}/SHA256SUMS.bundle`);
      const sumsBuf = await fetchBuffer({
        url: sumsUrl,
        maxBytes: MAX_SUMS_BYTES,
        timeoutMs: remainingMs(),
        ca: o.ca,
        env,
      });
      const bundleBuf = await fetchBuffer({
        url: bundleUrl,
        maxBytes: MAX_SUMS_BYTES,
        timeoutMs: remainingMs(),
        ca: o.ca,
        env,
      });

      const cosign = verifyCosignBundle(sumsBuf, bundleBuf.toString('utf8'), o.publicKeyPem);
      if (!cosign.ok) {
        throw new Error(`Cosign verification failed for SHA256SUMS: ${cosign.reason}`);
      }

      const sums = parseSha256Sums(sumsBuf.toString('utf8'));
      const vsixFilename = `qualor-vscode-${o.version}-${target}.vsix`;
      const expectedSha = sums.get(vsixFilename);
      if (expectedSha === undefined) {
        throw new Error(`SHA256SUMS does not contain an entry for ${vsixFilename}`);
      }

      await fetchFile({
        url: new URL(`${releaseDir}/${vsixFilename}`),
        destPath: tempVsixPath,
        maxBytes: MAX_DOWNLOAD_BYTES,
        timeoutMs: remainingMs(),
        ca: o.ca,
        env,
      });

      if (!(await verifySha256File(tempVsixPath, expectedSha))) {
        throw new Error(`SHA-256 verification failed for ${vsixFilename}`);
      }

      const vsixBuffer = readFileSync(tempVsixPath);
      extractEnginesFromVsix(vsixBuffer, stagingDir, {
        version: o.version,
        target,
        vsixSha256: expectedSha,
      });
      swapIntoPlace(stagingDir, destDir);
      return buildResult(destDir, false);
    } finally {
      rmSync(tempVsixPath, { force: true });
      untrackWorkDir(tempVsixPath);
      rmSync(stagingDir, { recursive: true, force: true });
    }
  });
}

function regularFileProblem(absPath: string): string | null {
  try {
    return statSync(absPath).isFile() ? null : 'not a regular file';
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

export async function runEnginesInstall(
  flags: EnginesInstallFlags,
  io: CliIO,
  log: Logger,
): Promise<ExitCode> {
  const version = flags.version ?? VERSION;
  const badVersion = versionProblem(version);
  if (badVersion !== null) {
    throw new CliError(EXIT.USAGE, badVersion);
  }

  const ca = trustedDownloadCa({
    ...(flags.caFile !== undefined && { caFile: flags.caFile }),
    env: io.env,
    cwd: io.cwd,
  });

  let fromFile: string | undefined;
  if (flags.fromFile !== undefined) {
    fromFile = path.resolve(io.cwd, flags.fromFile);
    const problem = regularFileProblem(fromFile);
    if (problem !== null) {
      throw new CliError(EXIT.USAGE, `cannot read --from-file ${flags.fromFile}: ${problem}`);
    }
  }

  const destDir = flags.dir !== undefined ? path.resolve(io.cwd, flags.dir) : undefined;
  const outcome = await installEngines({
    version,
    destDir,
    fromFile,
    ca,
    env: io.env,
    log,
  }).then(
    (res) => ({ ok: true as const, res }),
    (err: unknown) => ({ ok: false as const, err }),
  );
  if (!outcome.ok) {
    const err = outcome.err;
    if (err instanceof CliError) throw err;
    if (err instanceof DownloadError) {
      throw new CliError(EXIT.SERVER, err.message);
    }
    throw new CliError(EXIT.ANALYZER_FAILED, err instanceof Error ? err.message : String(err));
  }
  io.stdout(
    outcome.res.cached
      ? `Qualor engines ${version} already installed at ${outcome.res.dir}\n`
      : `Installed Qualor engines ${version} to ${outcome.res.dir}\n`,
  );
  return EXIT.OK;
}
