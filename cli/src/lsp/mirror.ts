import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { within } from '../analyzers/binary';
import { readPlainFile } from '../analyzers/checked-copy';
import type { Logger } from '../log';

const utf8Strict = new TextDecoder('utf-8', { fatal: true });
const utf8Lax = new TextDecoder('utf-8');
/** The decoder `readSource` falls back to (WHATWG `latin1` is windows-1252, so 0x80-0x9F are not U+0080-U+009F). */
const latin1Decoder = new TextDecoder('latin1');

/** Character to byte, the inverse of `latin1Decoder` over all 256 bytes. */
const LATIN1_BYTE: ReadonlyMap<string, number> = new Map(
  Array.from({ length: 256 }, (_, b) => [latin1Decoder.decode(Uint8Array.of(b)), b] as const),
);

function isUtf8(bytes: Uint8Array): boolean {
  try {
    utf8Strict.decode(bytes);
    return true;
  } catch {
    return false;
  }
}

function toLatin1(text: string): Uint8Array | null {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    // windows-1252 view first, then ISO-8859-1 (identity) for the code points it adds.
    const code = c.charCodeAt(0);
    const byte = LATIN1_BYTE.get(c) ?? (code <= 0xff ? code : undefined);
    if (byte === undefined) return null;
    out[i] = byte;
  }
  return out;
}

const UTF8_BOM = Uint8Array.of(0xef, 0xbb, 0xbf);
const BOM_CHAR = String.fromCharCode(0xfeff);

const startsWithBom = (bytes: Uint8Array): boolean => UTF8_BOM.every((b, i) => bytes[i] === b);

/**
 * How the scan would see the buffer once saved: `readSource` reads UTF-8, else Latin-1.
 * An unmodified view of the disk file (UTF-8 with replacement characters, windows-1252 or
 * ISO-8859-1): the disk bytes. Otherwise, missing or UTF-8 file: UTF-8 of the text, after the disk
 * file's BOM when the text does not start with U+FEFF itself (the editor hides the BOM and saves it
 * back); non-UTF-8 file and a text every character of which a single byte holds: Latin-1 of the
 * text; else UTF-8.
 */
export function encodeBuffer(text: string, disk: Uint8Array | null): Uint8Array {
  const utf8 = (): Uint8Array => new TextEncoder().encode(text);
  if (disk === null) return utf8();
  // The editor showed the file unchanged (any decoding it may have chosen): keep the disk bytes,
  // which also keeps a UTF-8 BOM the editor hides.
  if (
    text === utf8Lax.decode(disk) ||
    text === latin1Decoder.decode(disk) ||
    text === Buffer.from(disk.buffer, disk.byteOffset, disk.byteLength).toString('latin1')
  ) {
    return disk;
  }
  if (isUtf8(disk)) {
    if (!startsWithBom(disk) || text.startsWith(BOM_CHAR)) return utf8();
    const body = utf8();
    const out = new Uint8Array(UTF8_BOM.length + body.length);
    out.set(UTF8_BOM);
    out.set(body, UTF8_BOM.length);
    return out;
  }
  return toLatin1(text) ?? utf8();
}

/** The file's bytes when it is a regular file, reached through no link, at most 1 MiB; else null. */
export function readDiskCopy(root: string, relPath: string): Uint8Array | null {
  const abs = path.join(root, ...relPath.split('/'));
  if (!within(root, abs) || abs === root) return null;
  try {
    const bytes = readPlainFile(root, realpathSync(root), abs);
    return bytes === null ? null : new Uint8Array(bytes);
  } catch {
    return null;
  }
}

/**
 * A new directory for one run below the LSP work directory. When a temp cleaner removed the work
 * directory, it is made again with its owner.json (so another LSP's sweep keeps it); never one that
 * something else made under that name in the meantime.
 */
export function createRunDir(workDir: string): string {
  try {
    return mkdtempSync(path.join(workDir, 'r'));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
  // Not recursive: an existing directory (or a missing temp root) fails here.
  mkdirSync(workDir, { mode: 0o700 });
  writeOwner(workDir);
  return mkdtempSync(path.join(workDir, 'r'));
}

/** Writes <runDir>/t/<relPath>; returns the copy's root and the file's absolute path. */
export function writeMirror(
  runDir: string,
  relPath: string,
  bytes: Uint8Array,
): { mirrorRoot: string; absPath: string } {
  const mirrorRoot = path.join(runDir, 't');
  const absPath = path.join(mirrorRoot, ...relPath.split('/'));
  if (!within(mirrorRoot, absPath) || absPath === mirrorRoot) {
    throw new Error('the buffer copy would leave its work directory');
  }
  mkdirSync(path.dirname(absPath), { recursive: true });
  writeFileSync(absPath, bytes);
  return { mirrorRoot, absPath };
}

/** Copies each repo-relative file of root to the same place under mirrorRoot (regular files inside root only). */
export function copyIntoMirror(
  root: string,
  mirrorRoot: string,
  relPaths: readonly string[],
): void {
  let realRoot: string;
  try {
    realRoot = realpathSync(root);
  } catch {
    return;
  }
  for (const rel of relPaths) {
    const source = path.join(root, ...rel.split('/'));
    const target = path.join(mirrorRoot, ...rel.split('/'));
    if (!within(root, source) || !within(mirrorRoot, target) || target === mirrorRoot) continue;
    const bytes = readPlainFile(root, realRoot, source);
    if (bytes === null) continue;
    try {
      mkdirSync(path.dirname(target), { recursive: true });
      writeFileSync(target, bytes, { flag: 'wx' });
    } catch {
      // left out: the engine simply does not see this file
    }
  }
}

const WORK_PREFIX = 'qualor-lsp-';
/** Same retries as the runner's work directories: Windows can hold a just-closed file briefly. */
const RM_OPTIONS = { recursive: true, force: true, maxRetries: 3, retryDelay: 100 } as const;

function writeOwner(dir: string): void {
  writeFileSync(
    path.join(dir, 'owner.json'),
    JSON.stringify({ pid: process.pid, started: new Date().toISOString() }),
  );
}

export function createLspWorkDir(tmpRoot: string = os.tmpdir()): string {
  const dir = mkdtempSync(path.join(tmpRoot, WORK_PREFIX));
  writeOwner(dir);
  return dir;
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ESRCH';
  }
}

function ownerPid(dir: string): number | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path.join(dir, 'owner.json'), 'utf8'));
    const pid = (parsed as { pid?: unknown } | null)?.pid;
    return typeof pid === 'number' && Number.isInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
}

/**
 * Removes the `qualor-lsp-*` directories (never followed through a link) of owners that are gone.
 * A directory without a readable owner.json is kept. Returns how many were removed.
 */
export function sweepStaleWorkDirs(
  tmpRoot: string,
  log: Logger,
  isAlive: (pid: number) => boolean = pidAlive,
): number {
  let names: string[];
  try {
    names = readdirSync(tmpRoot);
  } catch {
    return 0;
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  let removed = 0;
  for (const name of names) {
    if (!name.startsWith(WORK_PREFIX)) continue;
    const dir = path.join(tmpRoot, name);
    try {
      const stat = lstatSync(dir);
      if (!stat.isDirectory() || (uid !== null && stat.uid !== uid)) continue;
      const pid = ownerPid(dir);
      if (pid === null || isAlive(pid)) continue;
      rmSync(dir, RM_OPTIONS);
      removed++;
    } catch (err) {
      log.debug(
        `could not remove the stale work directory ${dir}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  return removed;
}

export function releaseLspWorkDir(dir: string): void {
  rmSync(dir, RM_OPTIONS);
}
