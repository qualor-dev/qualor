import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { readSource } from '../discovery/source';
import { silentLogger } from '../log';
import {
  copyIntoMirror,
  createLspWorkDir,
  createRunDir,
  encodeBuffer,
  readDiskCopy,
  releaseLspWorkDir,
  sweepStaleWorkDirs,
  writeMirror,
} from './mirror';

const made: string[] = [];
function tmp(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'qualor-mirror-test-'));
  made.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true });
});

const LATIN1_DISK = Uint8Array.of(0x63, 0x61, 0x66, 0xe9, 0x0a); // "caf\xe9\n", not UTF-8

describe('encodeBuffer', () => {
  it('writes UTF-8 when the file on disk is UTF-8 or missing', () => {
    const text = 'café €\n';
    const expected = new TextEncoder().encode(text);
    expect(encodeBuffer(text, null)).toEqual(expected);
    expect(encodeBuffer(text, expected)).toEqual(expected);
  });

  it('writes Latin-1 for a non-UTF-8 file when every character fits, so readSource gives the buffer text back', () => {
    const dir = tmp();
    // 0x80-0x9F are windows-1252 for readSource's decoder; the copy must survive that round trip.
    const text = 'café € ÿ\n';
    const bytes = encodeBuffer(text, LATIN1_DISK);
    const file = path.join(dir, 'a.txt');
    writeFileSync(file, bytes);
    const read = readSource(file);
    expect(read.encoding).toBe('latin1');
    expect(read.text).toBe(text);
  });

  it('writes the disk bytes when the buffer is the disk decoded as UTF-8 with replacement characters', () => {
    const text = 'x€ Ā\n'; // above U+00FF: Latin-1 cannot hold it
    const disk = Uint8Array.of(0x78, 0xff, 0xfe, 0x0a);
    const shown = new TextDecoder('utf-8').decode(disk);
    expect(shown).toContain('�');
    expect(encodeBuffer(shown, disk)).toBe(disk);
    expect(encodeBuffer(text, disk)).toEqual(new TextEncoder().encode(text));
  });

  it('writes UTF-8 for an edited non-UTF-8 buffer with a character above U+00FF', () => {
    const text = 'café Ā\n';
    expect(encodeBuffer(text, LATIN1_DISK)).toEqual(new TextEncoder().encode(text));
  });

  it('keeps CRLF line ends byte for byte', () => {
    const text = 'a\r\nb\rc\n';
    expect([...encodeBuffer(text, null)]).toEqual([0x61, 13, 10, 0x62, 13, 0x63, 10]);
    expect([...encodeBuffer(text, LATIN1_DISK)]).toEqual([0x61, 13, 10, 0x62, 13, 0x63, 10]);
  });
});

describe('readDiskCopy', () => {
  it('reads a regular file', () => {
    const root = tmp();
    mkdirSync(path.join(root, 'src'));
    writeFileSync(path.join(root, 'src', 'a.ts'), 'hi');
    expect(Buffer.from(readDiskCopy(root, 'src/a.ts') ?? []).toString()).toBe('hi');
    expect(readDiskCopy(root, 'src/missing.ts')).toBeNull();
  });

  it('refuses a linked segment, a directory and a file over 1 MiB', () => {
    const root = tmp();
    const outside = tmp();
    writeFileSync(path.join(outside, 'secret.ts'), 'secret');
    mkdirSync(path.join(root, 'dir'));
    writeFileSync(path.join(root, 'big.ts'), Buffer.alloc(1024 * 1024 + 1, 0x61));
    writeFileSync(path.join(root, 'ok.ts'), 'ok');
    let linked = true;
    try {
      symlinkSync(outside, path.join(root, 'link'), 'junction');
      symlinkSync(path.join(root, 'ok.ts'), path.join(root, 'filelink.ts'));
    } catch {
      linked = false; // no symlink right on this host
    }
    if (linked) {
      expect(readDiskCopy(root, 'link/secret.ts')).toBeNull();
      expect(readDiskCopy(root, 'filelink.ts')).toBeNull();
    }
    expect(readDiskCopy(root, 'dir')).toBeNull();
    expect(readDiskCopy(root, 'big.ts')).toBeNull();
  });
});

describe('writeMirror', () => {
  it('writes at the same relative path below <runDir>/t and never outside it', () => {
    const work = tmp();
    const runDir = createRunDir(work);
    const { mirrorRoot, absPath } = writeMirror(runDir, 'src/a/b.ts', Buffer.from('x'));
    expect(mirrorRoot).toBe(path.join(runDir, 't'));
    expect(absPath).toBe(path.join(runDir, 't', 'src', 'a', 'b.ts'));
    expect(readFileSync(absPath, 'utf8')).toBe('x');
    expect(() => writeMirror(runDir, '../escape.ts', Buffer.from('x'))).toThrow(/leave/);
    expect(() => writeMirror(runDir, '', Buffer.from('x'))).toThrow(/leave/);
    expect(existsSync(path.join(runDir, 'escape.ts'))).toBe(false);
  });
});

describe('copyIntoMirror', () => {
  it('copies regular files at their relative paths and skips one that leaves the root', () => {
    const base = tmp();
    const root = path.join(base, 'repo');
    mkdirSync(path.join(root, 'src'), { recursive: true });
    writeFileSync(path.join(root, 'src', 'a.ts'), 'a');
    writeFileSync(path.join(root, 'b.json'), '{}');
    writeFileSync(path.join(base, 'outside.ts'), 'secret');
    const mirror = path.join(base, 'mirror');
    mkdirSync(mirror);
    copyIntoMirror(root, mirror, ['src/a.ts', 'b.json', '../outside.ts', 'missing.ts', 'src']);
    expect(readFileSync(path.join(mirror, 'src', 'a.ts'), 'utf8')).toBe('a');
    expect(readFileSync(path.join(mirror, 'b.json'), 'utf8')).toBe('{}');
    expect(existsSync(path.join(base, 'mirror', '..', 'mirror', 'missing.ts'))).toBe(false);
    expect(existsSync(path.join(base, 'outside.ts'))).toBe(true);
    expect(existsSync(path.join(mirror, 'outside.ts'))).toBe(false);
    expect(existsSync(path.join(mirror, '..', 'outside.ts'))).toBe(true);
  });
});

describe('work directories', () => {
  it('createLspWorkDir writes owner.json and releaseLspWorkDir removes the directory', () => {
    const root = tmp();
    const dir = createLspWorkDir(root);
    expect(path.basename(dir)).toMatch(/^qualor-lsp-/);
    const owner = JSON.parse(readFileSync(path.join(dir, 'owner.json'), 'utf8')) as {
      pid: number;
      started: string;
    };
    expect(owner.pid).toBe(process.pid);
    expect(Number.isNaN(Date.parse(owner.started))).toBe(false);
    releaseLspWorkDir(dir);
    expect(existsSync(dir)).toBe(false);
  });

  it("sweepStaleWorkDirs removes the directory of a dead owner, and keeps a live owner's, one without owner.json and other names", () => {
    const root = tmp();
    const make = (name: string, pid: number | null): string => {
      const dir = path.join(root, name);
      mkdirSync(dir);
      if (pid !== null) writeFileSync(path.join(dir, 'owner.json'), JSON.stringify({ pid }));
      return dir;
    };
    const dead = make('qualor-lsp-dead', 111);
    const live = make('qualor-lsp-live', 222);
    const bare = make('qualor-lsp-bare', null);
    const other = make('qualor-other-dead', 111);
    const file = path.join(root, 'qualor-lsp-file');
    writeFileSync(file, 'x');
    utimesSync(file, new Date(), new Date());
    const removed = sweepStaleWorkDirs(root, silentLogger, (pid) => pid === 222);
    expect(removed).toBe(1);
    expect(existsSync(dead)).toBe(false);
    for (const kept of [live, bare, other, file]) expect(existsSync(kept)).toBe(true);
  });

  it('sweepStaleWorkDirs does not follow a link named qualor-lsp-*', () => {
    const root = tmp();
    const target = tmp();
    writeFileSync(path.join(target, 'owner.json'), JSON.stringify({ pid: 111 }));
    try {
      symlinkSync(target, path.join(root, 'qualor-lsp-link'), 'junction');
    } catch {
      return;
    }
    expect(sweepStaleWorkDirs(root, silentLogger, () => false)).toBe(0);
    expect(existsSync(path.join(target, 'owner.json'))).toBe(true);
  });
});
