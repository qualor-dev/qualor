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

  it('gives byte-identical copies for all 256 bytes seen as windows-1252 or ISO-8859-1', () => {
    for (let b = 0; b < 256; b++) {
      const disk = Uint8Array.of(0x61, b, 0x62);
      const views = [
        new TextDecoder('latin1').decode(disk), // windows-1252
        String.fromCharCode(0x61, b, 0x62), // ISO-8859-1
      ];
      for (const view of views) {
        expect([...encodeBuffer(view, disk)]).toEqual([...disk]);
        // An edited view goes through the single-byte encoding, byte for byte, in both views.
        expect([...encodeBuffer(view + 'c', disk)]).toEqual([...disk, 0x63]);
      }
    }
  });

  it('keeps a UTF-8 BOM the editor hides, also in an edited buffer, as the editor saves it', () => {
    const disk = Uint8Array.of(0xef, 0xbb, 0xbf, 0x61, 0x0a);
    expect([...encodeBuffer('a\n', disk)]).toEqual([...disk]);
    expect([...encodeBuffer('ab\n', disk)]).toEqual([0xef, 0xbb, 0xbf, 0x61, 0x62, 0x0a]);
    // A buffer that shows the BOM as its first character holds it already: one BOM, not two.
    expect([...encodeBuffer('\uFEFFab\n', disk)]).toEqual([0xef, 0xbb, 0xbf, 0x61, 0x62, 0x0a]);
    // No BOM on disk, none in the copy.
    expect([...encodeBuffer('ab\n', Uint8Array.of(0x61, 0x0a))]).toEqual([0x61, 0x62, 0x0a]);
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
    const nested = path.join(root, 'sub');
    mkdirSync(nested);
    writeFileSync(path.join(root, 'x'), 'outside the nested root');
    expect(readDiskCopy(nested, '../x')).toBeNull();
    expect(readDiskCopy(root, '')).toBeNull();
  });

  it('refuses a linked segment, a directory and a file over 1 MiB', (ctx) => {
    const root = tmp();
    const outside = tmp();
    writeFileSync(path.join(outside, 'secret.ts'), 'secret');
    mkdirSync(path.join(root, 'dir'));
    writeFileSync(path.join(root, 'big.ts'), Buffer.alloc(1024 * 1024 + 1, 0x61));
    writeFileSync(path.join(root, 'ok.ts'), 'ok');
    symlinkSync(outside, path.join(root, 'link'), 'junction');
    expect(readDiskCopy(root, 'link/secret.ts')).toBeNull();
    expect(readDiskCopy(root, 'dir')).toBeNull();
    expect(readDiskCopy(root, 'big.ts')).toBeNull();
    try {
      symlinkSync(path.join(root, 'ok.ts'), path.join(root, 'filelink.ts'));
      expect(readDiskCopy(root, 'filelink.ts')).toBeNull();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EPERM') throw err;
      ctx.skip(); // file symlinks need a privilege on this host; the junction case ran above
    }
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
    // The mirror sits one level down, so an escaped target (<base>/m/outside.ts) is a NEW path.
    const mirror = path.join(base, 'm', 't');
    mkdirSync(mirror, { recursive: true });
    copyIntoMirror(root, mirror, ['src/a.ts', 'b.json', '../outside.ts', 'missing.ts', 'src']);
    expect(readFileSync(path.join(mirror, 'src', 'a.ts'), 'utf8')).toBe('a');
    expect(readFileSync(path.join(mirror, 'b.json'), 'utf8')).toBe('{}');
    expect(existsSync(path.join(base, 'm', 'outside.ts'))).toBe(false);
    expect(existsSync(path.join(mirror, 'outside.ts'))).toBe(false);
    expect(existsSync(path.join(mirror, 'missing.ts'))).toBe(false);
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

  it('createRunDir makes the work directory and its owner.json again when a temp cleaner removed it', () => {
    const root = tmp();
    const dir = createLspWorkDir(root);
    rmSync(dir, { recursive: true, force: true });
    const run = createRunDir(dir);
    expect(path.dirname(run)).toBe(dir);
    expect(existsSync(run)).toBe(true);
    const owner = JSON.parse(readFileSync(path.join(dir, 'owner.json'), 'utf8')) as { pid: number };
    expect(owner.pid).toBe(process.pid);
    // Another LSP's sweep keeps it: its owner is alive.
    expect(sweepStaleWorkDirs(root, silentLogger)).toBe(0);
    expect(existsSync(dir)).toBe(true);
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
    symlinkSync(target, path.join(root, 'qualor-lsp-link'), 'junction');
    expect(sweepStaleWorkDirs(root, silentLogger, () => false)).toBe(0);
    expect(existsSync(path.join(target, 'owner.json'))).toBe(true);
  });
});
