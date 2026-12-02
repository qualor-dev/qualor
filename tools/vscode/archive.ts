import { gunzipSync } from 'node:zlib';
import { zipListing } from '../release/vsix';

export interface ArchiveFile {
  name: string;
  mode: number;
  data: Buffer;
}

/** `name` as a clean relative path, or throws when it leaves the archive. */
function safeName(name: string): string {
  const parts = name.replaceAll('\\', '/').split('/');
  if (name.startsWith('/') || /^[a-zA-Z]:/.test(name) || parts.includes('..')) {
    throw new Error(`${name} leaves the archive`);
  }
  return parts.filter((s) => s !== '' && s !== '.').join('/');
}

const BLOCK = 512;
const text = (b: Buffer, from: number, length: number): string => {
  const s = b.toString('utf8', from, from + length);
  const nul = s.indexOf('\0');
  return nul < 0 ? s : s.slice(0, nul);
};
const octal = (b: Buffer, from: number, length: number): number =>
  parseInt(text(b, from, length).trim() || '0', 8);

/** The path of a pax extended header (`<length> path=<value>\n` records), or undefined. */
function paxPath(data: Buffer): string | undefined {
  let at = 0;
  let found: string | undefined;
  while (at < data.length) {
    const space = data.indexOf(0x20, at);
    if (space < 0) break;
    const length = Number(data.toString('utf8', at, space));
    // NaN (not a number) ends the walk too, which `length <= 0` alone would not.
    if (Number.isNaN(length) || length <= 0) break;
    const record = data.toString('utf8', space + 1, at + length - 1);
    if (record.startsWith('path=')) found = record.slice(5);
    at += length;
  }
  return found;
}

/** The name in a ustar header: the prefix field, then the name field. */
function ustarName(tar: Buffer, head: number): string {
  const prefix = text(tar, head + 345, 155);
  const own = text(tar, head, 100);
  return prefix === '' ? own : `${prefix}/${own}`;
}

/** A regular file as an archive entry; null for a directory, and a link throws. */
function regularFile(name: string, type: string, mode: number, body: Buffer): ArchiveFile | null {
  if (type === '5') return null;
  if (type !== '0' && type !== '\0') throw new Error(`${name}: a link, not a regular file`);
  return { name: safeName(name), mode, data: Buffer.from(body) };
}

/**
 * The regular files of a tar.gz (ustar, GNU long names, pax paths) with their modes. Directories
 * and pax global headers are skipped; a link or any other entry type, or a name that leaves the
 * archive, throws.
 */
export function tarGzFiles(archive: Buffer): ArchiveFile[] {
  const tar = gunzipSync(archive);
  const out: ArchiveFile[] = [];
  let longName: string | undefined;
  let pax: string | undefined;
  let at = 0;
  while (at + BLOCK <= tar.length) {
    if (tar.subarray(at, at + BLOCK).every((c) => c === 0)) break;
    const head = at;
    const type = String.fromCharCode(tar[at + 156] ?? 0x30);
    const size = octal(tar, at + 124, 12);
    const body = tar.subarray(at + BLOCK, at + BLOCK + size);
    at += BLOCK + Math.ceil(size / BLOCK) * BLOCK;
    if (type === 'L') longName = text(body, 0, body.length);
    else if (type === 'x') pax = paxPath(body);
    else if (type === 'g') continue;
    else {
      const name = pax ?? longName ?? ustarName(tar, head);
      const mode = octal(tar, head + 100, 8) & 0o7777;
      longName = undefined;
      pax = undefined;
      const file = regularFile(name, type, mode, body);
      if (file !== null) out.push(file);
    }
  }
  return out;
}

/** The files of a zip (directories skipped) with their Unix modes, 0o644 when it holds none. */
export function zipFiles(archive: Buffer): ArchiveFile[] {
  return zipListing(archive)
    .filter((e) => !e.name.endsWith('/'))
    .map((e) => ({ name: safeName(e.name), mode: e.mode ?? 0o644, data: e.data() }));
}
