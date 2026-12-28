import { open, type FileHandle } from 'node:fs/promises';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { crc32, inflateRawSync } from 'node:zlib';

export interface ZipLimits {
  /** Entries in the archive, asked for or not. */
  readonly entries: number;
  /** The unpacked size of one entry that is asked for. */
  readonly entryBytes: number;
  /** The unpacked size of all entries that are asked for. */
  readonly totalBytes: number;
}

export class ZipProblem extends Error {
  readonly code: 'INVALID_ZIP' | 'TOO_LARGE';

  constructor(code: ZipProblem['code'], message: string) {
    super(message);
    this.name = 'ZipProblem';
    this.code = code;
  }
}

const invalid = (what: string) => new ZipProblem('INVALID_ZIP', `Not a usable zip file: ${what}`);

const LOCAL = 0x04034b50;
const ENTRY = 0x02014b50;
const END = 0x06054b50;
const END64 = 0x06064b50;
const LOCATOR64 = 0x07064b50;
const END_BYTES = 22;
const MAX_COMMENT = 0xffff;
/** A field with this value is in the ZIP64 record instead. */
const FULL16 = 0xffff;
const FULL32 = 0xffffffff;
const PIECE = 1024 * 1024;
/** Entries handled before the event loop gets a turn. */
const BATCH = 200;

/** Reads a file in pieces: entries lie next to one another, and one read each would be slow. */
class Pieces {
  private piece = Buffer.alloc(0);
  private start = 0;

  constructor(
    private readonly file: FileHandle,
    readonly size: number,
  ) {}

  /** The bytes at a place, valid until the next call. */
  async at(position: number, length: number): Promise<Buffer> {
    if (position < 0 || position + length > this.size) throw invalid('it is cut');
    const from = position - this.start;
    if (from >= 0 && from + length <= this.piece.length) {
      return this.piece.subarray(from, from + length);
    }
    const buffer = Buffer.alloc(Math.min(Math.max(length, PIECE), this.size - position));
    let filled = 0;
    while (filled < buffer.length) {
      const left = buffer.length - filled;
      const { bytesRead } = await this.file.read(buffer, filled, left, position + filled);
      if (bytesRead === 0) throw invalid('it is cut');
      filled += bytesRead;
    }
    this.piece = buffer;
    this.start = position;
    return buffer.subarray(0, length);
  }
}

function uint64(buffer: Buffer, at: number): number {
  const value = buffer.readBigUInt64LE(at);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw invalid('a size is out of range');
  return Number(value);
}

interface Directory {
  readonly count: number;
  readonly offset: number;
  readonly end: number;
}

/** Where the list of entries is, from the record at the end of the file. */
async function directoryOf(pieces: Pieces): Promise<Directory> {
  if (pieces.size < END_BYTES) throw invalid('it is too short');
  const tailStart = Math.max(0, pieces.size - END_BYTES - MAX_COMMENT);
  const tail = Buffer.from(await pieces.at(tailStart, pieces.size - tailStart));
  let at = tail.length - END_BYTES;
  // The record is followed by a comment of the length it names, and by nothing else.
  while (
    at >= 0 &&
    (tail.readUInt32LE(at) !== END || at + END_BYTES + tail.readUInt16LE(at + 20) !== tail.length)
  ) {
    at -= 1;
  }
  if (at < 0) throw invalid('it has no end record');
  let count = tail.readUInt16LE(at + 10);
  let size = tail.readUInt32LE(at + 12);
  let offset = tail.readUInt32LE(at + 16);
  if (count === FULL16 || size === FULL32 || offset === FULL32) {
    const locator = await pieces.at(tailStart + at - 20, 20);
    if (locator.readUInt32LE(0) !== LOCATOR64) throw invalid('its ZIP64 record is missing');
    const record = await pieces.at(uint64(locator, 8), 56);
    if (record.readUInt32LE(0) !== END64) throw invalid('its ZIP64 record is missing');
    count = uint64(record, 32);
    size = uint64(record, 40);
    offset = uint64(record, 48);
  }
  if (offset + size > pieces.size) throw invalid('its list of entries is cut');
  return { count, offset, end: offset + size };
}

interface Entry {
  readonly name: string;
  readonly flags: number;
  readonly method: number;
  readonly crc: number;
  readonly packed: number;
  readonly size: number;
  readonly offset: number;
}

/** The ZIP64 field of an entry has the values that are FULL32 in its head, in this order. */
function withZip64(entry: Entry, extra: Buffer): Entry {
  if (entry.size !== FULL32 && entry.packed !== FULL32 && entry.offset !== FULL32) return entry;
  for (let at = 0; at + 4 <= extra.length;) {
    const length = extra.readUInt16LE(at + 2);
    const field = extra.subarray(at + 4, at + 4 + length);
    at += 4 + length;
    if (extra.readUInt16LE(at - 4 - length) !== 1) continue;
    let next = 0;
    const real = (value: number): number => {
      if (value !== FULL32) return value;
      if (next + 8 > field.length) throw invalid('a ZIP64 field is cut');
      next += 8;
      return uint64(field, next - 8);
    };
    const size = real(entry.size);
    const packed = real(entry.packed);
    return { ...entry, size, packed, offset: real(entry.offset) };
  }
  throw invalid('a ZIP64 field is missing');
}

/** One entry of the list, and where the next one starts. */
async function entryAt(pieces: Pieces, at: number, end: number): Promise<[Entry, number]> {
  if (at + 46 > end) throw invalid('its list of entries is cut');
  const head = await pieces.at(at, 46);
  if (head.readUInt32LE(0) !== ENTRY) throw invalid('its list of entries is damaged');
  const nameLength = head.readUInt16LE(28);
  const extraLength = head.readUInt16LE(30);
  const next = at + 46 + nameLength + extraLength + head.readUInt16LE(32);
  if (next > end) throw invalid('its list of entries is cut');
  const entry = {
    flags: head.readUInt16LE(8),
    method: head.readUInt16LE(10),
    crc: head.readUInt32LE(16),
    packed: head.readUInt32LE(20),
    size: head.readUInt32LE(24),
    offset: head.readUInt32LE(42),
  };
  const rest = await pieces.at(at + 46, nameLength + extraLength);
  const name = rest.toString('utf8', 0, nameLength);
  return [withZip64({ name, ...entry }, rest.subarray(nameLength)), next];
}

function unpack(entry: Entry, data: Buffer): Buffer {
  if (entry.method === 0) return Buffer.from(data);
  try {
    // One byte more than nothing: 0 would mean no limit to zlib.
    return inflateRawSync(data, { maxOutputLength: Math.max(1, entry.size) });
  } catch {
    throw invalid(`${entry.name} cannot be unpacked`);
  }
}

async function bodyOf(pieces: Pieces, entry: Entry, limits: ZipLimits): Promise<Buffer> {
  if ((entry.flags & 1) !== 0) throw invalid(`${entry.name} is encrypted`);
  if (entry.method !== 0 && entry.method !== 8) throw invalid(`${entry.name} is packed otherwise`);
  if (entry.size > limits.entryBytes) {
    throw new ZipProblem('TOO_LARGE', `${entry.name} is ${entry.size} bytes`);
  }
  // Deflate adds five bytes to a block at most, so nothing honest is much longer when packed.
  if (entry.packed > limits.entryBytes * 1.01 + 1024) throw invalid(`${entry.name} is damaged`);
  const head = await pieces.at(entry.offset, 30);
  if (head.readUInt32LE(0) !== LOCAL) throw invalid(`${entry.name} is not where the list says`);
  const start = entry.offset + 30 + head.readUInt16LE(26) + head.readUInt16LE(28);
  const body = unpack(entry, await pieces.at(start, entry.packed));
  if (body.length !== entry.size || crc32(body) !== entry.crc) {
    throw invalid(`${entry.name} is damaged`);
  }
  return body;
}

/**
 * The entries of a zip file on disk whose name is `wanted`, one at a time: neither the file nor
 * its list of entries is ever in memory as a whole, and the event loop gets its turns. Reads
 * ZIP64, which a file with more than 65 534 entries is. Throws {@link ZipProblem} for a damaged
 * file and for one over the limits, before anything over them is unpacked.
 */
export async function* zipEntries(
  path: string,
  wanted: (name: string) => boolean,
  limits: ZipLimits,
): AsyncGenerator<{ name: string; body: Buffer }> {
  const file = await open(path, 'r');
  try {
    const { size } = await file.stat();
    const list = new Pieces(file, size);
    const bodies = new Pieces(file, size);
    const { count, offset, end } = await directoryOf(list);
    if (count > limits.entries) {
      throw new ZipProblem('TOO_LARGE', `The zip file has ${count} entries`);
    }
    let at = offset;
    let total = 0;
    for (let i = 0; i < count; i++) {
      if (i % BATCH === 0) await nextTurn();
      const [entry, next] = await entryAt(list, at, end);
      at = next;
      if (!wanted(entry.name)) continue;
      total += entry.size;
      if (total > limits.totalBytes) {
        throw new ZipProblem('TOO_LARGE', 'The zip file is too large when it is unpacked');
      }
      yield { name: entry.name, body: await bodyOf(bodies, entry, limits) };
    }
    if (at !== end) throw invalid('its list of entries is damaged');
  } finally {
    await file.close();
  }
}
