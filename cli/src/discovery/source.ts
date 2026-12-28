import { createHash } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { splitSourceLines } from '@qualor/shared';
import { MAX_ANALYZED_BYTES } from './discover';

export interface SourceText {
  /** SHA-256 of the raw bytes (report-format §6). */
  sha256: string;
  /** Decoded text without a leading BOM; null for a file too large to analyse (streamed). */
  text: string | null;
  /** Line count per `splitSourceLines`. */
  lines: number;
  encoding: 'utf-8' | 'latin1';
}

const utf8 = new TextDecoder('utf-8', { fatal: true });
const latin1 = new TextDecoder('latin1');

/** Ruling C20: invalid UTF-8 falls back to Latin-1 so every byte still maps to one character. */
function decodeSource(bytes: Uint8Array): {
  text: string;
  encoding: SourceText['encoding'];
} {
  try {
    return { text: utf8.decode(bytes), encoding: 'utf-8' };
  } catch {
    return { text: latin1.decode(bytes), encoding: 'latin1' };
  }
}

export interface ReadSourceOptions {
  /** Files larger than this are streamed: hashed and line-counted, never decoded. */
  maxInMemoryBytes?: number;
  /** Read size of the streaming path (tests use tiny chunks to cover chunk boundaries). */
  chunkBytes?: number;
}

const STREAM_CHUNK_BYTES = 64 * 1024;
const LF = 0x0a;
const UTF8_BOM = [0xef, 0xbb, 0xbf] as const;

/**
 * Hashes and counts the lines of a file in fixed-size chunks, so a huge minified bundle or data
 * file in scope never has to fit in memory. The line count follows `splitSourceLines` exactly:
 * in both UTF-8 and Latin-1 an LF byte is always a line feed, a CR before it does not change
 * the count, a final LF does not start a new line, and a UTF-8 BOM (only when the whole file
 * is valid UTF-8) is not content. UTF-8 validity is checked with a streaming decoder whose output
 * is discarded.
 */
function streamSource(fd: number, chunkBytes: number): SourceText {
  const hash = createHash('sha256');
  const validator = new TextDecoder('utf-8', { fatal: true });
  let valid = true;
  const buf = Buffer.alloc(Math.max(1, chunkBytes));
  let total = 0;
  let last = -1;
  const tally: LineTally = { newlines: 0, head: [] };
  for (;;) {
    const n = readSync(fd, buf, 0, buf.length, null);
    if (n === 0) break;
    const chunk = buf.subarray(0, n);
    hash.update(chunk);
    tallyChunk(chunk, tally);
    if (valid) valid = decodesAsUtf8(validator, chunk);
    total += n;
    last = chunk[n - 1] ?? -1;
  }
  if (valid) valid = decodesAsUtf8(validator);
  const bom = valid && UTF8_BOM.every((b, i) => tally.head[i] === b);
  const bodyBytes = total - (bom ? UTF8_BOM.length : 0);
  const unterminated = last === LF ? 0 : 1;
  return {
    sha256: hash.digest('hex'),
    text: null,
    lines: bodyBytes === 0 ? 0 : tally.newlines + unterminated,
    encoding: valid ? 'utf-8' : 'latin1',
  };
}

/** The streaming path's line feeds so far, and the file's first bytes (for the BOM check). */
interface LineTally {
  newlines: number;
  head: number[];
}

/** Counts a chunk's line feeds and keeps the file's first bytes. */
function tallyChunk(chunk: Buffer, tally: LineTally): void {
  for (const b of chunk) {
    if (b === LF) tally.newlines++;
    if (tally.head.length < UTF8_BOM.length) tally.head.push(b);
  }
}

/**
 * Feeds the streaming UTF-8 check one chunk, or ends it without one; false once the bytes are
 * not valid UTF-8.
 */
function decodesAsUtf8(validator: InstanceType<typeof TextDecoder>, chunk?: Buffer): boolean {
  try {
    if (chunk === undefined) validator.decode();
    else validator.decode(chunk, { stream: true });
    return true;
  } catch {
    return false;
  }
}

/**
 * Reads a file once: the SHA-256 of its raw bytes, its line count and, for files up to
 * `maxInMemoryBytes` (default 1 MiB, the metrics/duplication limit), its decoded text. Larger
 * files take the streaming path and come back with `text: null`.
 */
export function readSource(absPath: string, o: ReadSourceOptions = {}): SourceText {
  const fd = openSync(absPath, 'r');
  try {
    if (fstatSync(fd).size > (o.maxInMemoryBytes ?? MAX_ANALYZED_BYTES)) {
      return streamSource(fd, o.chunkBytes ?? STREAM_CHUNK_BYTES);
    }
    const bytes = readFileSync(fd);
    const { text, encoding } = decodeSource(bytes);
    return {
      sha256: createHash('sha256').update(bytes).digest('hex'),
      text,
      lines: splitSourceLines(text).length,
      encoding,
    };
  } finally {
    closeSync(fd);
  }
}

/** The text of a file up to 1 MiB, without the hash and the line count of `readSource`. */
export function readSourceText(absPath: string): string | null {
  const fd = openSync(absPath, 'r');
  try {
    if (fstatSync(fd).size > MAX_ANALYZED_BYTES) return null;
    return decodeSource(readFileSync(fd)).text;
  } finally {
    closeSync(fd);
  }
}

/** `readLines` for the SARIF normaliser: null when the file cannot be read. */
export function readSourceLines(absPath: string): string[] | null {
  try {
    const { text } = readSource(absPath);
    return text === null ? null : splitSourceLines(text);
  } catch {
    return null;
  }
}
