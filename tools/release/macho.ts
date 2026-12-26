import { createHash } from 'node:crypto';

/**
 * bun 1.3.13 leaves a signature on the macOS programs that does not fit them (oven-sh/bun#32159,
 * #39764): on Apple silicon the hash of the last page is wrong, and on Intel the runtime's own
 * signature stays although bun changed the file. macOS 27 kills such an Apple silicon program at
 * launch. So the release signs both again, ad hoc: a hash of every page and no certificate, as
 * Apple's linker does, with the hash rule of xnu's `cs_validate_hash`.
 */
const MACHO_64 = 0xfeedfacf;
const LC_SEGMENT_64 = 0x19;
const LC_CODE_SIGNATURE = 0x1d;
const SUPER_BLOB = 0xfade0cc0;
const CODE_DIRECTORY = 0xfade0c02;
/** The version that adds the executable segment; its header is 88 bytes. */
const DIRECTORY_VERSION = 0x20400;
const DIRECTORY_HEADER = 88;
/** A super blob with one entry: magic, length, count, and the entry's type and offset. */
const SUPER_BLOB_HEADER = 20;
/** CS_ADHOC | CS_LINKER_SIGNED. */
const FLAGS = 0x20002;
const HASH_SHA256 = 2;
const HASH_SIZE = 32;
const PAGE_BITS = 12;
const PAGE = 1 << PAGE_BITS;
/** The largest page of the two architectures: a segment's size in memory is a multiple of it. */
const MEMORY_PAGE = 0x4000;

interface Layout {
  /** Where the load commands of `__LINKEDIT` and of the signature start. */
  linkedit: number;
  signature: number;
  text: { offset: bigint; size: bigint };
}

function layoutOf(b: Buffer): Layout {
  if (b.length < 32 || b.readUInt32LE(0) !== MACHO_64) {
    throw new Error('not a 64-bit Mach-O program');
  }
  let linkedit: number | undefined;
  let signature: number | undefined;
  let text: Layout['text'] | undefined;
  let at = 32;
  for (let i = b.readUInt32LE(16); i > 0; i--) {
    const command = b.readUInt32LE(at);
    if (command === LC_CODE_SIGNATURE) signature = at;
    if (command === LC_SEGMENT_64) {
      const name = b.toString('latin1', at + 8, at + 24);
      if (name === '__LINKEDIT'.padEnd(16, '\0')) linkedit = at;
      if (name === '__TEXT'.padEnd(16, '\0')) {
        text = { offset: b.readBigUInt64LE(at + 40), size: b.readBigUInt64LE(at + 48) };
      }
    }
    at += b.readUInt32LE(at + 4);
  }
  if (signature === undefined) throw new Error('no code signature to replace');
  if (linkedit === undefined || text === undefined) throw new Error('a segment is missing');
  return { linkedit, signature, text };
}

/** The Mach-O program with a new ad-hoc signature in place of the one it has, at the file's end. */
export function signMachO(file: Uint8Array, identifier: string): Buffer {
  const input = Buffer.from(file.buffer, file.byteOffset, file.byteLength);
  const { linkedit, signature, text } = layoutOf(input);
  const limit = input.readUInt32LE(signature + 8);
  if (limit + input.readUInt32LE(signature + 12) > input.length) {
    throw new Error('its code signature is outside the file');
  }
  const pages = Math.ceil(limit / PAGE);
  const name = Buffer.from(`${identifier}\0`, 'latin1');
  const hashes = DIRECTORY_HEADER + name.length;
  const directorySize = hashes + pages * HASH_SIZE;
  const size = SUPER_BLOB_HEADER + directorySize;
  const out = Buffer.alloc(limit + size);
  input.copy(out, 0, 0, limit);

  // The load commands come first: they are in the first page, which is hashed below.
  const linkeditSize = out.length - Number(input.readBigUInt64LE(linkedit + 40));
  out.writeUInt32LE(size, signature + 12);
  out.writeBigUInt64LE(BigInt(linkeditSize), linkedit + 48);
  out.writeBigUInt64LE(BigInt(Math.ceil(linkeditSize / MEMORY_PAGE) * MEMORY_PAGE), linkedit + 32);

  const blob = out.subarray(limit);
  [SUPER_BLOB, size, 1, 0, SUPER_BLOB_HEADER].forEach((v, i) => blob.writeUInt32BE(v, i * 4));
  const directory = blob.subarray(SUPER_BLOB_HEADER);
  [
    CODE_DIRECTORY,
    directorySize,
    DIRECTORY_VERSION,
    FLAGS,
    hashes,
    DIRECTORY_HEADER, // where the identifier starts
    0, // special slots
    pages,
    limit,
  ].forEach((v, i) => directory.writeUInt32BE(v, i * 4));
  directory.set([HASH_SIZE, HASH_SHA256, 0, PAGE_BITS], 36);
  directory.writeBigUInt64BE(text.offset, 64);
  directory.writeBigUInt64BE(text.size, 72);
  directory.writeBigUInt64BE(1n, 80); // CS_EXECSEG_MAIN_BINARY
  name.copy(directory, DIRECTORY_HEADER);
  for (let page = 0; page < pages; page++) {
    // The last page is hashed up to the limit: bun pads it with zeros, and macOS does not.
    const content = out.subarray(page * PAGE, Math.min((page + 1) * PAGE, limit));
    createHash('sha256')
      .update(content)
      .digest()
      .copy(directory, hashes + page * HASH_SIZE);
  }
  return out;
}
