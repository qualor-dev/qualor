import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { binaryFormat } from './binary';
import { signMachO } from './macho';

const PAGE = 4096;
const ARM64 = 0x0100000c;
const X64 = 0x01000007;
const TEXT_SIZE = 3 * PAGE;
const LINKEDIT = 4 * PAGE;
/** Code ends 720 bytes into its last page, as in a real program: that page is hashed as it is. */
const CODE_END = 5 * PAGE + 720;

/** What `bun build --compile` leaves: a program whose signature no longer fits its content. */
function program(cpu: number, o: { oldSignature?: number; signed?: boolean } = {}): Buffer {
  const old = o.oldSignature ?? 400;
  const b = Buffer.alloc(CODE_END + old, 0xee);
  for (let i = 0; i < CODE_END; i++) b[i] = i % 251;
  const segment = (at: number, name: string, fileoff: number, filesize: number): void => {
    b.fill(0, at, at + 72);
    b.writeUInt32LE(0x19, at);
    b.writeUInt32LE(72, at + 4);
    b.write(name, at + 8, 'latin1');
    b.writeBigUInt64LE(0x100000000n + BigInt(fileoff), at + 24);
    b.writeBigUInt64LE(BigInt(Math.ceil(filesize / 0x4000) * 0x4000), at + 32);
    b.writeBigUInt64LE(BigInt(fileoff), at + 40);
    b.writeBigUInt64LE(BigInt(filesize), at + 48);
  };
  b.fill(0, 0, 32);
  b.writeUInt32LE(0xfeedfacf, 0);
  b.writeUInt32LE(cpu, 4);
  b.writeUInt32LE(2, 12);
  b.writeUInt32LE(o.signed === false ? 2 : 3, 16);
  segment(32, '__TEXT', 0, TEXT_SIZE);
  segment(104, '__LINKEDIT', LINKEDIT, CODE_END + old - LINKEDIT);
  b.writeUInt32LE(0x1d, 176);
  b.writeUInt32LE(16, 180);
  b.writeUInt32LE(CODE_END, 184);
  b.writeUInt32LE(old, 188);
  return b;
}

const sha256 = (data: Uint8Array): string => createHash('sha256').update(data).digest('hex');

/** The signature read back as macOS reads it (xnu bsd/kern/ubc_subr.c, `cs_validate_hash`). */
function signatureOf(b: Buffer) {
  const at = b.readUInt32LE(184);
  const size = b.readUInt32LE(188);
  const directory = at + b.readUInt32BE(at + 16);
  const limit = b.readUInt32BE(directory + 32);
  const pages = b.readUInt32BE(directory + 28);
  const hashes = directory + b.readUInt32BE(directory + 16);
  const identifier = directory + b.readUInt32BE(directory + 20);
  const wrongPages: number[] = [];
  for (let p = 0; p < pages; p++) {
    // The last page is hashed up to the limit, not to the end of the page.
    const actual = sha256(b.subarray(p * PAGE, Math.min((p + 1) * PAGE, limit)));
    const stored = b.subarray(hashes + p * 32, hashes + (p + 1) * 32).toString('hex');
    if (actual !== stored) wrongPages.push(p);
  }
  return {
    magics: [b.readUInt32BE(at), b.readUInt32BE(directory)].map((m) => m.toString(16)),
    blobSize: b.readUInt32BE(at + 4),
    size,
    end: at + size,
    limit,
    pages,
    wrongPages,
    flags: b.readUInt32BE(directory + 12),
    hash: [b[directory + 36], b[directory + 37], b[directory + 39]],
    identifier: b.toString('latin1', identifier, b.indexOf(0, identifier)),
    mainBinary: b.readBigUInt64BE(directory + 80),
    text: [b.readBigUInt64BE(directory + 64), b.readBigUInt64BE(directory + 72)],
  };
}

describe('the signature of the macOS programs (release.md §4)', () => {
  it.each([
    ['Apple silicon', ARM64, 'arm64'],
    ['Intel', X64, 'x64'],
  ] as const)('%s: every page has its hash, the last one unpadded', (_name, cpu, arch) => {
    const signed = signMachO(program(cpu), 'qualor');
    expect(signatureOf(signed)).toMatchObject({
      magics: ['fade0cc0', 'fade0c02'],
      limit: CODE_END,
      pages: 6,
      wrongPages: [],
      flags: 0x20002,
      hash: [32, 2, 12],
      identifier: 'qualor',
      mainBinary: 1n,
      text: [0n, BigInt(TEXT_SIZE)],
    });
    expect(binaryFormat(signed)).toEqual({ format: 'macho', arch });
  });

  it.each([
    ['longer', 9000],
    ['shorter', 40],
  ])('ends the file with the signature when the old one was %s', (_name, oldSignature) => {
    const input = program(X64, { oldSignature });
    const before = Buffer.from(input);
    const signed = signMachO(input, 'qualor');
    const s = signatureOf(signed);
    expect([s.end, s.blobSize]).toEqual([signed.length, s.size]);
    // __LINKEDIT holds the signature, in the file and in memory.
    const fileSize = Number(signed.readBigUInt64LE(104 + 48));
    expect(LINKEDIT + fileSize).toBe(signed.length);
    const memory = Number(signed.readBigUInt64LE(104 + 32));
    expect(memory).toBeGreaterThanOrEqual(fileSize);
    expect(memory % 0x4000).toBe(0);
    // Nothing else changes, and the input is left alone.
    expect(sha256(signed.subarray(192, CODE_END))).toBe(sha256(before.subarray(192, CODE_END)));
    expect(input.equals(before)).toBe(true);
  });

  it('gives the same file when it signs a signed one', () => {
    const once = signMachO(program(ARM64), 'qualor');
    expect(signMachO(once, 'qualor').equals(once)).toBe(true);
  });

  it('refuses a file it cannot sign', () => {
    expect(() => signMachO(Buffer.from('\x7fELF'.padEnd(64, '\0')), 'qualor')).toThrow(
      'not a 64-bit Mach-O program',
    );
    expect(() => signMachO(program(ARM64, { signed: false }), 'qualor')).toThrow(
      'no code signature to replace',
    );
    const cut = program(ARM64);
    expect(() => signMachO(cut.subarray(0, CODE_END - 1), 'qualor')).toThrow(
      'its code signature is outside the file',
    );
  });
});
