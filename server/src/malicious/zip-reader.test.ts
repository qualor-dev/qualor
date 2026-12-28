import { writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { crc32, deflateRawSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { zipEntries, ZipProblem, type ZipLimits } from './zip-reader';

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'qualor-zip-'));
});
afterEach(() => rm(dir, { recursive: true, force: true }));

interface Entry {
  name: string;
  text: string;
  stored?: boolean;
  /** Changes to the directory's fields, to write a broken file. */
  method?: number;
  flags?: number;
  size?: number;
  offset?: number;
}

const u16 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n);
  return b;
};
const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const u64 = (n: number) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};
const FULL = 0xffffffff;

/** A zip file; `zip64` writes sizes, offsets and counts the way files over 4 GiB have them. */
function zip(entries: Entry[], { zip64 = false, comment = '' } = {}): Buffer {
  const bodies: Buffer[] = [];
  const directory: Buffer[] = [];
  let at = 0;
  for (const e of entries) {
    const raw = Buffer.from(e.text);
    const data = e.stored ? raw : deflateRawSync(raw);
    const name = Buffer.from(e.name);
    const method = e.method ?? (e.stored ? 0 : 8);
    const head = [u16(e.flags ?? 0), u16(method), u32(0), u32(crc32(raw))];
    const local = [Buffer.from('PK\u0003\u0004'), u16(45), ...head, u32(data.length)];
    // The local extra field differs from the directory's, as most tools write it.
    bodies.push(Buffer.concat([...local, u32(raw.length), u16(name.length), u16(4)]));
    bodies.push(name, Buffer.from([9, 9, 0, 0]), data);
    const size = e.size ?? raw.length;
    const offset = e.offset ?? at;
    const extra = zip64
      ? Buffer.concat([u16(1), u16(24), u64(size), u64(data.length), u64(offset)])
      : Buffer.alloc(0);
    directory.push(
      Buffer.concat([
        Buffer.from('PK\u0001\u0002'),
        u16(45),
        u16(45),
        ...head,
        u32(zip64 ? FULL : data.length),
        u32(zip64 ? FULL : size),
        u16(name.length),
        u16(extra.length),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(zip64 ? FULL : offset),
        name,
        extra,
      ]),
    );
    at += 30 + name.length + 4 + data.length;
  }
  const list = Buffer.concat(directory);
  const n = entries.length;
  const end64 = zip64
    ? Buffer.concat([
        Buffer.from('PK\u0006\u0006'),
        u64(44),
        u16(45),
        u16(45),
        u32(0),
        u32(0),
        u64(n),
        u64(n),
        u64(list.length),
        u64(at),
        Buffer.from('PK\u0006\u0007'),
        u32(0),
        u64(at + list.length),
        u32(1),
      ])
    : Buffer.alloc(0);
  const end = Buffer.concat([
    Buffer.from('PK\u0005\u0006'),
    u16(0),
    u16(0),
    u16(zip64 ? 0xffff : n),
    u16(zip64 ? 0xffff : n),
    u32(zip64 ? FULL : list.length),
    u32(zip64 ? FULL : at),
    u16(comment.length),
    Buffer.from(comment),
  ]);
  return Buffer.concat([...bodies, list, end64, end]);
}

const LIMITS: ZipLimits = { entries: 1000, entryBytes: 10_000, totalBytes: 100_000 };
const wanted = (name: string) => name.startsWith('MAL-');

async function read(body: Buffer, limits: Partial<ZipLimits> = {}) {
  const file = path.join(dir, 'a.zip');
  writeFileSync(file, body);
  const out: [string, string][] = [];
  for await (const e of zipEntries(file, wanted, { ...LIMITS, ...limits })) {
    out.push([e.name, e.body.toString('utf8')]);
  }
  return out;
}
const codeOf = async (body: Buffer, limits: Partial<ZipLimits> = {}) => {
  try {
    await read(body, limits);
    return 'ok';
  } catch (err) {
    if (err instanceof ZipProblem) return err.code;
    throw err;
  }
};

const MAL = { name: 'MAL-1.json', text: '{"id":"MAL-1"}' };

describe('zipEntries', () => {
  it.each([false, true])('gives the entries asked for (ZIP64: %s)', async (zip64) => {
    const entries = [
      MAL,
      { name: 'GHSA-1.json', text: 'x'.repeat(50_000) },
      { name: 'MAL-2.json', text: '{"id":"MAL-2"}', stored: true },
      { name: 'MAL-3.json', text: '' },
    ];
    expect(await read(zip(entries, { zip64, comment: 'a comment' }))).toEqual([
      ['MAL-1.json', '{"id":"MAL-1"}'],
      ['MAL-2.json', '{"id":"MAL-2"}'],
      ['MAL-3.json', ''],
    ]);
    expect(await read(zip([], { zip64 }))).toEqual([]);
  });

  it('reads a directory longer than one piece, and lets others work meanwhile', async () => {
    const entries = Array.from({ length: 12_000 }, (_, i) => ({
      name: `MAL-${i}-${'n'.repeat(120)}.json`,
      text: `${i}`,
    }));
    let turns = 0;
    let done = false;
    const count = () => {
      turns += 1;
      if (!done) setImmediate(count);
    };
    setImmediate(count);
    const got = await read(zip(entries), { entries: 12_000 });
    done = true;
    expect(got).toHaveLength(12_000);
    expect(got[11_999]?.[1]).toBe('11999');
    expect(turns).toBeGreaterThan(20);
  });

  it('refuses what is no whole zip file', async () => {
    const whole = zip([MAL, { ...MAL, name: 'MAL-2.json' }]);
    expect(await codeOf(whole)).toBe('ok');
    for (const [name, body] of Object.entries({
      empty: Buffer.alloc(0),
      html: Buffer.from('<html>not found</html>'.repeat(100)),
      cut: whole.subarray(0, whole.length - 30),
      headless: whole.subarray(20),
      encrypted: zip([{ ...MAL, flags: 1 }]),
      'another method': zip([{ ...MAL, method: 12 }]),
      'a body that is longer than it says': zip([{ ...MAL, size: 3 }]),
      'a body that is shorter than it says': zip([{ ...MAL, size: 300 }]),
      'an entry outside the file': zip([{ ...MAL, offset: 1_000_000 }]),
      'an entry that is no entry': zip([{ ...MAL, offset: 7 }]),
      'an entry far outside': zip([{ ...MAL, offset: 2 ** 52 }], { zip64: true }),
    })) {
      expect(await codeOf(body), name).toBe('INVALID_ZIP');
    }
  });

  it('refuses a body with a wrong checksum', async () => {
    const body = zip([{ ...MAL, stored: true }]);
    body[body.indexOf('{"id"') + 2] = 0x58;
    expect(await codeOf(body)).toBe('INVALID_ZIP');
  });

  it('refuses more than the limits, before it is unpacked', async () => {
    const big = { name: 'MAL-9.json', text: 'a'.repeat(20_000) };
    expect(await codeOf(zip([big]))).toBe('TOO_LARGE');
    // Says it is small, and is not.
    expect(await codeOf(zip([{ ...big, size: 10 }]))).toBe('INVALID_ZIP');
    expect(await codeOf(zip([MAL, MAL, MAL]), { entries: 2 })).toBe('TOO_LARGE');
    expect(await codeOf(zip([MAL, MAL, MAL]), { totalBytes: 30 })).toBe('TOO_LARGE');
    // What nobody asks for is not unpacked, so it does not count.
    expect(await codeOf(zip([{ ...big, name: 'x' }, MAL]))).toBe('ok');
  });

  it('closes the file when the reader stops early', async () => {
    const file = path.join(dir, 'b.zip');
    writeFileSync(file, zip([MAL, MAL]));
    for await (const entry of zipEntries(file, wanted, LIMITS)) {
      expect(entry.name).toBe('MAL-1.json');
      break;
    }
    await rm(file); // refused on Windows while it is open
  });
});
