import { crc32, deflateRawSync } from 'node:zlib';

/** One file of a test zip. */
export interface ZipEntry {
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

/** A zip file as bytes; `zip64` writes sizes, offsets and counts the way files over 4 GiB have them. */
export function zipOf(entries: ZipEntry[], { zip64 = false, comment = '' } = {}): Buffer {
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
