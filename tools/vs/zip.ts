import { crc32, deflateRawSync } from 'node:zlib';

export interface ZipInput {
  name: string;
  data: Buffer;
  compress?: boolean;
}

const UTF8_FLAG = 0x0800;
const DOS_TIME = 0;
const DOS_DATE = 0x5421; // 2022-01-01 deterministic timestamp

/** Writes a deterministic standard PKZIP archive compatible with `.NET ZipFile` and `zipListing`. */
export function writeZip(entries: readonly ZipInput[]): Buffer {
  if (entries.length >= 0xffff) {
    throw new Error(`too many zip entries (${entries.length}): ZIP64 is not supported`);
  }
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const name = Buffer.from(entry.name.replaceAll('\\', '/'), 'utf8');
    const raw = entry.data;
    const shouldCompress = entry.compress !== false && raw.length > 64;
    const compressed = shouldCompress ? deflateRawSync(raw, { level: 6 }) : raw;
    const method = shouldCompress && compressed.length < raw.length ? 8 : 0;
    const payload = method === 8 ? compressed : raw;
    const sum = crc32(raw) >>> 0;

    const local = Buffer.alloc(30 + name.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(UTF8_FLAG, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(sum, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    name.copy(local, 30);

    const cd = Buffer.alloc(46 + name.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(UTF8_FLAG, 8);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt16LE(DOS_TIME, 12);
    cd.writeUInt16LE(DOS_DATE, 14);
    cd.writeUInt32LE(sum, 16);
    cd.writeUInt32LE(payload.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(name.length, 28);
    cd.writeUInt16LE(0, 30);
    cd.writeUInt16LE(0, 32);
    cd.writeUInt16LE(0, 34);
    cd.writeUInt16LE(0, 36);
    cd.writeUInt32LE(0, 38);
    cd.writeUInt32LE(offset, 42);
    name.copy(cd, 46);

    locals.push(local, payload);
    central.push(cd);
    offset += local.length + payload.length;
  }

  const centralBuf = Buffer.concat(central);
  if (offset >= 0xffffffff || centralBuf.length >= 0xffffffff) {
    throw new Error('zip archive exceeds 4 GiB limit: ZIP64 is not supported');
  }
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...locals, centralBuf, eocd]);
}
