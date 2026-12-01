import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { zipStore } from '../../server/src/support/zip';
import { tarGzFiles, zipFiles } from './archive';

const pad = (n: number): Buffer => Buffer.alloc((512 - (n % 512)) % 512);

/** One ustar entry: a 512-byte header, then the body padded to a block. */
function entry(
  name: string,
  body: string | Buffer,
  o: { type?: string; mode?: number; prefix?: string } = {},
): Buffer {
  const data = Buffer.from(body);
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write((o.mode ?? 0o644).toString(8).padStart(7, '0') + '\0', 100);
  h.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
  h.write(o.type ?? '0', 156);
  h.write('ustar\x0000', 257);
  if (o.prefix !== undefined) h.write(o.prefix, 345, 155);
  return Buffer.concat([h, data, pad(data.length)]);
}
/** A pax record `<length> <key>=<value>\n`, the length counting itself. */
const pax = (key: string, value: string): string => {
  const rest = ` ${key}=${value}\n`;
  let len = rest.length + 1;
  if (String(len).length !== 1) len = rest.length + String(len).length;
  return `${len}${rest}`;
};
const tgz = (...parts: Buffer[]): Buffer => gzipSync(Buffer.concat([...parts, Buffer.alloc(1024)]));

describe('tarGzFiles', () => {
  it('reads ustar files with their modes, a GNU long name and a pax path, and skips a pax global header and directories', () => {
    const long = 'long/' + 'd'.repeat(120) + '/file.txt';
    const files = tarGzFiles(
      tgz(
        entry('pax_global_header', pax('comment', 'abc'), { type: 'g' }),
        entry('dir/', '', { type: '5', mode: 0o755 }),
        entry('dir/run.sh', '#!/bin/sh\n', { mode: 0o755 }),
        entry('././@LongLink', long + '\0', { type: 'L' }),
        entry('truncated', 'long', { mode: 0o600 }),
        entry('PaxHeader', pax('path', 'viapax/name.txt'), { type: 'x' }),
        entry('ignored', 'pax'),
        entry('name.txt', 'prefixed', { prefix: 'pre/fix' }),
      ),
    );
    expect(files.map((f) => [f.name, f.mode, f.data.toString()])).toEqual([
      ['dir/run.sh', 0o755, '#!/bin/sh\n'],
      [long, 0o600, 'long'],
      ['viapax/name.txt', 0o644, 'pax'],
      ['pre/fix/name.txt', 0o644, 'prefixed'],
    ]);
  });

  it('refuses a link entry', () => {
    expect(() => tarGzFiles(tgz(entry('bin/ln', '', { type: '2' })))).toThrow(
      'bin/ln: a link, not a regular file',
    );
    expect(() => tarGzFiles(tgz(entry('hard', '', { type: '1' })))).toThrow(
      'hard: a link, not a regular file',
    );
  });

  it('refuses a name that leaves the archive', () => {
    expect(() => tarGzFiles(tgz(entry('../x', 'x')))).toThrow('../x leaves the archive');
    expect(() => tarGzFiles(tgz(entry('/x', 'x')))).toThrow('/x leaves the archive');
  });
});

/** Patches "version made by" and the external attributes of the first central-directory entry. */
function patched(zip: Buffer, madeBy: number, attributes: number): Buffer {
  const out = Buffer.from(zip);
  const at = out.readUInt32LE(out.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])) + 16);
  out.writeUInt16LE(madeBy, at + 4);
  out.writeUInt32LE(attributes, at + 38);
  return out;
}

describe('zipFiles', () => {
  const zip = zipStore([
    { name: 'a.txt', data: Buffer.from('a') },
    { name: 'dir/', data: Buffer.alloc(0) },
  ]);

  it('gives Unix modes when the zip was made on Unix, and 0o644 otherwise', () => {
    const unix = zipFiles(patched(zip, 0x0314, (0o100755 << 16) >>> 0));
    expect(unix.map((f) => [f.name, f.mode])).toEqual([['a.txt', 0o755]]);
    const other = zipFiles(patched(zip, 0x0014, (0o100755 << 16) >>> 0));
    expect(other.map((f) => [f.name, f.mode])).toEqual([['a.txt', 0o644]]);
  });
});
