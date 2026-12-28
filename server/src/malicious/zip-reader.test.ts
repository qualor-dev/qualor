import { writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { zipOf } from '../../test/zip-writer';
import { zipEntries, ZipProblem, type ZipLimits } from './zip-reader';

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'qualor-zip-'));
});
afterEach(() => rm(dir, { recursive: true, force: true }));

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
    expect(await read(zipOf(entries, { zip64, comment: 'a comment' }))).toEqual([
      ['MAL-1.json', '{"id":"MAL-1"}'],
      ['MAL-2.json', '{"id":"MAL-2"}'],
      ['MAL-3.json', ''],
    ]);
    expect(await read(zipOf([], { zip64 }))).toEqual([]);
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
    const got = await read(zipOf(entries), { entries: 12_000 });
    done = true;
    expect(got).toHaveLength(12_000);
    expect(got[11_999]?.[1]).toBe('11999');
    expect(turns).toBeGreaterThan(20);
  });

  it('refuses what is no whole zip file', async () => {
    const whole = zipOf([MAL, { ...MAL, name: 'MAL-2.json' }]);
    expect(await codeOf(whole)).toBe('ok');
    for (const [name, body] of Object.entries({
      empty: Buffer.alloc(0),
      html: Buffer.from('<html>not found</html>'.repeat(100)),
      cut: whole.subarray(0, whole.length - 30),
      headless: whole.subarray(20),
      encrypted: zipOf([{ ...MAL, flags: 1 }]),
      'another method': zipOf([{ ...MAL, method: 12 }]),
      'a body that is longer than it says': zipOf([{ ...MAL, size: 3 }]),
      'a body that is shorter than it says': zipOf([{ ...MAL, size: 300 }]),
      'an entry outside the file': zipOf([{ ...MAL, offset: 1_000_000 }]),
      'an entry that is no entry': zipOf([{ ...MAL, offset: 7 }]),
      'an entry far outside': zipOf([{ ...MAL, offset: 2 ** 52 }], { zip64: true }),
    })) {
      expect(await codeOf(body), name).toBe('INVALID_ZIP');
    }
  });

  it('refuses a body with a wrong checksum', async () => {
    const body = zipOf([{ ...MAL, stored: true }]);
    body[body.indexOf('{"id"') + 2] = 0x58;
    expect(await codeOf(body)).toBe('INVALID_ZIP');
  });

  it('refuses more than the limits, before it is unpacked', async () => {
    const big = { name: 'MAL-9.json', text: 'a'.repeat(20_000) };
    expect(await codeOf(zipOf([big]))).toBe('TOO_LARGE');
    // Says it is small, and is not.
    expect(await codeOf(zipOf([{ ...big, size: 10 }]))).toBe('INVALID_ZIP');
    expect(await codeOf(zipOf([MAL, MAL, MAL]), { entries: 2 })).toBe('TOO_LARGE');
    expect(await codeOf(zipOf([MAL, MAL, MAL]), { totalBytes: 30 })).toBe('TOO_LARGE');
    // What nobody asks for is not unpacked, so it does not count.
    expect(await codeOf(zipOf([{ ...big, name: 'x' }, MAL]))).toBe('ok');
  });

  it('closes the file when the reader stops early', async () => {
    const file = path.join(dir, 'b.zip');
    writeFileSync(file, zipOf([MAL, MAL]));
    for await (const entry of zipEntries(file, wanted, LIMITS)) {
      expect(entry.name).toBe('MAL-1.json');
      break;
    }
    await rm(file); // refused on Windows while it is open
  });
});
