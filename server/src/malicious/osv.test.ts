import { describe, expect, it } from 'vitest';
import { changesSince, parseMalwareRecord } from './osv';

const record = (more: object = {}) => ({
  schema_version: '1.7.5',
  id: 'MAL-2025-6794',
  published: '2025-07-31T19:33:29Z',
  modified: '2026-07-23T07:53:03.562857918Z',
  summary: 'Malicious code in num2words (PyPI)',
  affected: [
    {
      package: { name: 'Num2_Words', ecosystem: 'PyPI', purl: 'pkg:pypi/num2words' },
      versions: ['0.5.15', '0.5.16'],
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      database_specific: { source: 'https://example.com' },
    },
  ],
  ...more,
});
const parse = (value: unknown) => parseMalwareRecord(Buffer.from(JSON.stringify(value)));
const pkg = (more: object, name = 'a', ecosystem = 'npm') => ({
  package: { name, ecosystem },
  ...more,
});

describe('parseMalwareRecord', () => {
  it('reads the package, its versions and its ranges', () => {
    expect(parse(record())).toEqual({
      id: 'MAL-2025-6794',
      records: [
        {
          id: 'MAL-2025-6794',
          type: 'pypi',
          name: 'num2-words',
          publishedAt: '2025-07-31T19:33:29.000Z',
          affected: {
            versions: ['0.5.15', '0.5.16'],
            ranges: [{ introduced: '0', fixed: null, lastAffected: null }],
          },
        },
      ],
    });
  });

  it('pairs each start of a range with the end after it', () => {
    const events = [
      { introduced: '1.0.0' },
      { fixed: '1.0.3' },
      { introduced: '2.0.0' },
      { last_affected: '2.1.0' },
      { introduced: '3.0.0' },
    ];
    const ranges = [
      { type: 'SEMVER', events },
      { type: 'GIT', repo: 'https://example.com', events: [{ introduced: '0' }] },
    ];
    expect(parse(record({ affected: [pkg({ ranges })] }))?.records[0]?.affected.ranges).toEqual([
      { introduced: '1.0.0', fixed: '1.0.3', lastAffected: null },
      { introduced: '2.0.0', fixed: null, lastAffected: '2.1.0' },
      { introduced: '3.0.0', fixed: null, lastAffected: null },
    ]);
  });

  it('gives no package for a withdrawn record and for registries it does not know', () => {
    const empty = { id: 'MAL-2025-6794', records: [] };
    expect(parse(record({ withdrawn: '2025-08-01T00:00:00Z' }))).toEqual(empty);
    expect(parse(record({ affected: [pkg({ versions: ['1'] }, 'a', 'Hex')] }))).toEqual(empty);
    expect(parse(record({ affected: [pkg({ versions: ['1'] }, 'a', 'constructor')] }))).toEqual(
      empty,
    );
    // Neither a version nor a range: it says nothing about any version.
    expect(parse(record({ affected: [pkg({})] }))).toEqual(empty);
    expect(parse(record({ affected: undefined }))).toEqual(empty);
  });

  it('puts two entries of one package together', () => {
    const affected = [pkg({ versions: ['1.0.0'] }), pkg({ versions: ['2.0.0'] })];
    const got = parse(record({ affected }));
    expect(got?.records.map((r) => r.affected.versions)).toEqual([['1.0.0', '2.0.0']]);
  });

  it('refuses what is no such record', () => {
    for (const bad of [
      record({ id: 'GHSA-6hxq-p678-4hr2' }),
      record({ id: 'MAL-2025-1/../x' }),
      record({ affected: 'all' }),
      record({ affected: [pkg({ versions: ['1'] }, 'a'.repeat(513))] }),
      record({ affected: [pkg({ versions: ['1'] }, 'a\u0000b')] }),
      [],
      null,
    ]) {
      expect(parse(bad)).toBeNull();
    }
    expect(parseMalwareRecord(Buffer.from('{ "id": '))).toBeNull();
  });

  it('reads each version once, and an odd date as none', () => {
    const versions = ['1.0.0', '', ...Array.from({ length: 30_000 }, () => '2')];
    const got = parse(record({ published: 'soon', affected: [pkg({ versions })] }))?.records[0];
    expect(got?.affected.versions).toEqual(['1.0.0', '2']);
    expect(got?.publishedAt).toBeNull();
  });

  it('refuses a record it could only store in part, which would call malware clean', () => {
    const start = { introduced: '1.0.0' };
    for (const more of [
      { versions: ['1.0.0', 'x'.repeat(257)] },
      { versions: ['1.0.0', '1\u0000'] },
      { versions: Array.from({ length: 20_001 }, (_, i) => `${i}`) },
      { ranges: [{ type: 'SEMVER', events: [{ introduced: '1'.repeat(257) }] }] },
      { ranges: [{ type: 'SEMVER', events: Array.from({ length: 1001 }, () => start) }] },
    ]) {
      expect(parse(record({ affected: [pkg(more)] }))).toBeNull();
    }
  });
});

describe('changesSince', () => {
  const csv = [
    '2026-12-28T11:30:04.880120925Z,MAL-2026-3',
    '2026-12-28T07:11:09.4Z,GHSA-6hxq-p678-4hr2',
    '2026-12-28T06:11:13.97Z,MAL-2026-2',
    '2026-12-28T06:11:13Z,MAL-2026-1',
    '2026-12-20T00:00:00Z,MAL-2025-9',
    '',
  ].join('\n');

  it('names the malware records that changed since the cursor, the newest first', () => {
    const cursor = '2026-12-28T11:30:04.880120925Z';
    // A record written in the same moment as the last one seen is not missed.
    expect(changesSince(csv, '2026-12-28T06:11:13.5Z', true)).toEqual({
      ids: ['MAL-2026-3', 'MAL-2026-2'],
      cursor,
    });
    expect(changesSince(csv, '2026-12-28T06:11:13Z', true)).toEqual({
      ids: ['MAL-2026-3', 'MAL-2026-2', 'MAL-2026-1'],
      cursor,
    });
    expect(changesSince(csv, cursor, true)).toEqual({ ids: ['MAL-2026-3'], cursor });
  });

  it('asks for the whole list when the changes cannot be told', () => {
    expect(changesSince(csv, null, true)).toBe('reload');
    expect(changesSince(csv, 'yesterday', true)).toBe('reload');
    // The part that was read ends before the cursor.
    expect(changesSince(csv, '2026-12-01T00:00:00Z', false)).toBe('reload');
    expect(changesSince(csv, '2026-12-01T00:00:00Z', true)).toMatchObject({
      ids: ['MAL-2026-3', 'MAL-2026-2', 'MAL-2026-1', 'MAL-2025-9'],
    });
    const many = Array.from({ length: 2001 }, (_, i) => `2026-12-28T00:00:00Z,MAL-2026-${i}\n`);
    expect(changesSince(many.join(''), '2026-12-27T00:00:00Z', true)).toBe('reload');
  });

  it('leaves out the line that the end of the part cuts', () => {
    const part = csv.slice(0, csv.indexOf('MAL-2026-1') + 5);
    expect(changesSince(part, '2026-12-28T07:00:00Z', false)).toMatchObject({
      ids: ['MAL-2026-3'],
    });
    // The cut line can be of the same moment as the last whole one.
    expect(changesSince(part, '2026-12-28T06:11:13.97Z', false)).toBe('reload');
  });

  it('refuses a file of another kind', () => {
    for (const bad of ['', '<html></html>\n', 'MAL-2026-1\n', '2026-12-28T00:00:00Z,a b\n']) {
      expect(changesSince(bad, '2026-12-27T00:00:00Z', true), bad).toBe('invalid');
    }
    // Not the newest first: a later line could be a change that nobody sees.
    const turned = '2026-12-20T00:00:00Z,MAL-1-1\n2026-12-28T00:00:00Z,MAL-1-2\n';
    expect(changesSince(turned, '2026-12-27T00:00:00Z', true)).toBe('invalid');
  });
});
