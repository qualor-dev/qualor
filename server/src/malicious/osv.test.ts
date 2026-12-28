import { describe, expect, it } from 'vitest';
import { changesSince, isNewer, parseMalwareRecord, type ChangeList } from './osv';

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
      modified: '2026-07-23T07:53:03.562857918Z',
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
    const empty = {
      id: 'MAL-2025-6794',
      modified: '2026-07-23T07:53:03.562857918Z',
      records: [],
    };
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
  const NEWEST = '2026-12-28T11:30:04.880120925Z';
  const csv = [
    `${NEWEST},GHSA-6hxq-p678-4hr2`,
    '2026-12-28T07:11:09.4Z,MAL-2026-3',
    '2026-12-28T06:11:13.97Z,MAL-2026-2',
    '2026-12-28T06:11:13Z,MAL-2026-1',
    '2026-12-20T00:00:00Z,MAL-2025-9',
    '',
  ].join('\n');
  const listed = (changed: ChangeList['changed'] | undefined) =>
    typeof changed === 'object' ? [...changed.keys()] : changed;
  const idsOf = (text: string, cursor: string | null, complete: boolean) =>
    listed(changesSince(text, cursor, complete)?.changed);

  it('names the malware records that changed since the cursor, the newest first', () => {
    expect(changesSince(csv, '2026-12-28T06:11:13.5Z', true)).toEqual({
      changed: new Map([
        ['MAL-2026-3', '2026-12-28T07:11:09.4Z'],
        ['MAL-2026-2', '2026-12-28T06:11:13.97Z'],
      ]),
      newest: NEWEST,
      newestMalware: '2026-12-28T07:11:09.4Z',
    });
    // A record written in the same moment as the last one seen is not missed.
    expect(idsOf(csv, '2026-12-28T06:11:13Z', true)).toEqual([
      'MAL-2026-3',
      'MAL-2026-2',
      'MAL-2026-1',
    ]);
    expect(idsOf(csv, NEWEST, true)).toEqual([]);
  });

  it('says when the changes cannot be told, or are too many to read one by one', () => {
    expect(idsOf(csv, null, true)).toBe('unknown');
    expect(idsOf(csv, 'yesterday', true)).toBe('unknown');
    // The part that was read ends before the cursor.
    expect(idsOf(csv, '2026-12-01T00:00:00Z', false)).toBe('unknown');
    expect(idsOf(csv, '2026-12-01T00:00:00Z', true)).toHaveLength(4);
    const many = Array.from({ length: 2001 }, (_, i) => `2026-12-28T00:00:00Z,MAL-2026-${i}\n`);
    expect(changesSince(many.join(''), '2026-12-27T00:00:00Z', true)).toEqual({
      changed: 'too_many',
      newest: '2026-12-28T00:00:00Z',
      newestMalware: '2026-12-28T00:00:00Z',
    });
  });

  it('leaves out the line that the end of the part cuts', () => {
    const part = csv.slice(0, csv.indexOf('MAL-2026-1') + 5);
    expect(idsOf(part, '2026-12-28T07:00:00Z', false)).toEqual(['MAL-2026-3']);
    // The cut line can be of the same moment as the last whole one.
    expect(idsOf(part, '2026-12-28T06:11:13.97Z', false)).toBe('unknown');
  });

  it('refuses a file of another kind', () => {
    for (const bad of ['', '<html></html>\n', 'MAL-2026-1\n', '2026-12-28T00:00:00Z,a b\n']) {
      expect(changesSince(bad, '2026-12-27T00:00:00Z', true), bad).toBeNull();
    }
    // Not the newest first: a later line could be a change that nobody sees.
    const turned = '2026-12-20T00:00:00Z,MAL-1-1\n2026-12-28T00:00:00Z,MAL-1-2\n';
    expect(changesSince(turned, '2026-12-27T00:00:00Z', true)).toBeNull();
  });
});

describe('isNewer', () => {
  it('compares the times of OSV, whatever number of digits they have', () => {
    expect(isNewer('2026-12-28T06:11:13.97Z', '2026-12-28T06:11:13Z')).toBe(true);
    expect(isNewer('2026-12-28T06:11:13.970Z', '2026-12-28T06:11:13.97Z')).toBe(false);
    expect(isNewer('2026-12-28T06:11:13.880120925Z', '2026-12-28T06:11:13.880120924Z')).toBe(true);
    expect(isNewer('2026-12-28T06:11:13Z', null)).toBe(true);
    expect(isNewer('nonsense', null)).toBe(false);
    expect(isNewer(null, null)).toBe(false);
  });
});
