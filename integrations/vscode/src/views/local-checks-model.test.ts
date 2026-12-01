import { describe, expect, it } from 'vitest';
import type { EngineStatus } from '../protocol';
import { engineRows, localCheckRows, localCheckRowsFor } from './local-checks-model';

function status(over: Partial<EngineStatus>): EngineStatus {
  return {
    engine: 'ruff',
    state: 'idle',
    reason: null,
    lastFile: null,
    durationMs: null,
    at: null,
    ...over,
  };
}

describe('engineRows', () => {
  it('explains the empty state', () => {
    expect(engineRows(null)).toMatchObject([
      { label: 'Local checks start with the first file you open.', icon: 'info' },
    ]);
  });

  it('shows a ran engine', () => {
    const [row] = engineRows([status({ state: 'ran', lastFile: 'src/a.py', durationMs: 30 })]);
    expect(row).toMatchObject({
      label: 'Ruff (Python)',
      description: 'src/a.py · 30 ms',
      icon: 'pass',
      color: 'passed',
    });
  });

  it('shows idle, off, skipped and blocked in the order received', () => {
    const rows = engineRows([
      status({ engine: 'pmd' }),
      status({ engine: 'ruff', state: 'off' }),
      status({ engine: 'gitleaks', state: 'skipped', reason: 'Needs a trusted workspace.' }),
      status({ engine: 'govet', state: 'blocked', reason: 'Go is not installed.' }),
    ]);
    expect(rows.map((r) => r.label)).toEqual([
      'PMD (Java, on save)',
      'Ruff (Python)',
      'Gitleaks (secrets)',
      'go vet (Go, on save)',
    ]);
    expect(rows[0]).toMatchObject({
      description: 'not used yet',
      icon: 'circle-outline',
      tooltip: 'No file of its languages has been opened yet.',
    });
    expect(rows[1]).toMatchObject({
      description: 'off in settings',
      icon: 'circle-slash',
      command: { command: 'qualor.engine.open', arguments: ['ruff', 'off'] },
    });
    expect(rows[2]).toMatchObject({
      description: 'Needs a trusted workspace.',
      icon: 'warning',
      command: { command: 'qualor.engine.open', arguments: ['gitleaks', 'skipped'] },
    });
    expect(rows[3]).toMatchObject({
      description: 'Go is not installed.',
      icon: 'error',
      color: 'failed',
      command: { command: 'qualor.engine.open', arguments: ['govet', 'blocked'] },
    });
  });
});

describe('localCheckRows', () => {
  const engines = [status({ state: 'ran', lastFile: 'a.py', durationMs: 1 })];

  it('says Qualor is starting while the LSP starts', () => {
    expect(localCheckRows({ gate: 'starting', engines: null })).toEqual([
      { id: 'engines.starting', label: 'Qualor is starting…', icon: 'loading~spin' },
    ]);
  });

  it('says the analysis is not running while stopped or unavailable, and opens the output', () => {
    for (const gate of ['stopped', 'unavailable'] as const) {
      expect(localCheckRows({ gate, engines: null })).toEqual([
        {
          id: 'engines.stopped',
          label: "Qualor's analysis is not running.",
          icon: 'circle-slash',
          command: { command: 'qualor.showOutput' },
        },
      ]);
    }
  });

  it('lists the engines otherwise', () => {
    expect(localCheckRows({ gate: null, engines })).toEqual(engineRows(engines));
    expect(localCheckRows({ gate: 'untrusted', engines })).toEqual(engineRows(engines));
    expect(localCheckRows({ gate: null, engines: null })).toEqual(engineRows(null));
  });
});

describe('localCheckRowsFor', () => {
  const engines = [
    status({ engine: 'ruff', state: 'ran' }),
    status({ engine: 'pmd', state: 'skipped', reason: 'Java 17 or newer is needed.' }),
    status({ engine: 'gitleaks', state: 'idle' }),
    status({ engine: 'sonarjs', state: 'blocked', reason: 'Windows blocked it.' }),
    status({ engine: 'quality', state: 'off' }),
  ];

  it('lists only the skipped and blocked engines in problems mode, in order', () => {
    const { rows, shown } = localCheckRowsFor({ gate: null, engines }, 'problems');
    expect(rows.map((r) => r.id)).toEqual(['engine.pmd', 'engine.sonarjs']);
    expect(rows).toEqual([engineRows(engines)[1], engineRows(engines)[3]]);
    expect(shown).toBe(true);
  });

  it('shows the not-running row when the analysis is stopped or unavailable', () => {
    for (const gate of ['stopped', 'unavailable'] as const) {
      const { rows, shown } = localCheckRowsFor({ gate, engines: null }, 'problems');
      expect(rows.map((r) => r.id)).toEqual(['engines.stopped']);
      expect(shown).toBe(true);
    }
  });

  it('shows nothing in problems mode without a problem', () => {
    const calm = [
      status({ state: 'ran' }),
      status({ engine: 'pmd', state: 'idle' }),
      status({ engine: 'gitleaks', state: 'off' }),
    ];
    for (const s of [
      { gate: null, engines: calm },
      { gate: 'untrusted' as const, engines: calm },
      { gate: 'starting' as const, engines: null },
      { gate: null, engines: null },
    ]) {
      expect(localCheckRowsFor(s, 'problems')).toEqual({ rows: [], shown: false });
    }
  });

  it('lists everything in all mode and always shows the view', () => {
    for (const s of [
      { gate: null, engines },
      { gate: null, engines: null },
      { gate: 'starting' as const, engines: null },
      { gate: 'stopped' as const, engines: null },
    ]) {
      expect(localCheckRowsFor(s, 'all')).toEqual({ rows: localCheckRows(s), shown: true });
    }
  });
});
