import { describe, expect, it } from 'vitest';
import type { EngineStatus } from '../protocol';
import { engineRows } from './local-checks-model';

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
