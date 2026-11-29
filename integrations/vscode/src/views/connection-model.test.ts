import { describe, expect, it } from 'vitest';
import type { QualorBinding } from '../protocol';
import type { Shown } from '../ui/folder-view';
import { connectionRows, connectionWelcome, isBound, openInQualorTarget } from './connection-model';
import { branchUrl, issuesUrl } from './links';

const COND = 'Coverage on new code: 61.5% (fails when less than 80%)';

function binding(over: Partial<QualorBinding> = {}): QualorBinding {
  return {
    folderUri: 'file:///w',
    state: 'connected',
    serverUrl: 'https://review.qualor.dev',
    serverVersion: '0.18.0',
    project: { id: 'p1', key: 'qualor-cc', name: 'Qualor CC' },
    branch: { id: 'b1', name: 'main', source: 'branch' },
    lastAnalysisAt: '2026-11-29T10:00:00Z',
    aiAvailable: false,
    gate: { status: 'failed', failed: [COND] },
    message: null,
    ...over,
  };
}

function shown(b: QualorBinding | null, over: Partial<Shown> = {}): Shown {
  return {
    folderUri: 'file:///w',
    gate: null,
    binding: b,
    engines: null,
    host: 'review.qualor.dev',
    ...over,
  };
}

const fmt = (iso: string): string => `<${iso}>`;

describe('connectionRows', () => {
  it('lists a connected binding', () => {
    const rows = connectionRows(shown(binding()), fmt);
    expect(rows.map((r) => [r.label, r.description])).toEqual([
      ['Server', 'review.qualor.dev · 0.18.0'],
      ['Project', 'Qualor CC (qualor-cc)'],
      ['Branch', 'main'],
      ['Last analysis', '<2026-11-29T10:00:00Z>'],
      ['Quality gate', 'Failed'],
    ]);
    expect(rows[1]?.command).toEqual({ command: 'qualor.selectProject' });
    const gate = rows[4];
    expect(gate?.icon).toBe('error');
    expect(gate?.color).toBe('failed');
    expect(gate?.children).toHaveLength(1);
    expect(gate?.children?.[0]).toMatchObject({ label: COND, icon: 'close' });
  });

  it('shows the other gate states', () => {
    const gateRow = (status: 'passed' | 'error' | 'none') =>
      connectionRows(shown(binding({ gate: { status, failed: [] } })), fmt).find(
        (r) => r.label === 'Quality gate',
      );
    expect(gateRow('passed')).toMatchObject({
      description: 'Passed',
      icon: 'pass',
      color: 'passed',
    });
    expect(gateRow('error')).toMatchObject({
      description: 'Error',
      icon: 'warning',
      tooltip: 'The quality gate could not be evaluated.',
    });
    expect(gateRow('none')).toMatchObject({
      description: 'No quality gate',
      icon: 'circle-outline',
    });
    const none = connectionRows(shown(binding({ gate: null })), fmt);
    expect(none.find((r) => r.label === 'Quality gate')).toBeUndefined();
  });

  it('names the branch source', () => {
    const branch = (source: 'mergeRequest' | 'mainFallback') =>
      connectionRows(shown(binding({ branch: { id: 'b', name: 'main', source } })), fmt).find(
        (r) => r.label === 'Branch',
      )?.description;
    expect(branch('mergeRequest')).toBe('main · merge request');
    expect(branch('mainFallback')).toBe('main · showing main');
  });

  it('adds the message as the last row', () => {
    const rows = connectionRows(shown(binding({ message: 'Hello' })), fmt);
    expect(rows[rows.length - 1]).toMatchObject({ label: 'Hello', icon: 'info' });
    const limited = connectionRows(shown(binding({ state: 'limited', message: 'Old' })), fmt);
    expect(limited[limited.length - 1]).toMatchObject({ label: 'Old', icon: 'info' });
  });

  it('shows the message and Show Output for an error without a project', () => {
    const rows = connectionRows(
      shown(binding({ state: 'error', project: null, branch: null, message: 'No route' })),
      fmt,
    );
    expect(rows.map((r) => r.label)).toEqual(['No route', 'Show Output']);
    expect(rows[0]?.icon).toBe('warning');
    expect(rows[1]?.command).toEqual({ command: 'qualor.showOutput' });
  });

  it('shows no rows when not connected or limited', () => {
    expect(connectionRows(shown(binding({ state: 'signedOut' })), fmt)).toEqual([]);
    expect(connectionRows(shown(null), fmt)).toEqual([]);
  });
});

describe('connectionWelcome', () => {
  it('maps the states', () => {
    expect(connectionWelcome(shown(binding({ state: 'local' })))).toBe('signIn');
    expect(connectionWelcome(shown(binding({ state: 'signedOut' })))).toBe('signIn');
    expect(connectionWelcome(shown(null, { gate: 'untrusted' }))).toBe('trust');
    expect(connectionWelcome(shown(null, { gate: 'unconfirmed' }))).toBe('confirm');
    expect(connectionWelcome(shown(null, { gate: 'noFolder' }))).toBe('noFolder');
    expect(connectionWelcome(shown(null, { gate: 'starting' }))).toBe('starting');
    expect(connectionWelcome(shown(null, { gate: 'unavailable' }))).toBe('unavailable');
    expect(connectionWelcome(shown(null, { gate: 'stopped' }))).toBe('unavailable');
    expect(connectionWelcome(shown(binding()))).toBeNull();
  });
});

describe('isBound', () => {
  it('is a connected or limited binding with no gate', () => {
    expect(isBound(shown(binding()))).toBe(true);
    expect(isBound(shown(binding({ state: 'limited' })))).toBe(true);
    expect(isBound(shown(binding({ branch: null })))).toBe(true);
    expect(isBound(shown(binding(), { gate: 'stopped' }))).toBe(false);
    expect(isBound(shown(binding({ state: 'signedOut' })))).toBe(false);
    expect(isBound(shown(binding({ state: 'error' })))).toBe(false);
    expect(isBound(shown(null))).toBe(false);
  });
});

describe('openInQualorTarget', () => {
  it('opens the branch page, or the issue list', () => {
    const s = shown(binding());
    expect(openInQualorTarget(s, undefined)).toEqual({
      url: branchUrl('https://review.qualor.dev', 'p1', 'b1'),
    });
    expect(openInQualorTarget(s, 'issues')).toEqual({
      url: issuesUrl('https://review.qualor.dev', 'p1', 'b1'),
    });
  });

  it('asks to sign in first without a bound binding', () => {
    const info = { info: 'Sign in to a Qualor server first.' };
    expect(openInQualorTarget(shown(null), undefined)).toEqual(info);
    expect(openInQualorTarget(shown(binding({ state: 'signedOut' })), undefined)).toEqual(info);
    expect(openInQualorTarget(shown(binding(), { gate: 'stopped' }), 'issues')).toEqual(info);
  });

  it('says there is no analysis when bound without a branch', () => {
    expect(openInQualorTarget(shown(binding({ branch: null })), undefined)).toEqual({
      info: 'No analysis of this branch yet.',
    });
  });
});
