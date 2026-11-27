import { describe, expect, it } from 'vitest';
import {
  closeAction,
  mergeConfiguration,
  otherSections,
  STOPPED_AFTER_CRASHES,
  versionRefusal,
} from './client-logic';
import { RestartPolicy } from './restart-policy';

describe('workspace/configuration', () => {
  const items = [
    { scopeUri: 'file:///a', section: 'qualor' },
    { scopeUri: 'file:///a', section: 'editor' },
    { scopeUri: 'file:///b', section: 'qualor' },
    { section: 'files.exclude' },
  ];

  it('passes every section but qualor to the default handler, in request order', () => {
    expect(otherSections(items)).toEqual([
      { scopeUri: 'file:///a', section: 'editor' },
      { section: 'files.exclude' },
    ]);
  });

  it('answers qualor per folder and keeps the other answers in their places', () => {
    const settingsFor = (scopeUri: string | undefined): unknown => ({ folder: scopeUri });
    expect(mergeConfiguration(items, ['editor of a', 'excludes'], settingsFor)).toEqual([
      { folder: 'file:///a' },
      'editor of a',
      { folder: 'file:///b' },
      'excludes',
    ]);
  });

  it('answers null for an item the default handler left out', () => {
    expect(mergeConfiguration(items, ['editor of a'], () => 'q')).toEqual([
      'q',
      'editor of a',
      'q',
      null,
    ]);
  });
});

describe('versionRefusal (E11)', () => {
  it('refuses a universal-build CLI with another major.minor', () => {
    expect(
      versionRefusal({ build: 'universal', expectVersion: '0.18.0', serverVersion: '0.17.4' }),
    ).toBe(
      "Qualor's analysis stopped: qualor.cliPath runs Qualor 0.17.4, and this extension (0.18.0) needs 0.18.x.",
    );
  });

  it('accepts a universal-build CLI with the same major.minor', () => {
    expect(
      versionRefusal({ build: 'universal', expectVersion: '0.18.0', serverVersion: '0.18.5' }),
    ).toBeNull();
  });

  it('does not check the platform build', () => {
    expect(
      versionRefusal({ build: 'platform', expectVersion: '0.18.0', serverVersion: '0.17.4' }),
    ).toBeNull();
    expect(
      versionRefusal({ build: 'platform', expectVersion: '0.18.0', serverVersion: undefined }),
    ).toBeNull();
  });
});

describe('closeAction', () => {
  const counting = (): { policy: { onClosed(): 'restart' | 'stop' }; calls: () => number } => {
    let n = 0;
    return {
      policy: {
        onClosed: () => {
          n += 1;
          return 'restart';
        },
      },
      calls: () => n,
    };
  };

  it('ignores a client that is no longer the current one, without counting a crash', () => {
    const { policy, calls } = counting();
    expect(closeAction({ current: false, stopped: false, policy })).toBe('ignore');
    expect(calls()).toBe(0);
  });

  it('ignores a close after a stop, without counting a crash', () => {
    const { policy, calls } = counting();
    expect(closeAction({ current: true, stopped: true, policy })).toBe('ignore');
    expect(calls()).toBe(0);
  });

  it('restarts the current client four times in the window, then stops', () => {
    const policy = new RestartPolicy(() => 0);
    const actions = [1, 2, 3, 4, 5].map(() =>
      closeAction({ current: true, stopped: false, policy }),
    );
    expect(actions).toEqual(['restart', 'restart', 'restart', 'restart', 'stop']);
    expect(STOPPED_AFTER_CRASHES).toBe("Qualor's analysis stopped after it crashed 5 times.");
  });
});
