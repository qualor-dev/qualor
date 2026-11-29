import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BindingStore } from './bindings';
import type { QualorBinding } from './protocol';

function binding(folderUri: string): QualorBinding {
  return {
    folderUri,
    state: 'connected',
    serverUrl: 'https://qualor.example',
    serverVersion: null,
    project: { id: 'p', key: 'demo', name: 'Demo' },
    branch: null,
    lastAnalysisAt: null,
    aiAvailable: false,
    gate: null,
    message: null,
  };
}

describe('BindingStore', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('keeps the latest binding per folder, prunes and resets', () => {
    const store = new BindingStore('linux');
    store.set(binding('file:///a'));
    store.set(binding('file:///b'));
    expect(store.all()).toHaveLength(2);
    store.prune(['file:///a']);
    expect(store.get('file:///b')).toBeUndefined();
    expect(store.get('file:///a')).toBeDefined();
    store.reset();
    expect(store.all()).toEqual([]);
  });

  it('settled resolves once every named folder has a binding', async () => {
    const store = new BindingStore('linux');
    let done = false;
    const p = store.settled(['file:///a', 'file:///b'], 15_000).then(() => {
      done = true;
    });
    store.set(binding('file:///a'));
    await vi.advanceTimersByTimeAsync(0);
    expect(done).toBe(false);
    store.set(binding('file:///b'));
    await p;
    expect(done).toBe(true);
  });

  it('settled resolves after the timeout when a folder has no binding', async () => {
    const store = new BindingStore('linux');
    let done = false;
    const p = store.settled(['file:///a'], 1_000).then(() => {
      done = true;
    });
    await vi.advanceTimersByTimeAsync(999);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await p;
    expect(done).toBe(true);
  });
});
