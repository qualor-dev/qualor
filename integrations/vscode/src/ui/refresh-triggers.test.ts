import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type Listener<T> = (e: T) => void;

const window = vi.hoisted(() => ({ listeners: [] as Array<(e: { focused: boolean }) => void> }));
const git = vi.hoisted(() => ({
  extension: undefined as unknown,
}));

vi.mock('vscode', () => ({
  window: {
    onDidChangeWindowState: (listener: Listener<{ focused: boolean }>) => {
      window.listeners.push(listener);
      return {
        dispose: () => {
          window.listeners.splice(window.listeners.indexOf(listener), 1);
        },
      };
    },
  },
  extensions: { getExtension: () => git.extension },
}));

const { refreshTriggers } = await import('./refresh-triggers');

const flush = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

describe('refreshTriggers', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] });
    window.listeners.length = 0;
    git.extension = undefined;
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('refreshes every 10 minutes and on focus, at most every 30 seconds', () => {
    const onRefresh = vi.fn();
    const triggers = refreshTriggers(onRefresh);
    vi.advanceTimersByTime(600_000);
    expect(onRefresh).toHaveBeenCalledTimes(1);
    const focus = window.listeners[0];
    focus?.({ focused: true });
    focus?.({ focused: true });
    expect(onRefresh).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(30_000);
    focus?.({ focused: false });
    expect(onRefresh).toHaveBeenCalledTimes(2);
    triggers.dispose();
  });

  it('tells the interval hook every 10 minutes, but not on focus', () => {
    const onInterval = vi.fn();
    const triggers = refreshTriggers(vi.fn(), undefined, onInterval);
    window.listeners[0]?.({ focused: true });
    expect(onInterval).not.toHaveBeenCalled();
    vi.advanceTimersByTime(600_000);
    expect(onInterval).toHaveBeenCalledTimes(1);
    triggers.dispose();
  });

  it('dispose clears the interval and removes its listeners', () => {
    const onRefresh = vi.fn();
    const triggers = refreshTriggers(onRefresh);
    expect(window.listeners).toHaveLength(1);
    triggers.dispose();
    expect(window.listeners).toHaveLength(0);
    vi.advanceTimersByTime(2_000_000);
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it('refreshes when a repository HEAD name changes, and disposes the repository listeners', async () => {
    const repoListeners: Array<() => void> = [];
    const repo = {
      state: {
        HEAD: { name: 'main' } as { name?: string } | undefined,
        onDidChange: (l: () => void) => {
          repoListeners.push(l);
          return {
            dispose: () => {
              repoListeners.splice(repoListeners.indexOf(l), 1);
            },
          };
        },
      },
    };
    git.extension = {
      activate: () =>
        Promise.resolve({
          getAPI: () => ({
            repositories: [repo],
            onDidOpenRepository: () => ({ dispose: () => undefined }),
          }),
        }),
    };
    const onRefresh = vi.fn();
    const triggers = refreshTriggers(onRefresh);
    await flush();
    expect(repoListeners).toHaveLength(1);

    repoListeners[0]?.(); // a change that leaves the branch alone
    expect(onRefresh).not.toHaveBeenCalled();
    repo.state.HEAD = { name: 'feature' };
    repoListeners[0]?.();
    expect(onRefresh).toHaveBeenCalledTimes(1);

    triggers.dispose();
    expect(repoListeners).toHaveLength(0);
  });

  it('logs a git extension that fails to attach, and keeps the other triggers', async () => {
    git.extension = { activate: () => Promise.reject(new Error('git is off')) };
    const log = vi.fn();
    const onRefresh = vi.fn();
    const triggers = refreshTriggers(onRefresh, log);
    await flush();
    expect(log).toHaveBeenCalledTimes(1);
    expect(String(log.mock.calls[0]?.[0])).toContain('git extension');
    vi.advanceTimersByTime(600_000);
    expect(onRefresh).toHaveBeenCalledTimes(1);
    triggers.dispose();
  });
});
