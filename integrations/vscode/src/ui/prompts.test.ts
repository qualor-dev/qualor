import { describe, expect, it } from 'vitest';
import { FakePrompts } from '../../test/helpers/fake-prompts';
import { PromptsRef, runCancellable } from './prompts';

/** A CancellationToken the test cancels by hand. */
function token(cancelled = false) {
  const listeners = new Set<() => void>();
  const t = {
    isCancellationRequested: cancelled,
    onCancellationRequested: (listener: () => void) => {
      listeners.add(listener);
      return { dispose: () => listeners.delete(listener) };
    },
    cancel: () => {
      t.isCancellationRequested = true;
      for (const listener of [...listeners]) listener();
    },
    listeners: () => listeners.size,
  };
  return t;
}

describe('runCancellable', () => {
  it("returns the task's result and stops listening", async () => {
    const t = token();
    let seen: AbortSignal | undefined;
    const result = await runCancellable((signal) => {
      seen = signal;
      return Promise.resolve(42);
    }, t);
    expect(result).toBe(42);
    expect(seen?.aborted).toBe(false);
    expect(t.listeners()).toBe(0);
  });

  it("aborts the task's signal when the user cancels, and answers 'cancelled' at once", async () => {
    const t = token();
    let seen: AbortSignal | undefined;
    const running = runCancellable((signal) => {
      seen = signal;
      return new Promise<number>(() => undefined); // a task that never ends by itself
    }, t);
    t.cancel();
    await expect(running).resolves.toBe('cancelled');
    expect(seen?.aborted).toBe(true);
    expect(t.listeners()).toBe(0);
  });

  it("answers 'cancelled' when the task fails after the cancel", async () => {
    const t = token();
    const running = runCancellable(
      (signal) =>
        new Promise<number>((_resolve, reject) => {
          signal.addEventListener('abort', () => reject(new Error('aborted')));
        }),
      t,
    );
    t.cancel();
    await expect(running).resolves.toBe('cancelled');
  });

  it('hands an aborted signal to a task started after the cancel', async () => {
    let seen: AbortSignal | undefined;
    const result = await runCancellable((signal) => {
      seen = signal;
      return new Promise<number>(() => undefined);
    }, token(true));
    expect(result).toBe('cancelled');
    expect(seen?.aborted).toBe(true);
  });

  it('passes on a failure of the task', async () => {
    await expect(runCancellable(() => Promise.reject(new Error('boom')), token())).rejects.toThrow(
      'boom',
    );
  });
});

describe('PromptsRef', () => {
  it('forwards to the prompts set last', async () => {
    const first = new FakePrompts();
    const second = new FakePrompts();
    const ref = new PromptsRef(first);
    ref.info('one');
    ref.set(second);
    ref.info('two');
    ref.error('three');
    second.inputAnswers.push('typed');
    second.confirmAnswers.push(true);
    second.chooseAnswers.push('B');
    expect(await ref.inputBox({ prompt: 'p' })).toBe('typed');
    expect(await ref.confirm('m', 'd', 'a')).toBe(true);
    expect(await ref.choose('m', ['A', 'B'] as const)).toBe('B');
    expect(await ref.quickPick([{ label: 'x' }], { placeHolder: 'p' })).toBeUndefined();
    expect(await ref.openExternal('https://q.example.com')).toBe(true);
    expect(await ref.progress('t', () => Promise.resolve(7))).toBe(7);
    expect(first.infos).toEqual(['one']);
    expect(second.infos).toEqual(['two']);
    expect(second.errors).toEqual(['three']);
    expect(second.opened).toEqual(['https://q.example.com']);
    expect(second.progressTitles).toEqual(['t']);
  });
});
