import { describe, expect, it } from 'vitest';
import { STATE_KEYS } from '../constants';
import { ServerConfirmations, type Memento } from './confirmations';

function memento(initial?: unknown): Memento & { store: Map<string, unknown> } {
  const store = new Map<string, unknown>();
  if (initial !== undefined) store.set(STATE_KEYS.confirmedServers, initial);
  return {
    store,
    get: <T>(key: string) => store.get(key) as T | undefined,
    update: (key, value) => {
      store.set(key, value);
      return Promise.resolve();
    },
  };
}

describe('ServerConfirmations', () => {
  it('remembers confirmed servers by normalised URL in qualor.confirmedServers', async () => {
    const m = memento();
    const confirmations = new ServerConfirmations(m);
    await confirmations.add('https://Q.example.com/');
    await confirmations.add('https://q.example.com');
    expect(confirmations.all()).toEqual(new Set(['https://q.example.com']));
    expect(m.store.get('qualor.confirmedServers')).toEqual(['https://q.example.com']);
    expect(new ServerConfirmations(m).all()).toEqual(new Set(['https://q.example.com']));
  });

  it('ignores an address that is not a server URL', async () => {
    const m = memento();
    await new ServerConfirmations(m).add('nope');
    expect(m.store.has('qualor.confirmedServers')).toBe(false);
  });

  it('ignores a malformed stored confirmation list', async () => {
    for (const bad of ['text', 5, { a: 1 }, null]) {
      expect(new ServerConfirmations(memento(bad)).all().size).toBe(0);
    }
    const mixed = new ServerConfirmations(memento(['https://a.example.com', 3, 'nope']));
    expect(mixed.all()).toEqual(new Set(['https://a.example.com']));
  });
});
