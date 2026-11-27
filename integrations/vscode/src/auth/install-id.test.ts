import { describe, expect, it } from 'vitest';
import type { SecretStore } from './secret-store';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import { SECRET_KEYS } from '../constants';
import { CIMD_REDIRECT_URIS, cimdClientId, createInstallId, installId } from './install-id';

describe('install id', () => {
  it('creates 24-character lower-case ids', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 1000; i += 1) {
      const id = createInstallId();
      expect(id).toMatch(/^[a-z0-9]{24}$/);
      seen.add(id);
    }
    expect(seen.size).toBe(1000);
  });

  it('keeps the first id in qualor.installId and replaces an invalid one', async () => {
    const store = new FakeSecretStore();
    const first = await installId(store);
    expect(first).toMatch(/^[a-z0-9]{24}$/);
    expect(await installId(store)).toBe(first);
    expect(store.data.get(SECRET_KEYS.installId)).toBe(first);
    await store.store(SECRET_KEYS.installId, 'not-valid');
    const replaced = await installId(store);
    expect(replaced).toMatch(/^[a-z0-9]{24}$/);
    expect(store.data.get(SECRET_KEYS.installId)).toBe(replaced);
  });

  it('after a real race the store holds one valid id and later calls return it', async () => {
    const store = new FakeSecretStore();
    // Both hosts finish their first read (nothing stored) before either writes.
    let firstReads = 0;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const host = (writeDelayMs: number): SecretStore => {
      const inner = store.view(0);
      let first = true;
      return {
        ...inner,
        get: async (key) => {
          const value = await inner.get(key);
          if (first) {
            first = false;
            firstReads += 1;
            if (firstReads === 2) release();
            await gate;
          }
          return value;
        },
        store: async (key, value) => {
          await new Promise((resolve) => setTimeout(resolve, writeDelayMs));
          await inner.store(key, value);
        },
      };
    };
    const a = host(0);
    const b = host(30);
    const [idA, idB] = await Promise.all([installId(a), installId(b)]);
    expect(firstReads).toBe(2);
    const stored = store.data.get(SECRET_KEYS.installId);
    expect(stored).toMatch(/^[a-z0-9]{24}$/);
    expect([idA, idB]).toContain(stored);
    expect(await installId(a)).toBe(stored);
    expect(await installId(b)).toBe(stored);
  });

  it('builds the per-install CIMD client id', () =>
    expect(cimdClientId('abcdefghijklmnopqrstuvwx')).toBe(
      'https://qualor.dev/clients/vscode/abcdefghijklmnopqrstuvwx.json',
    ));

  it('lists the five redirect URIs of the CIMD document, in order', () =>
    expect(CIMD_REDIRECT_URIS).toEqual([
      'vscode://qualor.qualor-vscode/auth',
      'vscode-insiders://qualor.qualor-vscode/auth',
      'cursor://qualor.qualor-vscode/auth',
      'windsurf://qualor.qualor-vscode/auth',
      'vscodium://qualor.qualor-vscode/auth',
    ]));
});
