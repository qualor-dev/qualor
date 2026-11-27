import { describe, expect, it } from 'vitest';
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

  it('converges when two hosts race on a fresh install', async () => {
    const store = new FakeSecretStore();
    const [a, b] = await Promise.all([installId(store.view(0)), installId(store.view(40))]);
    expect(a).toBe(b);
    expect(store.data.get(SECRET_KEYS.installId)).toBe(a);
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
