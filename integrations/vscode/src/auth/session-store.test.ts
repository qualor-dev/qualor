import { describe, expect, it } from 'vitest';
import { FakeSecretStore } from '../../test/helpers/fake-secrets';
import type { SecretStore } from './secret-store';
import { OWN_WRITE_MS, SessionStore, type StoredSession } from './session-store';

const URL_A = 'https://q.example.com';
const URL_B = 'https://other.example.com';

const session = (serverUrl: string, extra: Partial<StoredSession> = {}): StoredSession => ({
  serverUrl,
  kind: 'oauth',
  accessToken: `qlr_oat_${'a'.repeat(32)}`,
  refreshToken: `qlr_ort_${'b'.repeat(32)}`,
  expiresAt: 1_800_000_000_000,
  clientId: 'cid',
  issuer: serverUrl,
  tokenEndpoint: `${serverUrl}/oauth/token`,
  revocationEndpoint: `${serverUrl}/oauth/revoke`,
  account: { id: 'u1', label: 'Ann' },
  createdAt: 1_799_000_000_000,
  ...extra,
});

/** A store whose every operation first waits 0 to 20 turns, picked by a seeded generator. */
function jittered(backing: FakeSecretStore, seed: number): SecretStore {
  let state = seed;
  const turns = async (): Promise<void> => {
    // mulberry32
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    const n = ((t ^ (t >>> 14)) >>> 0) % 21;
    for (let i = 0; i < n; i++) await Promise.resolve();
  };
  return {
    get: async (key) => {
      await turns();
      return backing.get(key);
    },
    store: async (key, value) => {
      await turns();
      await backing.store(key, value);
    },
    delete: async (key) => {
      await turns();
      await backing.delete(key);
    },
    onDidChange: (listener) => backing.onDidChange(listener),
  };
}

describe('SessionStore', () => {
  it('stores, lists and removes sessions per server URL', async () => {
    const backing = new FakeSecretStore();
    const store = new SessionStore(backing);
    await store.write(session(URL_A));
    await store.write(session(URL_B));
    await store.write(session(URL_A, { accessToken: `qlr_oat_${'c'.repeat(32)}` }));
    expect([...backing.data.keys()].sort()).toEqual([
      `qualor.session.${URL_B}`,
      `qualor.session.${URL_A}`,
      'qualor.sessions',
    ]);
    expect(JSON.parse(backing.data.get('qualor.sessions')!)).toEqual([URL_A, URL_B]);
    expect((await store.read(URL_A))?.accessToken).toBe(`qlr_oat_${'c'.repeat(32)}`);
    expect((await store.list()).map((s) => s.serverUrl)).toEqual([URL_A, URL_B]);
    await store.remove(URL_A);
    expect(await store.read(URL_A)).toBeNull();
    expect(JSON.parse(backing.data.get('qualor.sessions')!)).toEqual([URL_B]);
    expect((await store.list()).map((s) => s.serverUrl)).toEqual([URL_B]);
  });

  it('keeps a personal token session with null OAuth fields', async () => {
    const store = new SessionStore(new FakeSecretStore());
    const pat = session(URL_A, {
      kind: 'pat',
      accessToken: 'qlr_pat_x',
      refreshToken: null,
      expiresAt: null,
      clientId: null,
      issuer: null,
      tokenEndpoint: null,
      revocationEndpoint: null,
    });
    await store.write(pat);
    expect(await store.read(URL_A)).toEqual(pat);
  });

  it('drops a stored value that is not a session', async () => {
    const backing = new FakeSecretStore();
    const key = `qualor.session.${URL_A}`;
    for (const bad of [
      'not json',
      '[]',
      'null',
      JSON.stringify({ ...session(URL_A), expiresAt: 'soon' }),
      JSON.stringify({ ...session(URL_A), kind: 'other' }),
      JSON.stringify({ ...session(URL_A), account: { id: 1, label: 'x' } }),
      JSON.stringify(session(URL_B)),
    ]) {
      backing.data.set(key, bad);
      // A new window each time: a window reads a key it just deleted as deleted for OWN_WRITE_MS.
      const store = new SessionStore(backing);
      expect(await store.read(URL_A)).toBeNull();
      expect(backing.data.has(key)).toBe(false);
    }
  });

  it('skips and cleans index entries whose session is missing', async () => {
    let now = 1_000;
    const backing = new FakeSecretStore();
    const store = new SessionStore(backing, () => now);
    await store.write(session(URL_A));
    backing.data.set('qualor.sessions', JSON.stringify([URL_B, URL_A]));
    now += OWN_WRITE_MS;
    expect((await store.list()).map((s) => s.serverUrl)).toEqual([URL_A]);
    expect(JSON.parse(backing.data.get('qualor.sessions')!)).toEqual([URL_A]);
  });

  it('survives a corrupt index', async () => {
    const backing = new FakeSecretStore();
    backing.data.set('qualor.sessions', '{"not":"an array"}');
    const store = new SessionStore(backing);
    expect(await store.list()).toEqual([]);
    await store.write(session(URL_A));
    expect(JSON.parse(backing.data.get('qualor.sessions')!)).toEqual([URL_A]);
  });

  it('keeps the next sign-in when a listing overlaps the sign-out before it', async () => {
    // VS Code reads the provider's sessions again after every change, so a list() can run while a
    // sign-out of a server and the next sign-in to it do. Each backing operation here waits 0 to 20
    // turns, as a seeded generator picks.
    for (let seed = 1; seed <= 200; seed++) {
      const store = new SessionStore(jittered(new FakeSecretStore(), seed));
      await store.write(session(URL_A, { accessToken: `qlr_oat_${'o'.repeat(32)}` }));
      await Promise.all([
        store.list(),
        (async () => {
          await store.remove(URL_A);
          await store.write(session(URL_A));
        })(),
      ]);
      const listed = await store.list();
      expect(
        listed.map((s) => [s.serverUrl, s.accessToken]),
        `seed ${seed}`,
      ).toEqual([[URL_A, `qlr_oat_${'a'.repeat(32)}`]]);
    }
  });

  it("answers its own writes while VS Code's storage still holds the previous value", async () => {
    // VS Code's SecretStorage can answer the previous value for a moment after a write: the window
    // takes back the main process's change event for an earlier write of the same key. Here a
    // sign-out and the next sign-in run back to back, then the storage goes back to the sign-out.
    let now = 1_000;
    const backing = new FakeSecretStore();
    const store = new SessionStore(backing, () => now);
    await store.write(session(URL_A, { accessToken: `qlr_oat_${'o'.repeat(32)}` }));
    await store.remove(URL_A);
    await store.write(session(URL_A));
    backing.data.delete(`qualor.session.${URL_A}`);
    backing.data.set('qualor.sessions', '[]');
    now += OWN_WRITE_MS - 1;
    expect((await store.list()).map((s) => s.accessToken)).toEqual([`qlr_oat_${'a'.repeat(32)}`]);
    expect((await store.read(URL_A))?.accessToken).toBe(`qlr_oat_${'a'.repeat(32)}`);
  });

  it('answers a delete of its own while the storage still holds the session', async () => {
    const now = 1_000;
    const backing = new FakeSecretStore();
    const store = new SessionStore(backing, () => now);
    await store.write(session(URL_A));
    const stored = backing.data.get(`qualor.session.${URL_A}`)!;
    await store.remove(URL_A);
    backing.data.set(`qualor.session.${URL_A}`, stored);
    backing.data.set('qualor.sessions', JSON.stringify([URL_A]));
    expect(await store.list()).toEqual([]);
    expect(await store.read(URL_A)).toBeNull();
  });

  it("reads another window's change once its own write is OWN_WRITE_MS old", async () => {
    let now = 1_000;
    const backing = new FakeSecretStore();
    const store = new SessionStore(backing, () => now);
    await store.write(session(URL_A));
    // Another window signs out of the server.
    backing.data.delete(`qualor.session.${URL_A}`);
    backing.data.set('qualor.sessions', '[]');
    expect(await store.read(URL_A)).not.toBeNull();
    now += OWN_WRITE_MS;
    expect(await store.read(URL_A)).toBeNull();
    expect(await store.list()).toEqual([]);
  });

  it('tells listeners which server changed', async () => {
    const backing = new FakeSecretStore();
    const store = new SessionStore(backing);
    const seen: string[] = [];
    const sub = store.onDidChange((url) => seen.push(url));
    await backing.store(`qualor.session.${URL_A}`, 'x');
    await backing.store('qualor.sessions', '[]');
    await backing.store('qualor.installId', 'x');
    await backing.delete(`qualor.session.${URL_B}`);
    expect(seen).toEqual([URL_A, URL_B]);
    sub.dispose();
    await backing.store(`qualor.session.${URL_A}`, 'y');
    expect(seen).toHaveLength(2);
  });
});
