import { afterEach, describe, expect, it, vi } from 'vitest';
import { normalizeServerUrl, TokenStore } from './tokens';

// Assembled at run time, so the repository's own Gitleaks check finds no fake secret here.
const TOKEN = ['qlr_pat_', 'a'.repeat(32)].join('');
const OTHER = ['qlr_pat_', 'b'.repeat(32)].join('');

describe('normalizeServerUrl', () => {
  it.each([
    ['https://Q.Example.com/', 'https://q.example.com'],
    ['https://q.example.com:443', 'https://q.example.com'],
    ['https://q.example.com/qualor/', 'https://q.example.com/qualor'],
    ['http://127.0.0.1:9000', 'http://127.0.0.1:9000'],
  ])('normalizes %s', (raw, out) => expect(normalizeServerUrl(raw)).toBe(out));

  // The forms the extension's normalizeServerUrl (integrations/vscode/src/server-url.ts) accepts,
  // with the strings it gives; copied here, never imported across the package boundary.
  it.each([
    [' https://Q.Example.com/ ', 'https://q.example.com'],
    ['https://q.example.com:443/qualor//', 'https://q.example.com/qualor'],
    ['https://q.example.com:8443/qualor/', 'https://q.example.com:8443/qualor'],
    ['HTTPS://q.example.com', 'https://q.example.com'],
    ['http://127.0.0.1:9000', 'http://127.0.0.1:9000'],
    ['http://localhost:9000/', 'http://localhost:9000'],
    ['http://[::1]:9000', 'http://[::1]:9000'],
    ['http://127.0.0.1:80/', 'http://127.0.0.1'],
  ])('matches the extension for %j', (raw, out) => expect(normalizeServerUrl(raw)).toBe(out));

  it.each([
    'ftp://q',
    'https://u:p@q.test',
    'https://q.test/?a=1',
    'https://q.test/#x',
    'q.test',
    '',
  ])('refuses %s', (raw) => expect(normalizeServerUrl(raw)).toBeNull());
});

describe('TokenStore', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('returns a token only for the URL it was set for', () => {
    const store = new TokenStore();
    store.set({ serverUrl: 'https://good.test/', accessToken: TOKEN, kind: 'pat' });
    expect(store.get('https://GOOD.test')?.token).toBe(TOKEN);
    expect(store.get('https://evil.test')).toBeNull();
    expect(store.get('https://good.test/sub')).toBeNull();
  });

  it('keeps the serverUrl string as it arrived', () => {
    const store = new TokenStore();
    store.set({ serverUrl: 'https://Good.test/', accessToken: TOKEN, kind: 'oauth' });
    expect(store.get('https://good.test')).toEqual({
      token: TOKEN,
      kind: 'oauth',
      serverUrl: 'https://Good.test/',
    });
  });

  it('ignores a URL it refuses', () => {
    const store = new TokenStore();
    store.set({ serverUrl: 'https://u:p@good.test', accessToken: TOKEN, kind: 'pat' });
    expect(store.get('https://good.test')).toBeNull();
  });

  it('clears a token with null', () => {
    const store = new TokenStore();
    store.set({ serverUrl: 'https://good.test', accessToken: TOKEN, kind: 'pat' });
    store.set({ serverUrl: 'https://good.test/', accessToken: null, kind: 'pat' });
    expect(store.get('https://good.test')).toBeNull();
  });

  it('expired() is true once per token', () => {
    const store = new TokenStore();
    store.set({ serverUrl: 'https://good.test', accessToken: TOKEN, kind: 'oauth' });
    expect(store.expired('https://good.test', TOKEN)).toBe(true);
    expect(store.expired('https://good.test', TOKEN)).toBe(false);
    expect(store.expired('https://evil.test', TOKEN)).toBe(false);
    store.set({ serverUrl: 'https://good.test', accessToken: OTHER, kind: 'oauth' });
    expect(store.expired('https://good.test', OTHER)).toBe(true);
  });

  it('tells listeners which server changed', () => {
    const store = new TokenStore();
    const seen: string[] = [];
    const off = store.onChange((u) => seen.push(u));
    store.set({ serverUrl: 'https://Good.test/', accessToken: TOKEN, kind: 'pat' });
    off();
    store.set({ serverUrl: 'https://good.test', accessToken: null, kind: 'pat' });
    expect(seen).toEqual(['https://good.test']);
  });

  describe('next()', () => {
    it('resolves with a token set later that differs from the old one', async () => {
      vi.useFakeTimers();
      const store = new TokenStore();
      store.set({ serverUrl: 'https://good.test', accessToken: TOKEN, kind: 'oauth' });
      const p = store.next('https://good.test/', TOKEN, 30_000);
      store.set({ serverUrl: 'https://other.test', accessToken: OTHER, kind: 'oauth' });
      store.set({ serverUrl: 'https://good.test', accessToken: OTHER, kind: 'oauth' });
      await expect(p).resolves.toBe(OTHER);
      expect(vi.getTimerCount()).toBe(0);
    });

    it('resolves null after the wait', async () => {
      vi.useFakeTimers();
      const store = new TokenStore();
      store.set({ serverUrl: 'https://good.test', accessToken: TOKEN, kind: 'oauth' });
      const p = store.next('https://good.test', TOKEN, 1_000);
      await vi.advanceTimersByTimeAsync(1_000);
      await expect(p).resolves.toBeNull();
      expect(vi.getTimerCount()).toBe(0);
    });

    it('resolves at once with a different token that is set already', async () => {
      const store = new TokenStore();
      store.set({ serverUrl: 'https://good.test', accessToken: OTHER, kind: 'oauth' });
      await expect(store.next('https://good.test', TOKEN, 30_000)).resolves.toBe(OTHER);
    });

    it('resolves null at once when the token was cleared', async () => {
      const store = new TokenStore();
      store.set({ serverUrl: 'https://good.test', accessToken: TOKEN, kind: 'oauth' });
      store.set({ serverUrl: 'https://good.test', accessToken: null, kind: 'oauth' });
      await expect(store.next('https://good.test', TOKEN, 30_000)).resolves.toBeNull();
    });

    it('resolves null when the token is cleared while waiting', async () => {
      vi.useFakeTimers();
      const store = new TokenStore();
      store.set({ serverUrl: 'https://good.test', accessToken: TOKEN, kind: 'oauth' });
      const p = store.next('https://good.test', TOKEN, 30_000);
      store.set({ serverUrl: 'https://good.test', accessToken: null, kind: 'oauth' });
      await expect(p).resolves.toBeNull();
      expect(vi.getTimerCount()).toBe(0);
    });

    it('a disposed store resolves a pending next() with null at once and leaves no timer', async () => {
      vi.useFakeTimers();
      const store = new TokenStore();
      store.set({ serverUrl: 'https://good.test', accessToken: TOKEN, kind: 'oauth' });
      const p = store.next('https://good.test', TOKEN, 30_000);
      expect(vi.getTimerCount()).toBe(1);
      store.dispose();
      await expect(p).resolves.toBeNull();
      expect(vi.getTimerCount()).toBe(0);
      expect(store.get('https://good.test')).toBeNull();
    });
  });
});
