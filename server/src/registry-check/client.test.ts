import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { startDepsDevHost, type DepsDevHost } from '../../test/deps-dev-host';
import { firstPublished, LONG_AGO } from './client';
import { registryName, registryTypeOf } from './registries';

describe('registryTypeOf and registryName', () => {
  it('knows the registries that are asked: not Go, where a module path is a repository', () => {
    const types = ['pnpm', 'pip', 'bundler', 'nuget', 'cargo', 'pom', 'gomod', 'composer', 'deb'];
    expect(types.map(registryTypeOf)).toEqual([
      'npm',
      'pypi',
      'gem',
      'nuget',
      'cargo',
      'maven',
      null,
      null,
      null,
    ]);
  });

  it('writes a name as the API does: only PyPI and NuGet names are changed', () => {
    expect(registryName('pypi', 'Flask_Login')).toBe('flask-login');
    expect(registryName('nuget', 'Newtonsoft.Json')).toBe('newtonsoft.json');
    expect(registryName('cargo', 'Inflector')).toBe('Inflector');
    expect(registryName('npm', '@Acme/UI')).toBe('@Acme/UI');
    expect(registryName('maven', 'com.acme/db')).toBe('com.acme:db');
  });

  it.each(['', '.', '..', 'a b', 'a\nb', '\ud800', 'a'.repeat(215)])(
    'has no name for %j',
    (name) => {
      expect(registryName('npm', name)).toBeNull();
    },
  );
});

describe('firstPublished', () => {
  let host: DepsDevHost;
  const ask = (
    name: string,
    type: Parameters<typeof firstPublished>[0] = 'npm',
    timeoutMs = 2_000,
  ) => firstPublished(type, name, { ...host.client, timeoutMs });

  beforeAll(async () => {
    host = await startDepsDevHost();
  });
  beforeEach(() => {
    host.packages.clear();
    host.asked();
  });
  afterAll(async () => {
    await host.close();
  });

  it('is the time of the first of all versions', async () => {
    host.packages.set('npm @acme/x', [
      '2026-12-02T00:00:00Z',
      '2026-12-01T10:00:00.5Z',
      '2026-12-20T00:00:00Z',
    ]);
    expect(await ask('@acme/x')).toEqual(new Date('2026-12-01T10:00:00.500Z'));
    host.packages.set('maven com.acme:db', ['2020-01-01T00:00:00Z']);
    expect(await ask('com.acme:db', 'maven')).toEqual(new Date('2020-01-01T00:00:00Z'));
    expect(host.asked()).toEqual(['maven com.acme:db', 'npm @acme/x']);
  });

  it('is long ago for a package that is there but does not say since when', async () => {
    host.packages.set('npm partly', ['2026-12-20T00:00:00Z', null]);
    host.packages.set('npm undated', [null]);
    host.packages.set('npm odd', ['yesterday']);
    host.packages.set('npm empty', []);
    host.packages.set('npm huge', { status: 200, body: 'x'.repeat(8 * 1024 * 1024 + 1) });
    for (const name of ['partly', 'undated', 'odd', 'empty', 'huge']) {
      expect(await ask(name), name).toEqual(LONG_AGO);
    }
  });

  it('is not_found for a name that the registry does not have', async () => {
    expect(await ask('nobody-has-this')).toBe('not_found');
  });

  it('is refused for a name that the API does not take', async () => {
    host.packages.set('npm refused', { status: 400 });
    expect(await ask('refused')).toBe('refused');
  });

  it('is no answer when the host fails, is slow or says something else', async () => {
    host.packages.set('npm busy', { status: 429 });
    host.packages.set('npm broken', { status: 500 });
    host.packages.set('npm page', { status: 200, body: '<html>' });
    host.packages.set('npm other', { status: 200, body: '{"error":"x"}' });
    host.packages.set('npm slow', 'silent');
    host.packages.set('npm denied', { status: 403 });
    for (const name of ['busy', 'broken', 'page', 'other', 'denied']) {
      expect(await ask(name), name).toBeNull();
    }
    expect(await ask('slow', 'npm', 100)).toBeNull();
    const stopped = firstPublished('npm', 'slow', {
      ...host.client,
      timeoutMs: 5_000,
      signal: AbortSignal.timeout(50),
    });
    expect(await stopped).toBeNull();
  });
});
