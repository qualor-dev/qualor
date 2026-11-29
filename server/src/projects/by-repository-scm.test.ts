import { describe, expect, it } from 'vitest';
import {
  azureRepositoryOf,
  gitlabPathOf,
  MAX_CACHED_REPOSITORY_IDS,
  REPOSITORY_ID_TTL_MS,
  REPOSITORY_MISS_TTL_MS,
  RepositoryIdCache,
} from './by-repository-scm';
import { mergeMatches, parseRemote, type RepositoryMatch } from './by-repository';

function azure(remote: string, baseUrl: string) {
  const ref = parseRemote(remote);
  if (!ref) throw new Error(`unreadable remote ${remote}`);
  return azureRepositoryOf(ref, baseUrl);
}

describe('azureRepositoryOf', () => {
  const services = 'https://dev.azure.com/Acme';
  const pr = { project: 'shop', repository: 'web' };

  it.each([
    ['https://dev.azure.com/acme/shop/_git/web', services, pr],
    ['https://acme@dev.azure.com/Acme/Shop/_git/Web', services, pr],
    ['https://dev.azure.com/acme/_git/web', services, { project: 'web', repository: 'web' }],
    ['git@ssh.dev.azure.com:v3/acme/shop/web', services, pr],
    ['https://acme.visualstudio.com/shop/_git/web', 'https://acme.visualstudio.com', pr],
    [
      'https://acme.visualstudio.com/DefaultCollection/shop/_git/web',
      'https://acme.visualstudio.com',
      pr,
    ],
    [
      'https://acme.visualstudio.com/_git/web',
      'https://acme.visualstudio.com',
      { project: 'web', repository: 'web' },
    ],
    ['git@vs-ssh.visualstudio.com:v3/acme/shop/web', 'https://acme.visualstudio.com', pr],
    ['https://tfs.example.com/tfs/col/shop/_git/web', 'https://tfs.example.com/tfs/col', pr],
    [
      'https://tfs.example.com/tfs/col/_git/web',
      'https://tfs.example.com/tfs/col',
      { project: 'web', repository: 'web' },
    ],
  ])('reads %s on %s', (remote, base, expected) => {
    expect(azure(remote, base)).toEqual(expected);
  });

  // An organisation keeps both hosts: remotes cloned before the move name the old one.
  it.each([
    ['https://acme.visualstudio.com/shop/_git/web', services],
    ['https://ACME.visualstudio.com/DefaultCollection/shop/_git/web', services],
    ['acme@vs-ssh.visualstudio.com:v3/Acme/shop/web', services],
    ['https://dev.azure.com/Acme/shop/_git/web', 'https://acme.visualstudio.com'],
    ['git@ssh.dev.azure.com:v3/acme/shop/web', 'https://ACME.visualstudio.com/'],
  ])('reads %s on %s, the other host of the organisation', (remote, base) => {
    expect(azure(remote, base)).toEqual(pr);
  });

  it('gives null for the other host of another organisation', () => {
    expect(azure('https://other.visualstudio.com/shop/_git/web', services)).toBeNull();
    expect(azure('other@vs-ssh.visualstudio.com:v3/other/shop/web', services)).toBeNull();
    const old = 'https://acme.visualstudio.com';
    expect(azure('https://dev.azure.com/other/shop/_git/web', old)).toBeNull();
    expect(azure('git@ssh.dev.azure.com:v3/other/shop/web', old)).toBeNull();
    expect(azure('https://tfs.example.com/acme/shop/_git/web', services)).toBeNull();
  });

  it('decodes URL-encoded segments', () => {
    expect(azure('https://dev.azure.com/acme/shop/_git/my%20repo', services)).toEqual({
      project: 'shop',
      repository: 'my repo',
    });
  });

  it('gives null for another organisation, a path without _git, a bad escape and another host', () => {
    expect(azure('https://dev.azure.com/other/shop/_git/web', services)).toBeNull();
    expect(azure('git@ssh.dev.azure.com:v3/other/shop/web', services)).toBeNull();
    expect(azure('https://dev.azure.com/acme/shop/web', services)).toBeNull();
    expect(azure('https://dev.azure.com/acme/shop/_git/we%zzb', services)).toBeNull();
    expect(azure('https://github.com/acme/shop/_git/web', services)).toBeNull();
    expect(
      azure('https://other.visualstudio.com/shop/_git/web', 'https://acme.visualstudio.com'),
    ).toBe(null);
    expect(
      azure('https://tfs.example.com/other/shop/_git/web', 'https://tfs.example.com/tfs'),
    ).toBe(null);
  });
});

describe('azureRepositoryOf refuses segments that leave the path', () => {
  const services = 'https://dev.azure.com/acme';
  it.each([
    'https://dev.azure.com/acme/%2e%2e/_git/web',
    'https://dev.azure.com/acme/%2E%2E/_git/web',
    'https://dev.azure.com/acme/shop/_git/%2e%2e',
    'https://dev.azure.com/acme/%2e/_git/web',
    'https://dev.azure.com/acme/a%2Fb/_git/web',
    'https://dev.azure.com/acme/shop/_git/a%5Cb',
    'https://dev.azure.com/acme/shop/_git/a%00b',
    'git@ssh.dev.azure.com:v3/acme/%2e%2e/web',
    'git@ssh.dev.azure.com:v3/acme/shop/%2E%2E',
    'git@ssh.dev.azure.com:v3/acme/sh%2Fop/web',
  ])('%s gives null', (remote) => {
    expect(azure(remote, services)).toBeNull();
  });
});

describe('gitlabPathOf', () => {
  const path = (remote: string, base: string) => {
    const ref = parseRemote(remote);
    return ref ? gitlabPathOf(ref, base) : 'unreadable';
  };

  it('takes the remote path below the base path, or the whole path', () => {
    const base = 'https://gitlab.example.com/gitlab';
    expect(path('https://gitlab.example.com/gitlab/group/sub/proj.git', base)).toBe(
      'group/sub/proj',
    );
    expect(path('git@gitlab.example.com:group/proj.git', base)).toBe('group/proj');
  });

  it('gives null for another host or a single segment', () => {
    expect(path('git@other.example.com:group/proj.git', 'https://gitlab.example.com')).toBeNull();
    expect(
      path('https://gitlab.example.com/gitlab/proj', 'https://gitlab.example.com/gitlab'),
    ).toBe(null);
  });
});

describe('RepositoryIdCache', () => {
  it('serves an id until its TTL and not after', () => {
    let now = 1_000;
    const cache = new RepositoryIdCache(() => now);
    cache.set('a', '42', REPOSITORY_ID_TTL_MS);
    now += REPOSITORY_ID_TTL_MS - 1;
    expect(cache.get('a')).toBe('42');
    now += 1;
    expect(cache.get('a')).toBeUndefined();
  });

  it('serves null until its own TTL', () => {
    let now = 0;
    const cache = new RepositoryIdCache(() => now);
    cache.set('a', null, REPOSITORY_MISS_TTL_MS);
    now += REPOSITORY_MISS_TTL_MS - 1;
    expect(cache.get('a')).toBeNull();
    now += 1;
    expect(cache.get('a')).toBeUndefined();
    expect(cache.get('never')).toBeUndefined();
  });

  it('drops the oldest entry for the 1 001st', () => {
    const cache = new RepositoryIdCache(() => 0);
    for (let i = 0; i <= MAX_CACHED_REPOSITORY_IDS; i += 1) cache.set(`k${i}`, `${i}`, 1_000);
    expect(cache.get('k0')).toBeUndefined();
    expect(cache.get('k1')).toBe('1');
    expect(cache.get(`k${MAX_CACHED_REPOSITORY_IDS}`)).toBe(`${MAX_CACHED_REPOSITORY_IDS}`);
  });
});

describe('mergeMatches', () => {
  const m = (key: string, id = key): RepositoryMatch => ({
    id,
    key,
    name: key,
    organizationId: 'o',
  });

  it('keeps each project once and orders by key', () => {
    expect(mergeMatches([m('b'), m('d')], [m('a'), m('b'), m('c')]).map((x) => x.key)).toEqual([
      'a',
      'b',
      'c',
      'd',
    ]);
  });

  it('leaves the path matches as they are when the SCM found none, and keeps at most 20', () => {
    const byPath = [m('z'), m('a')];
    expect(mergeMatches(byPath, [])).toBe(byPath);
    const many = Array.from({ length: 15 }, (_, i) => m(`p${String(i).padStart(2, '0')}`));
    const more = Array.from({ length: 15 }, (_, i) => m(`q${String(i).padStart(2, '0')}`));
    expect(mergeMatches(many, more)).toHaveLength(20);
  });
});
