import { describe, expect, it } from 'vitest';
import { GIT_TEST_ENV, gitSync, initRepo } from '../../../test/git';
import { useTempDirs } from '../../../test/tmp';
import { gitProbe, remoteForLookup } from './git';

const tmp = useTempDirs();

function repo(): string {
  const dir = tmp();
  initRepo(dir);
  gitSync(dir, 'commit', '-q', '--allow-empty', '-m', 'first');
  return dir;
}

describe('gitProbe', () => {
  const probe = gitProbe(GIT_TEST_ENV);

  it('reads the local branch, and null on a detached HEAD', async () => {
    const dir = repo();
    expect(await probe.branch(dir)).toBe('main');
    gitSync(dir, 'checkout', '-q', '--detach');
    expect(await probe.branch(dir)).toBeNull();
  });

  it('is null outside a repository', async () => {
    expect(await probe.branch(tmp())).toBeNull();
    expect(await probe.remote(tmp())).toBeNull();
  });

  it('prefers the origin remote, else the first name sorted', async () => {
    const dir = repo();
    expect(await probe.remote(dir)).toBeNull();
    gitSync(dir, 'remote', 'add', 'zeta', 'https://z.example/a/z.git');
    gitSync(dir, 'remote', 'add', 'alpha', 'https://a.example/a/a.git');
    expect(await probe.remote(dir)).toBe('https://a.example/a/a.git');
    gitSync(dir, 'remote', 'add', 'origin', 'https://o.example/a/o.git');
    expect(await probe.remote(dir)).toBe('https://o.example/a/o.git');
  });
});

describe('remoteForLookup', () => {
  it.each([
    ['https://ci:tok@gitlab.example.com/acme/api.git', 'https://gitlab.example.com/acme/api.git'],
    ['https://tok@github.com/acme/api.git', 'https://github.com/acme/api.git'],
    ['ssh://git:pw@host.example/acme/api', 'ssh://git@host.example/acme/api'],
    ['git@github.com:acme/api.git', 'git@github.com:acme/api.git'],
    ['git@ssh.dev.azure.com:v3/o/p/r', 'git@ssh.dev.azure.com:v3/o/p/r'],
    ['git@source.example.com:a/b', 'git@source.example.com:a/b'],
    ['user@host:a', 'user@host:a'],
    ['us er@host:a', null],
    ['user@ho st:a', null],
    ['file:///srv/repo.git', null],
    ['../repo', null],
    ['C:\\repos\\api', null],
    ['', null],
  ])('remoteForLookup(%s) is %s', (url, out) => expect(remoteForLookup(url)).toBe(out));
});
