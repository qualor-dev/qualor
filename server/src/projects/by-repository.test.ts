import { describe, expect, it } from 'vitest';
import { parseRemote, remoteMatches } from './by-repository';

describe('parseRemote', () => {
  it('reads https, ssh and scp-like remotes, without user info, port, .git or case', () => {
    const gitlab = { host: 'gitlab.example.com', path: 'group/sub/proj' };
    expect(
      parseRemote('https://oauth2:glpat-x@GitLab.Example.com:8443/Group/Sub/Proj.git/'),
    ).toEqual(gitlab);
    expect(parseRemote('ssh://git@gitlab.example.com:2222/group/sub/proj.git')).toEqual(gitlab);
    expect(parseRemote('git@github.com:Owner/Repo.git')).toEqual({
      host: 'github.com',
      path: 'owner/repo',
    });
  });

  it('reads a path of up to 32 segments and nothing longer', () => {
    const path = (n: number) => Array.from({ length: n }, (_, i) => `s${i}`).join('/');
    expect(parseRemote(`https://gitlab.example.com/${path(32)}.git`)).toEqual({
      host: 'gitlab.example.com',
      path: path(32),
    });
    expect(parseRemote(`https://gitlab.example.com/${path(33)}.git`)).toBeNull();
    expect(parseRemote(`git@gitlab.example.com:${path(33)}.git`)).toBeNull();
  });

  it('reads nothing else', () => {
    for (const remote of [
      'http://h/g/p',
      '/srv/git/p.git',
      'file:///x/y',
      'https://h/',
      'https://h/p',
      'https://h/g/../p',
      'https://h/g/p?x=1',
      'git@h:',
      'https://h/g /p',
      '',
    ]) {
      expect(parseRemote(remote), remote).toBeNull();
    }
  });
});

describe('long adversarial remotes', () => {
  it('are refused or matched in linear time', () => {
    const started = performance.now();
    const slashes = '/'.repeat(50_000);
    expect(parseRemote(`https://gitlab.example.com/a${slashes}b`)).toBeNull();
    expect(parseRemote(`https://gitlab.example.com/g/p${slashes}`)).toEqual({
      host: 'gitlab.example.com',
      path: 'g/p',
    });
    expect(parseRemote(`https://${'a'.repeat(50_000)}`)).toBeNull();
    expect(parseRemote(`git@${'a'.repeat(50_000)}`)).toBeNull();
    expect(
      remoteMatches(
        { host: 'gitlab.example.com', path: 'g/p' },
        { provider: 'gitlab', baseUrl: `https://gitlab.example.com/a${slashes}b`, ref: 'g/p' },
      ),
    ).toBe(true);
    expect(performance.now() - started).toBeLessThan(1_000);
  });
});

describe('remoteMatches', () => {
  const remote = (value: string) => {
    const ref = parseRemote(value);
    if (!ref) throw new Error(value);
    return ref;
  };

  it('matches GitHub remotes against the web host of an API-root connection', () => {
    const cloud = {
      provider: 'github' as const,
      baseUrl: 'https://api.github.com',
      ref: 'owner/repo',
    };
    expect(remoteMatches(remote('git@github.com:owner/repo.git'), cloud)).toBe(true);
    expect(remoteMatches(remote('https://github.com/Owner/Repo'), cloud)).toBe(true);
    const ghes = {
      provider: 'github' as const,
      baseUrl: 'https://ghe.example.com/api/v3',
      ref: 'o/r',
    };
    expect(remoteMatches(remote('https://ghe.example.com/o/r'), ghes)).toBe(true);
  });

  it('matches a GitLab relative root on https and ssh', () => {
    const mapping = {
      provider: 'gitlab' as const,
      baseUrl: 'https://example.com/gitlab',
      ref: 'Group/Proj',
    };
    expect(remoteMatches(remote('https://example.com/gitlab/group/proj.git'), mapping)).toBe(true);
    expect(remoteMatches(remote('git@example.com:group/proj.git'), mapping)).toBe(true);
  });

  it('matches a Forgejo owner/repo by path, in any case, on https and ssh', () => {
    const mapping = {
      provider: 'forgejo' as const,
      baseUrl: 'https://git.example.org',
      ref: 'Acme/Payments',
    };
    expect(remoteMatches(remote('https://git.example.org/acme/payments.git'), mapping)).toBe(true);
    expect(remoteMatches(remote('https://git.example.org/ACME/Payments'), mapping)).toBe(true);
    expect(remoteMatches(remote('git@git.example.org:Acme/Payments.git'), mapping)).toBe(true);
    expect(remoteMatches(remote('ssh://git@git.example.org:2222/acme/payments'), mapping)).toBe(
      true,
    );
    // A Forgejo served under a path keeps it in the web address.
    const rooted = { ...mapping, baseUrl: 'https://example.org/forge' };
    expect(remoteMatches(remote('https://example.org/forge/acme/payments.git'), rooted)).toBe(true);
  });

  it('does not match a Forgejo remote of another repository, owner or host', () => {
    const mapping = {
      provider: 'forgejo' as const,
      baseUrl: 'https://git.example.org',
      ref: 'acme/payments',
    };
    expect(remoteMatches(remote('https://git.example.org/acme/payroll'), mapping)).toBe(false);
    expect(remoteMatches(remote('https://git.example.org/other/payments'), mapping)).toBe(false);
    expect(remoteMatches(remote('https://git.example.org/acme/payments/extra'), mapping)).toBe(
      false,
    );
    expect(remoteMatches(remote('https://git.example.com/acme/payments'), mapping)).toBe(false);
    // The Forgejo web address is not rewritten the way GitHub's API root is.
    expect(remoteMatches(remote('https://github.com/acme/payments'), mapping)).toBe(false);
    // A reference of a single segment never names a remote path.
    expect(
      remoteMatches(remote('https://git.example.org/acme/payments'), { ...mapping, ref: 'x' }),
    ).toBe(false);
  });

  it('never matches another host, a numeric GitLab id or an Azure GUID', () => {
    const gitlab = {
      provider: 'gitlab' as const,
      baseUrl: 'https://gitlab.example.com',
      ref: 'g/p',
    };
    expect(remoteMatches(remote('https://other.example.com/g/p'), gitlab)).toBe(false);
    expect(remoteMatches(remote('https://gitlab.example.com/x/p'), gitlab)).toBe(false);
    expect(remoteMatches(remote('https://gitlab.example.com/g/p'), { ...gitlab, ref: '7' })).toBe(
      false,
    );
    expect(
      remoteMatches(remote('https://dev.azure.com/org/p/repo'), {
        provider: 'azure',
        baseUrl: 'https://dev.azure.com/org',
        ref: '0b6e3c7e-1c9a-4d6b-8a0c-5f2d1e9b7a44',
      }),
    ).toBe(false);
  });

  it('does not match a bare id under a relative root, and survives a malformed escape in the base', () => {
    const rooted = { provider: 'gitlab' as const, baseUrl: 'https://example.com/gitlab' };
    expect(remoteMatches(remote('https://example.com/gitlab/7'), { ...rooted, ref: '7' })).toBe(
      false,
    );
    const guid = '0b6e3c7e-1c9a-4d6b-8a0c-5f2d1e9b7a44';
    expect(
      remoteMatches(remote(`https://dev.azure.com/org/${guid}`), {
        provider: 'azure',
        baseUrl: 'https://dev.azure.com/org',
        ref: guid,
      }),
    ).toBe(false);
    const broken = { provider: 'gitlab' as const, baseUrl: 'https://example.com/%zz' };
    expect(remoteMatches(remote('https://example.com/%zz/g/p'), { ...broken, ref: 'g/p' })).toBe(
      true,
    );
    expect(remoteMatches(remote('https://example.com/g/p'), { ...broken, ref: 'g/p' })).toBe(true);
  });
});
