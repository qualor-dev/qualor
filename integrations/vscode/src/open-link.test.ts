import { describe, expect, it, vi } from 'vitest';
import type * as vscode from 'vscode';
import { FakePrompts } from '../test/helpers/fake-prompts';
import { BindingStore } from './bindings';
import { handleOpenLink, parseOpenLink, type OpenLink, type OpenLinkDeps } from './open-link';
import type { QualorBinding } from './protocol';

const q = (o: Record<string, string>): string => new URLSearchParams(o).toString();
const GOOD = { server: 'https://qualor.example', project: 'demo', path: 'src/app.py', line: '7' };
const PATH_PROBLEM = 'its path is not a repository path';

describe('parseOpenLink', () => {
  it('reads a valid link', () => {
    expect(parseOpenLink(q({ ...GOOD, issue: 'i1' }))).toEqual({
      server: 'https://qualor.example',
      project: 'demo',
      path: 'src/app.py',
      line: 7,
    });
  });

  it.each([
    [{ server: 'ftp://x' }, 'its server is not an http(s) URL'],
    [{ server: '' }, 'its server is not an http(s) URL'],
    [{ project: '' }, 'it names no project'],
    [{ project: 'a'.repeat(256) }, 'it names no project'],
    [{ path: '' }, PATH_PROBLEM],
    [{ path: 'a'.repeat(1025) }, PATH_PROBLEM],
    [{ path: '/etc/passwd' }, PATH_PROBLEM],
    [{ path: 'a\\b' }, PATH_PROBLEM],
    [{ path: 'C:x' }, PATH_PROBLEM],
    [{ path: 'a\u0001b' }, PATH_PROBLEM],
    [{ path: '../x' }, PATH_PROBLEM],
    [{ path: 'a/./b' }, PATH_PROBLEM],
    [{ path: 'a//b' }, PATH_PROBLEM],
  ])('refuses %j', (over, problem) => {
    expect(parseOpenLink(q({ ...GOOD, ...over }))).toEqual({ problem });
  });

  it('clamps the line', () => {
    const lineOf = (v: string | undefined): number => {
      const rest = { server: GOOD.server, project: GOOD.project, path: GOOD.path };
      return (parseOpenLink(q(v === undefined ? rest : { ...rest, line: v })) as OpenLink).line;
    };
    expect(lineOf('abc')).toBe(1);
    expect(lineOf(undefined)).toBe(1);
    expect(lineOf('0')).toBe(1);
    expect(lineOf('1.5')).toBe(1);
    expect(lineOf('99999999999')).toBe(10_000_000);
  });
});

function uri(p: string): vscode.Uri {
  return {
    path: p,
    toString: () => `file://${p}`,
    with: (c: { path: string }) => uri(c.path),
  } as unknown as vscode.Uri;
}

function binding(folder: string, over: Partial<QualorBinding> = {}): QualorBinding {
  return {
    folderUri: `file://${folder}`,
    state: 'connected',
    serverUrl: 'https://qualor.example',
    serverVersion: null,
    project: { id: 'p', key: 'demo', name: 'Demo' },
    branch: null,
    lastAnalysisAt: null,
    aiAvailable: false,
    message: null,
    ...over,
  };
}

function setup(bound: QualorBinding[], over: Partial<OpenLinkDeps> = {}) {
  const bindings = new BindingStore('linux');
  for (const b of bound) bindings.set(b);
  const prompts = new FakePrompts();
  const open = vi.fn<OpenLinkDeps['open']>(() => Promise.resolve());
  const deps: OpenLinkDeps = {
    folders: bound.map((b) => ({ uri: uri(b.folderUri.slice(7)), name: b.folderUri.slice(8) })),
    bindings,
    prompts,
    open,
    exists: () => Promise.resolve(true),
    realInside: () => Promise.resolve(true),
    ...over,
  };
  return { deps, prompts, open };
}

const LINK: OpenLink = {
  server: 'https://qualor.example',
  project: 'demo',
  path: 'app.py',
  line: 3,
};

describe('handleOpenLink', () => {
  it('opens the file in the one bound folder', async () => {
    const { deps, open } = setup([binding('/a')]);
    await handleOpenLink(LINK, deps);
    expect(open).toHaveBeenCalledWith(expect.objectContaining({ path: '/a/app.py' }), 3);
  });

  it('refuses links that leave the folder or name another server', async () => {
    const out = setup([binding('/a')], { realInside: () => Promise.resolve(false) });
    await handleOpenLink(LINK, out.deps);
    expect(out.open).not.toHaveBeenCalled();
    expect(out.prompts.infos).toEqual([
      'app.py is not in a. Check out the branch that has it, then click the link again.',
    ]);

    const other = setup([binding('/a', { serverUrl: 'https://other.example' })]);
    await handleOpenLink(LINK, other.deps);
    expect(other.open).not.toHaveBeenCalled();
    expect(other.prompts.infos).toEqual([
      'Open the folder of demo from https://qualor.example in this window, then click the link again.',
    ]);
  });

  it('says to sign in when a folder on that server is signed out', async () => {
    const { deps, prompts, open } = setup([binding('/a', { state: 'signedOut', project: null })]);
    await handleOpenLink(LINK, deps);
    expect(open).not.toHaveBeenCalled();
    expect(prompts.infos).toEqual([
      'Sign in to https://qualor.example (Qualor: Sign In), then click the link again.',
    ]);
  });

  it('asks which folder when two hold the file', async () => {
    const { deps, prompts, open } = setup([binding('/a'), binding('/b')]);
    prompts.quickPickIndexes.push(1);
    await handleOpenLink(LINK, deps);
    expect(prompts.callsOf('quickPick')).toHaveLength(1);
    expect(open).toHaveBeenCalledWith(expect.objectContaining({ path: '/b/app.py' }), 3);
  });

  it('opens nothing when the pick is dismissed', async () => {
    const { deps, open } = setup([binding('/a'), binding('/b')]);
    await handleOpenLink(LINK, deps);
    expect(open).not.toHaveBeenCalled();
  });

  it('skips a folder that lacks the file', async () => {
    const { deps, open } = setup([binding('/a'), binding('/b')], {
      exists: (u) => Promise.resolve(u.path.startsWith('/b/')),
    });
    await handleOpenLink(LINK, deps);
    expect(open).toHaveBeenCalledWith(expect.objectContaining({ path: '/b/app.py' }), 3);
  });
});
