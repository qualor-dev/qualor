import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import type * as vscode from 'vscode';
import { FakePrompts } from '../test/helpers/fake-prompts';
import { BindingStore } from './bindings';
import {
  fileDeps,
  handleOpenLink,
  parseOpenLink,
  type FileApi,
  type OpenLink,
  type OpenLinkDeps,
} from './open-link';
import type { QualorBinding } from './protocol';

/** A query as `Uri.query` gives it: already percent-decoded. */
const q = (o: Record<string, string>): string =>
  Object.entries(o)
    .map(([k, v]) => `${k}=${v}`)
    .join('&');
const GOOD = { server: 'https://qualor.example', project: 'demo', path: 'src/app.py', line: '7' };
const PATH_PROBLEM = 'its path is not a repository path';

describe('parseOpenLink on a query VS Code already decoded', () => {
  const parse = (query: string): unknown => parseOpenLink(query);
  const base = 'server=https://qualor.example&project=demo&line=2&path=';
  it.each(['src/routes/+page.svelte', 'a&b.py', 'lib/100%41.txt', 'c++/x y.cpp'])(
    'keeps %s literally',
    (p) => {
      expect(parse(base + p)).toMatchObject({ path: p });
    },
  );
});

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

  // VS Code renders [label](command:…) in a notification as a link that runs the command.
  it.each(['[x](command:foo)', 'a b', 'a<b', 'a]b', 'demo\u202Eexe'])(
    'refuses the project %j, which is not a project key',
    (project) => {
      expect(parseOpenLink(q({ ...GOOD, project }))).toEqual({ problem: 'it names no project' });
    },
  );

  it.each(['a\u0085b.py', 'src/\u202Eyp.exe', 'a\u200Bb.py'])(
    'refuses the path %j, which holds a C1 control or a format character',
    (p) => {
      expect(parseOpenLink(q({ ...GOOD, path: p }))).toEqual({ problem: PATH_PROBLEM });
    },
  );

  it.each(['acme/shop', 'a.b-c_d:e'])('reads the project key %s', (project) => {
    expect(parseOpenLink(q({ ...GOOD, project }))).toMatchObject({ project });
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
    gate: null,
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
    hasSession: () => Promise.resolve(false),
    realInside: () => Promise.resolve(true),
    rootOf: (folder) => Promise.resolve(folder),
    trusted: () => true,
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

  it('says to trust the workspace when Restricted Mode keeps the folder unbound', async () => {
    const local = { state: 'local' as const, serverUrl: null, project: null };
    const restricted = setup([binding('/a', local)], { trusted: () => false });
    await handleOpenLink(LINK, restricted.deps);
    expect(restricted.open).not.toHaveBeenCalled();
    expect(restricted.prompts.infos).toEqual([
      'This window is in Restricted Mode. Trust the workspace, then click the link again.',
    ]);

    const trusted = setup([binding('/a', local)]);
    await handleOpenLink(LINK, trusted.deps);
    expect(trusted.prompts.infos).toEqual([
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

  it('waits for the next binding when a stored sign-in meets signedOut', async () => {
    vi.useFakeTimers();
    try {
      const { deps, prompts, open } = setup(
        [binding('/a', { state: 'signedOut', project: null })],
        {
          hasSession: () => Promise.resolve(true),
        },
      );
      const done = handleOpenLink(LINK, deps);
      await vi.advanceTimersByTimeAsync(2_000);
      expect(open).not.toHaveBeenCalled();
      deps.bindings.set(binding('/a'));
      await done;
      expect(open).toHaveBeenCalledWith(expect.objectContaining({ path: '/a/app.py' }), 3);
      expect(prompts.infos).toEqual([]);
    } finally {
      vi.useRealTimers();
    }
  });

  it('gives the sign-in message after the wait when the stored sign-in never binds', async () => {
    vi.useFakeTimers();
    try {
      const { deps, prompts } = setup([binding('/a', { state: 'signedOut', project: null })], {
        hasSession: () => Promise.resolve(true),
      });
      const done = handleOpenLink(LINK, deps);
      await vi.advanceTimersByTimeAsync(15_000);
      await done;
      expect(prompts.infos).toHaveLength(1);
      expect(prompts.infos[0]).toMatch(/^Sign in to/);
    } finally {
      vi.useRealTimers();
    }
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

/** A file: URI as vscode.Uri.file makes it, over a native path. */
function fileUri(fsPath: string): vscode.Uri {
  const slashed = fsPath.replaceAll('\\', '/');
  const p = slashed.startsWith('/') ? slashed : `/${slashed}`;
  const native = (q: string): string =>
    process.platform === 'win32' ? q.slice(1).replaceAll('/', '\\') : q;
  return {
    scheme: 'file',
    path: p,
    fsPath,
    toString: () => `file://${p}`,
    with: (c: { path: string }) => fileUri(native(c.path)),
  } as unknown as vscode.Uri;
}

/** The vscode API the file checks use, over the real disk (FileType.File 1, Directory 2). */
const DISK: FileApi = {
  stat: (u) => {
    const s = statSync(u.fsPath);
    return Promise.resolve({ type: s.isFile() ? 1 : s.isDirectory() ? 2 : 0 });
  },
  file: fileUri,
  fileType: 1,
};

describe('handleOpenLink on disk', () => {
  const base = mkdtempSync(path.join(os.tmpdir(), 'qualor-open-link-'));
  const repo = path.join(base, 'repo');
  const api = path.join(repo, 'services', 'api');
  mkdirSync(path.join(repo, '.git'), { recursive: true });
  mkdirSync(path.join(api, 'src'), { recursive: true });
  mkdirSync(path.join(repo, 'services', 'web'), { recursive: true });
  writeFileSync(path.join(api, 'src', 'a.ts'), 'a\n');
  writeFileSync(path.join(repo, 'services', 'web', 'x.ts'), 'x\n');

  afterAll(() => {
    rmSync(base, { recursive: true, force: true });
  });

  /** One folder bound to demo, with the real file checks. */
  function onDisk(folderPath: string, name: string) {
    const folder = fileUri(folderPath);
    const bindings = new BindingStore('linux');
    bindings.set(binding('', { folderUri: folder.toString() }));
    const prompts = new FakePrompts();
    const open = vi.fn<OpenLinkDeps['open']>(() => Promise.resolve());
    const deps: OpenLinkDeps = {
      folders: [{ uri: folder, name }],
      bindings,
      prompts,
      open,
      hasSession: () => Promise.resolve(false),
      trusted: () => true,
      ...fileDeps(DISK),
    };
    return { deps, prompts, open };
  }
  const link = (p: string): OpenLink => ({ ...LINK, path: p, line: 4 });
  const notIn = (p: string): string =>
    `${p} is not in api. Check out the branch that has it, then click the link again.`;

  it('reads the path from the repository root when the folder is a subfolder of it', async () => {
    const { deps, open, prompts } = onDisk(api, 'api');
    await handleOpenLink(link('services/api/src/a.ts'), deps);
    expect(prompts.infos).toEqual([]);
    expect(open.mock.calls.map(([u, line]) => [u.fsPath, line])).toEqual([
      [path.join(api, 'src', 'a.ts'), 4],
    ]);
  });

  it('refuses a file of the repository outside the opened subfolder', async () => {
    const { deps, open, prompts } = onDisk(api, 'api');
    await handleOpenLink(link('services/web/x.ts'), deps);
    expect(open).not.toHaveBeenCalled();
    expect(prompts.infos).toEqual([notIn('services/web/x.ts')]);
  });

  it('reads the path from the folder when the folder is the root', async () => {
    const { deps, open } = onDisk(repo, 'repo');
    await handleOpenLink(link('services/web/x.ts'), deps);
    expect(open.mock.calls.map(([u]) => u.fsPath)).toEqual([
      path.join(repo, 'services', 'web', 'x.ts'),
    ]);
  });

  it('refuses a directory and a missing file', async () => {
    for (const p of ['services/api/src', 'services/api/src/missing.ts']) {
      const { deps, open, prompts } = onDisk(api, 'api');
      await handleOpenLink(link(p), deps);
      expect(open).not.toHaveBeenCalled();
      expect(prompts.infos).toEqual([notIn(p)]);
    }
  });
});

describe('fileDeps', () => {
  const virtual = (p: string): vscode.Uri =>
    ({
      scheme: 'vscode-vfs',
      path: p,
      fsPath: p,
      toString: () => `vscode-vfs://${p}`,
    }) as unknown as vscode.Uri;

  it('fails closed for a folder that is not on disk, and keeps it as its own root', async () => {
    const deps = fileDeps(DISK);
    const folder = virtual('/r');
    expect(await deps.realInside(folder, virtual('/r/a.ts'))).toBe(false);
    expect(await deps.rootOf(folder)).toBe(folder);
  });

  it('answers false when the stat fails', async () => {
    const deps = fileDeps({ ...DISK, stat: () => Promise.reject(new Error('gone')) });
    expect(await deps.exists(fileUri(path.resolve('/nowhere/a.ts')))).toBe(false);
  });
});
