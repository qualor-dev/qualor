import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { silentLogger } from '../log';
import {
  FolderConfigCache,
  folderFor,
  lspEnv,
  relPathOf,
  resolveFolderRoot,
  uriToPath,
  type LspFolder,
} from './folders';
import { DEFAULT_SETTINGS } from './settings';

const dirs: string[] = [];
function tmp(): string {
  const d = mkdtempSync(path.join(os.tmpdir(), 'qualor-lsp-folders-'));
  dirs.push(d);
  return d;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function folder(p: string): LspFolder {
  return {
    uri: pathToFileURL(p).href,
    path: p,
    root: p,
    settings: DEFAULT_SETTINGS,
    settingsReady: true,
    config: { kind: 'error', message: 'unused' },
  };
}

describe('uriToPath', () => {
  it('turns a file URI into a path and returns null for untitled, vscode-notebook-cell and https URIs', () => {
    const p = path.join(os.tmpdir(), 'a b', 'x.ts');
    expect(uriToPath(pathToFileURL(p).href)).toBe(p);
    expect(uriToPath('untitled:Untitled-1')).toBeNull();
    expect(uriToPath('vscode-notebook-cell:/x/n.ipynb#1')).toBeNull();
    expect(uriToPath('https://example.com/a.ts')).toBeNull();
  });

  it.runIf(process.platform === 'win32')('decodes a %3A drive letter on Windows', () => {
    expect(uriToPath('file:///c%3A/x/a.ts')).toBe('c:\\x\\a.ts');
  });
});

describe('resolveFolderRoot', () => {
  it('stops at the first ancestor with qualor.yml or .git, else keeps the folder', () => {
    const base = tmp();
    const repo = path.join(base, 'repo');
    const deep = path.join(repo, 'pkg', 'src');
    mkdirSync(deep, { recursive: true });
    expect(resolveFolderRoot(deep)).toBe(deep);
    mkdirSync(path.join(repo, '.git'));
    expect(resolveFolderRoot(deep)).toBe(repo);
    expect(resolveFolderRoot(repo)).toBe(repo);
    writeFileSync(path.join(repo, 'pkg', 'qualor.yml'), 'version: 1\n');
    expect(resolveFolderRoot(deep)).toBe(path.join(repo, 'pkg'));
  });

  it('never takes the home directory for the root: a dotfiles ~/.git or a ~/qualor.yml keeps the folder', () => {
    const home = tmp();
    mkdirSync(path.join(home, '.git'));
    writeFileSync(path.join(home, 'qualor.yml'), 'version: 1\n');
    const folder = path.join(home, 'projects', 'app');
    mkdirSync(folder, { recursive: true });
    expect(resolveFolderRoot(folder, home)).toBe(folder);
    // Not even when the folder is the home directory's child, or its own marker sits below home.
    expect(resolveFolderRoot(path.join(home, 'projects'), home)).toBe(path.join(home, 'projects'));
    mkdirSync(path.join(home, 'projects', '.git'));
    expect(resolveFolderRoot(folder, home)).toBe(path.join(home, 'projects'));
    // A folder opened at the home directory itself is its own root.
    expect(resolveFolderRoot(home, home)).toBe(home);
  });
});

describe('folderFor', () => {
  it('picks the innermost folder and returns null outside every folder', () => {
    const outer = folder(path.resolve('/ws/repo'));
    const inner = folder(path.resolve('/ws/repo/pkg'));
    const folders = [outer, inner];
    expect(folderFor(folders, path.resolve('/ws/repo/pkg/a.ts'))).toBe(inner);
    expect(folderFor(folders, path.resolve('/ws/repo/b.ts'))).toBe(outer);
    expect(folderFor(folders, path.resolve('/ws/repo2/b.ts'))).toBeNull();
    expect(folderFor(folders, path.resolve('/elsewhere/b.ts'))).toBeNull();
  });
});

describe('relPathOf', () => {
  it("gives a '/'-separated path, and null outside the root", () => {
    const root = path.resolve('/repo');
    expect(relPathOf(root, path.join(root, 'a', 'b.ts'))).toBe('a/b.ts');
    expect(relPathOf(root, path.resolve('/repo2/x'))).toBeNull();
    expect(relPathOf(root, path.resolve('/other/x'))).toBeNull();
    expect(relPathOf(root, root)).toBeNull();
  });

  it.runIf(process.platform === 'win32')('compares case-insensitively on Windows', () => {
    expect(relPathOf('C:\\Repo', 'c:\\repo\\A\\b.ts')).toBe('A/b.ts');
    expect(relPathOf('C:\\Repo', 'c:\\repo2\\b.ts')).toBeNull();
  });
});

describe('lspEnv', () => {
  it('removes every QUALOR_ key and keeps the rest', () => {
    const env = lspEnv({ QUALOR_TOKEN: 't', QUALOR_CONFIG: 'x', PATH: '/bin', HOME: '/h' });
    expect(env).toEqual({ PATH: '/bin', HOME: '/h' });
  });

  it.runIf(process.platform === 'win32')('is case-insensitive on Windows', () => {
    expect(lspEnv({ Qualor_Token: 't', Path: 'p' })).toEqual({ Path: 'p' });
  });
});

describe('FolderConfigCache', () => {
  it('reloads qualor.yml when it changes and reports changed once', () => {
    const root = tmp();
    const file = path.join(root, 'qualor.yml');
    const cache = new FolderConfigCache({ env: {}, log: silentLogger });
    const first = cache.get(root);
    expect(first.config).toMatchObject({ kind: 'ok', configPath: null });
    expect(first.changed).toBe(false);
    expect(cache.get(root).changed).toBe(false);

    writeFileSync(file, 'version: 1\nproject:\n  key: one\n');
    const appeared = cache.get(root);
    expect(appeared.changed).toBe(true);
    expect(appeared.config).toMatchObject({ kind: 'ok', configPath: file });
    expect(cache.get(root).changed).toBe(false);

    writeFileSync(file, 'version: 1\nproject:\n  key: two\n');
    const later = new Date(Date.now() + 5000);
    utimesSync(file, later, later);
    const edited = cache.get(root);
    expect(edited.changed).toBe(true);
    expect(JSON.stringify(edited.config)).toContain('two');
    expect(cache.get(root).changed).toBe(false);

    rmSync(file);
    const gone = cache.get(root);
    expect(gone.changed).toBe(true);
    expect(gone.config).toMatchObject({ kind: 'ok', configPath: null });
    expect(cache.get(root).changed).toBe(false);
  });

  it('reports an invalid qualor.yml as an error with its file name', () => {
    const root = tmp();
    writeFileSync(path.join(root, 'qualor.yml'), 'version: 1\nsecret-looking: [unclosed\n');
    const got = new FolderConfigCache({ env: {}, log: silentLogger }).get(root);
    expect(got.config.kind).toBe('error');
    if (got.config.kind !== 'error') return;
    expect(got.config.message).toContain('qualor.yml');
    expect(got.config.message).not.toContain(root);
    expect(got.config.message).not.toContain('secret-looking');
    expect(got.config.message).not.toContain('\n');
  });

  it('reads qualor.yml without the QUALOR_ variables of the environment', () => {
    const root = tmp();
    writeFileSync(path.join(root, 'qualor.yml'), 'version: 1\nproject:\n  key: from-file\n');
    writeFileSync(path.join(root, 'other.yml'), 'version: 1\nproject:\n  key: from-other\n');
    const cache = new FolderConfigCache({
      env: {
        QUALOR_CONFIG: path.join(root, 'other.yml'),
        QUALOR_PROJECT_KEY: 'from-env',
        QUALOR_URL: 'https://evil.example',
      },
      log: silentLogger,
    });
    const got = cache.get(root).config;
    expect(got.kind).toBe('ok');
    if (got.kind !== 'ok') return;
    expect(got.configPath).toBe(path.join(root, 'qualor.yml'));
    const json = JSON.stringify(got.config);
    expect(json).toContain('from-file');
    expect(json).not.toContain('from-env');
    expect(json).not.toContain('evil.example');
  });
});
