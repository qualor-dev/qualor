import { copyFileSync, linkSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { GO_VERSION, parseConfig, STATICCHECK_VERSION } from '@qualor/shared';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ProcessResult } from '../analyzers/process';
import type { AnalyzerContext } from '../analyzers/types';
import type { ScopeFile } from '../discovery/discover';
import { fakeContext, probeCachingExec } from '../../test/analyzers';
import { commitAll, initRepo } from '../../test/git';
import { useTempDirs, writeTree } from '../../test/tmp';
import {
  analyzeFile,
  LOCAL_ENGINES,
  localAnalyzers,
  type EditorAnalyzerContext,
} from './analyze-file';
import { PMD_EDITOR_JARS } from './pmd-launcher';
import type * as Toolchains from './toolchains';
import { findJava, goCaches } from './toolchains';

// The real lookups, counted.
vi.mock('./toolchains', async (importOriginal) => {
  const actual = await importOriginal<typeof Toolchains>();
  return { ...actual, findJava: vi.fn(actual.findJava), goCaches: vi.fn(actual.goCaches) };
});
const actual = await vi.importActual<typeof Toolchains>('./toolchains');

const tmp = useTempDirs();
const EXE = process.platform === 'win32' ? '.exe' : '';
const GO = path.resolve('/opt/go/bin/go');
const NODE = path.resolve('/opt/editor/node');

beforeEach(() => {
  vi.mocked(findJava).mockClear();
  vi.mocked(goCaches).mockClear();
});

/** A folder holding one Go module with one Go file. */
function goFolder(): { root: string; file: ScopeFile } {
  const root = tmp('qualor-java-go-folder-');
  writeTree(root, { 'go.mod': 'module ex/m\n\ngo 1.24\n', 'm.go': 'package m\n' });
  const file: ScopeFile = {
    path: 'm.go',
    absPath: path.join(root, 'm.go'),
    language: 'go',
    grammar: 'go',
    kind: 'main',
    size: 10,
  };
  return { root, file };
}

/** An engines directory with Qualor's Go runner and staticcheck, as the VSIX holds them. */
function goEngines(): string {
  const dir = tmp('qualor-java-go-engines-');
  writeTree(dir, { 'golang/run.mjs': '// the runner\n', [`staticcheck${EXE}`]: '' });
  return dir;
}

function answered(stdout: string): ProcessResult {
  return { exitCode: 0, timedOut: false, durationMs: 1, stdout, stderr: '' };
}

/**
 * The context the runner hands a Go engine on the disk pass: go and the editor's Node resolved,
 * the version probes answered, and every command line recorded in `calls`.
 */
function goContext(
  root: string,
  file: ScopeFile,
  enginesDir: string,
  o: { calls: string[]; probes: Map<string, ProcessResult> },
): AnalyzerContext {
  const ctx = fakeContext(root, {
    binaries: { go: GO, node: NODE, staticcheck: path.join(enginesDir, `staticcheck${EXE}`) },
    workDir: tmp('qualor-java-go-run-'),
    exec: probeCachingExec((command, args) => {
      o.calls.push([path.basename(command, EXE), ...args].join(' '));
      return path.basename(command, EXE) === 'go'
        ? answered(`go version go${GO_VERSION} linux/amd64\n`)
        : answered(`staticcheck ${STATICCHECK_VERSION} (0.8.1)\n`);
    }, o.probes),
  });
  return {
    ...ctx,
    files: [file],
    env: { PATH: path.dirname(GO), QUALOR_GO_DIR: path.join(enginesDir, 'golang') },
  };
}

/** The editor around `root`: its user cache directories outside every folder, trusted. */
function editorFor(root: string): EditorAnalyzerContext {
  const home = tmp('qualor-java-go-home-');
  return {
    root,
    workDir: tmp('qualor-java-go-work-'),
    env: {
      HOME: home,
      LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
      XDG_CACHE_HOME: path.join(home, '.cache'),
    },
    trusted: { node: NODE, folders: [{ root, uri: pathToFileURL(root).href }] },
  };
}

describe("the Go engines' editor environment", () => {
  for (const tool of ['staticcheck', 'govet'] as const) {
    it(`${tool} runs on the editor's Node with the developer's build and staticcheck caches`, async () => {
      const { root, file } = goFolder();
      const enginesDir = goEngines();
      const editor = editorFor(root);
      const local = localAnalyzers(
        { enginesDir, rulesDir: enginesDir, enabled: new Set(LOCAL_ENGINES) },
        editor,
      );
      const ctx = goContext(root, file, enginesDir, { calls: [], probes: new Map() });
      const prep = await local[tool].prepare(ctx);
      if (!('run' in prep))
        throw new Error(`${tool} did not prepare a run: ${JSON.stringify(prep)}`);
      const caches = actual.goCaches(editor.env, editor.trusted?.folders ?? [], editor.workDir);
      expect(caches.GOCACHE).not.toBe(path.join(ctx.workDir, 'gocache'));
      expect(prep.run.env).toMatchObject({ ELECTRON_RUN_AS_NODE: '1', ...caches });
      for (const name of ['ELECTRON_RUN_AS_NODE', 'GOCACHE', 'STATICCHECK_CACHE']) {
        expect(prep.run.dropEnv?.(name), name).toBe(false);
      }
    });
  }

  it('computes the Go caches once per analysis, only when a Go engine prepares, and probes go once per session', async () => {
    const { root, file } = goFolder();
    const enginesDir = goEngines();
    const calls: string[] = [];
    const probes = new Map<string, ProcessResult>();
    for (let analysis = 0; analysis < 2; analysis++) {
      vi.mocked(goCaches).mockClear();
      const local = localAnalyzers(
        { enginesDir, rulesDir: enginesDir, enabled: new Set(LOCAL_ENGINES) },
        editorFor(root),
      );
      expect(goCaches).not.toHaveBeenCalled();
      for (const tool of ['staticcheck', 'govet'] as const) {
        const prep = await local[tool].prepare(
          goContext(root, file, enginesDir, { calls, probes }),
        );
        expect(prep, tool).toHaveProperty('run');
      }
      expect(goCaches).toHaveBeenCalledOnce();
    }
    expect(calls.sort()).toEqual(['go version', 'staticcheck -version']);
  });
});

describe('PMD in the editor', () => {
  it('looks Java up once per analysis, launches the java the preflight approved and computes no Go cache', async () => {
    const repo = tmp('qualor-java-go-repo-');
    writeTree(repo, {
      'qualor.yml': 'version: 1\n',
      'src/A.java': 'class A {\n  int f() { return 1; }\n}\n',
    });
    initRepo(repo);
    commitAll(repo, 'files');
    const enginesDir = tmp('qualor-java-go-engines-');
    writeTree(enginesDir, {
      'pmd/conf/simplelogger.properties': '',
      ...Object.fromEntries(PMD_EDITOR_JARS.map((jar) => [`pmd/lib/${jar}`, ''])),
    });
    // A java that prints no Java version (node, which refuses -version): PMD then says which
    // binary it asked.
    const bin = tmp('qualor-java-go-bin-');
    const java = path.join(bin, `java${EXE}`);
    try {
      linkSync(process.execPath, java);
    } catch {
      copyFileSync(process.execPath, java);
    }
    const result = await analyzeFile(
      {
        root: repo,
        relPath: 'src/A.java',
        text: 'class A {\n  int f() { return 1; }\n}\n',
        config: parseConfig({ version: 1 }),
        engines: { enginesDir, rulesDir: enginesDir, enabled: new Set(['pmd'] as const) },
        workDir: tmp('qualor-java-go-work-'),
        signal: new AbortController().signal,
      },
      {
        env: { PATH: bin },
        trusted: { node: NODE, folders: [{ root: repo, uri: pathToFileURL(repo).href }] },
      },
    );
    expect(findJava).toHaveBeenCalledOnce();
    expect(result.skipped).toEqual([{ engine: 'pmd', reason: `${java} printed no Java version` }]);
    expect(goCaches).not.toHaveBeenCalled();
  });
});
