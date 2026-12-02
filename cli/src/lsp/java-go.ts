import path from 'node:path';
import { real } from '../analyzers/binary';
import { mergeAnalyzerEnv } from '../analyzers/env';
import { createGoAnalyzer } from '../analyzers/golang';
import { fileLines } from '../analyzers/normalize';
import { createPmdAnalyzer } from '../analyzers/pmd';
import { releaseWorkDir } from '../analyzers/runner';
import type { Analyzer } from '../analyzers/types';
import type { ScopeFile } from '../discovery/discover';
import type { Logger } from '../log';
import type { AnalyzeFileInput, EditorAnalyzerContext, PassSite } from './analyze-file';
import { resolveEngine } from './engines';
import { createRunDir } from './mirror';
import { editorPmdLaunch, pmdEngineProblem } from './pmd-launcher';
import { findGo, findJava, goCaches, type Found, type ToolchainFolder } from './toolchains';

/** The developer's Java and Go toolchain for one analysis, each looked up once, when first asked. */
export interface Toolchains {
  java(): Found;
  go(): Found;
}

export function toolchains(
  env: Readonly<Record<string, string | undefined>>,
  folders: readonly ToolchainFolder[],
): Toolchains {
  let java: Found | undefined;
  let go: Found | undefined;
  return {
    java: () => (java ??= findJava(env, folders)),
    go: () => (go ??= findGo(env, folders)),
  };
}

/** The local engines that run the developer's own Java (PMD) or Go toolchain (staticcheck, go vet). */
export type JavaGoEngine = 'pmd' | 'staticcheck' | 'govet';

/** The reason the on-disk engines do not run on a buffer that differs from the saved file. */
export const GO_UNSAVED =
  'the file has unsaved changes; staticcheck and go vet check it once it is saved';

/**
 * The scan's PMD and Go adapters for the editor: PMD started on the developer's Java with the
 * folder's rulesets, the Go engines with the developer's build and staticcheck caches on the
 * editor's Node. Java and Go come from `editor.tools`, the analysis's own lookups (the ones its
 * preflight approved); the caches are found once, when a Go engine first prepares.
 */
export function javaGoAnalyzers(
  enginesDir: string,
  editor: EditorAnalyzerContext,
): Record<JavaGoEngine, Analyzer> {
  const folders = editor.trusted?.folders ?? [];
  const tools = editor.tools ?? toolchains(editor.env, folders);
  const pmdDir = path.join(enginesDir, 'pmd');
  let extraEnv: Readonly<Record<string, string>> | undefined;
  const goOptions = () => {
    extraEnv ??= {
      // The editor's Node is Electron's binary.
      ELECTRON_RUN_AS_NODE: '1',
      ...goCaches(editor.env, folders, editor.workDir),
    };
    return { extraEnv };
  };
  const goAnalyzer = (tool: 'staticcheck' | 'govet'): Analyzer => ({
    ...createGoAnalyzer(tool),
    prepare: (ctx) => createGoAnalyzer(tool, goOptions()).prepare(ctx),
  });
  return {
    pmd: createPmdAnalyzer({
      // Java is looked up when PMD prepares, so a file of another language never searches PATH.
      launch: (ctx) => editorPmdLaunch({ pmdDir, java: tools.java() })(ctx),
      rulesetRoot: editor.root,
    }),
    staticcheck: goAnalyzer('staticcheck'),
    govet: goAnalyzer('govet'),
  };
}

const reasonOf = (found: Found): string | null => ('reason' in found ? found.reason : null);

/**
 * Why PMD or a Go engine cannot run in a trusted workspace, or null: an engines directory without
 * PMD, no Java or Go toolchain, or, for the Go engines, which read the saved package, a buffer that
 * differs from the saved file. The Go runner and staticcheck are the adapter's to find (the LSP
 * words their absence).
 */
export function javaGoProblem(
  id: JavaGoEngine,
  o: { enginesDir: string; tools: Toolchains; unsaved: boolean },
): string | null {
  if (id === 'pmd') return pmdEngineProblem(o.enginesDir) ?? reasonOf(o.tools.java());
  return reasonOf(o.tools.go()) ?? (o.unsaved ? GO_UNSAVED : null);
}

/**
 * The binaries the on-disk engines ask for: staticcheck from the engines directory, the
 * developer's go, the editor's Node; nothing else.
 */
function diskBinaries(
  input: AnalyzeFileInput,
  tools: Toolchains,
  node: string | undefined,
): (name: string) => string | null {
  return (name) => {
    if (name === 'staticcheck') {
      return resolveEngine(input.engines.enginesDir, name, { root: input.root });
    }
    if (name === 'go') {
      const go = tools.go();
      return 'path' in go ? go.path : null;
    }
    return name === 'node' ? (node ?? null) : null;
  };
}

/**
 * The on-disk engines' pass (`pass` runs them where it is told): the saved package in the folder,
 * which they only read, from a run directory of their own, removed once `pass` has settled. The
 * site's `readLines` reads the folder, so what `pass` returns may use the site after that. `size`
 * is the saved file's, which the buffer equals. Qualor's Go runner is the engines directory's,
 * whatever QUALOR_GO_DIR the CLI's environment names.
 */
export async function runOnDisk<T>(
  input: AnalyzeFileInput,
  o: {
    file: Omit<ScopeFile, 'absPath' | 'size'>;
    size: number;
    env: Readonly<Record<string, string | undefined>>;
    tools: Toolchains;
    node: string | undefined;
    log: Logger;
  },
  pass: (site: PassSite) => Promise<T>,
): Promise<T> {
  const { root, relPath, engines, workDir } = input;
  const runDir = real(createRunDir(workDir));
  try {
    return await pass({
      root,
      file: { ...o.file, absPath: path.join(root, ...relPath.split('/')), size: o.size },
      env: mergeAnalyzerEnv(o.env, { QUALOR_GO_DIR: path.join(engines.enginesDir, 'golang') }),
      runDir,
      resolveBinary: diskBinaries(input, o.tools, o.node),
      readLines: fileLines(root),
    });
  } finally {
    releaseWorkDir(runDir, o.log);
  }
}
