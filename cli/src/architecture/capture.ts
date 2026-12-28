import { ARCHITECTURE_ENGINE, type QualorConfig } from '@qualor/shared';
import type { Node, Tree } from 'web-tree-sitter';
import { shown } from '../analyzers/reason';
import { logDuration } from '../analyzers/runner';
import type { SarifCapture } from '../analyzers/types';
import { testMatcher, type ScopeFile } from '../discovery/discover';
import { readSourceText } from '../discovery/source';
import type { Git } from '../git/git';
import { VERSION } from '../index';
import type { Logger } from '../log';
import { DEFAULT_PARSE_TIMEOUT_MS, loadParsers, type Parsers } from '../parse/grammars';
import { collectImports, IMPORT_GRAMMARS, type ImportRef } from './imports';
import { layerTable } from './layers';
import { runArchitecturePass } from './pass';
import { repositoryFiles, repositoryTree } from './repository';

type Architecture = QualorConfig['architecture'];

/** A scan takes no longer than this over the rules; `qualor check` has its own limit. */
export const SCAN_TIME_LIMIT_MS = 5 * 60_000;

/** A file of the scan. `imports`: absent when it is not checked, null when they were not read. */
export interface ScannedFile {
  readonly file: ScopeFile;
  readonly imports?: readonly ImportRef[] | null;
}

/** The files whose imports the rules can forbid: no tests, and only layers that have a rule. */
export function importFilter(architecture: Architecture): (file: ScopeFile) => boolean {
  if (architecture === undefined) return () => false;
  const layers = layerTable(architecture);
  return (file) => {
    if (file.kind !== 'main' || file.grammar === null) return false;
    if (!IMPORT_GRAMMARS.has(file.grammar)) return false;
    const layer = layers.layerOf(file.path);
    return layer !== undefined && layers.allowed(layer) !== undefined;
  };
}

/**
 * Collects the imports of the files that `importFilter` selects: undefined for any other file,
 * null when collecting them fails or the file could not be parsed (no `root`). That fails this
 * engine alone, not the scan: without the file's imports its open issues would look fixed.
 */
export function importCollector(
  architecture: Architecture,
  log: Logger,
): (file: ScopeFile, root: Node | null) => ImportRef[] | null | undefined {
  const selected = importFilter(architecture);
  return (file, root) => {
    if (file.grammar === null || !selected(file)) return undefined;
    if (root === null) return null;
    try {
      return collectImports(root, file.grammar);
    } catch (error) {
      log.debug(`architecture: cannot read the imports of ${shown(file.path)}: ${String(error)}`);
      return null;
    }
  };
}

export interface ArchitectureCaptureOptions {
  readonly config: QualorConfig;
  readonly root: string;
  readonly git: Git;
  readonly files: readonly ScannedFile[];
  /** Also resolve to files that are not in git yet, which only `qualor check` meets. */
  readonly untracked: boolean;
  /** How long the rules may take. */
  readonly timeLimitMs: number;
  readonly log: Logger;
}

/** The architecture engine of a scan; undefined when qualor.yml has no such section. */
export async function architectureCapture(
  o: ArchitectureCaptureOptions,
): Promise<SarifCapture | undefined> {
  const { architecture } = o.config;
  if (architecture === undefined) return undefined;
  const deadline = performance.now() + o.timeLimitMs;
  const unread = o.files.flatMap(({ file, imports }) => (imports === null ? [file.path] : []));
  if (unread.length > 0) return notRead(unread, o.log);
  const scanned = o.files.map(({ file }) => file.path);
  const files = await repositoryFiles({
    git: o.git,
    scanned,
    untracked: o.untracked,
    log: o.log,
  });
  const capture = runArchitecturePass({
    architecture,
    files: o.files.flatMap(({ file, imports }) =>
      imports === undefined || imports === null || file.grammar === null
        ? []
        : [{ path: file.path, grammar: file.grammar, imports }],
    ),
    tree: repositoryTree(o.root, files),
    isTest: testMatcher(o.config),
    expired: () => performance.now() > deadline,
    log: o.log,
  });
  logDuration(capture, o.log);
  if (capture.status !== 'ok') o.log.warn(`architecture: ${capture.reason ?? capture.status}`);
  return capture;
}

function notRead([first = '', ...others]: readonly string[], log: Logger): SarifCapture {
  const files = others.length === 1 ? 'file' : 'files';
  const more = others.length === 0 ? '' : ` and ${others.length} more ${files}`;
  const reason = `the imports of ${shown(first)}${more} could not be read`;
  log.warn(`architecture: ${reason}`);
  return {
    engineId: ARCHITECTURE_ENGINE,
    kind: 'builtin',
    version: VERSION,
    required: true, // whoever writes rules wants to know that nothing checked them
    status: 'failed',
    reason,
    durationMs: 0,
  };
}

function parseImports(
  file: ScopeFile,
  parsers: Parsers,
  collect: ReturnType<typeof importCollector>,
): ImportRef[] | null | undefined {
  if (file.grammar === null) return undefined;
  let text: string | null;
  try {
    text = readSourceText(file.absPath);
  } catch {
    return []; // gone or locked since the changes were listed
  }
  if (text === null) return []; // over 1 MiB, which no check reads
  let tree: Tree | null;
  try {
    tree = parsers.parse(file.grammar, text, DEFAULT_PARSE_TIMEOUT_MS);
  } catch {
    return null;
  }
  try {
    return collect(file, tree?.rootNode ?? null);
  } finally {
    tree?.delete();
  }
}

/** `architectureCapture` for files nothing has parsed yet: the changed files of `qualor check`. */
export async function checkArchitecture(
  o: Omit<ArchitectureCaptureOptions, 'files'> & {
    readonly files: readonly ScopeFile[];
    readonly signal: AbortSignal;
    /** Tests replace the parsers. */
    readonly load?: typeof loadParsers;
  },
): Promise<SarifCapture | undefined> {
  const selected = o.files.filter(importFilter(o.config.architecture));
  if (selected.length === 0) return undefined;
  const started = performance.now();
  let parsers: Parsers;
  try {
    parsers = await (o.load ?? loadParsers)();
  } catch (error) {
    o.log.debug(`architecture: cannot load the parsers: ${String(error)}`);
    return notRead(
      selected.map((file) => file.path),
      o.log,
    );
  }
  const collect = importCollector(o.config.architecture, o.log);
  const files: ScannedFile[] = [];
  try {
    for (const file of selected) {
      if (o.signal.aborted) return undefined;
      const imports = parseImports(file, parsers, collect);
      files.push({ file, ...(imports !== undefined && { imports }) });
    }
  } finally {
    parsers.delete();
  }
  const timeLimitMs = Math.max(0, o.timeLimitMs - (performance.now() - started));
  const capture = await architectureCapture({ ...o, files, timeLimitMs });
  if (capture === undefined) return undefined;
  // A layer without files is the scan's to report, not every commit's.
  return { ...capture, warnings: [] };
}
