import type { QualorConfig } from '@qualor/shared';
import { logDuration } from '../analyzers/runner';
import type { SarifCapture } from '../analyzers/types';
import { MAX_ANALYZED_BYTES, type ScopeFile } from '../discovery/discover';
import { readSource } from '../discovery/source';
import type { Git } from '../git/git';
import type { Logger } from '../log';
import { DEFAULT_PARSE_TIMEOUT_MS, loadParsers, type Parsers } from '../parse/grammars';
import { collectImports, IMPORT_GRAMMARS, type ImportRef } from './imports';
import { layerTable } from './layers';
import { runArchitecturePass } from './pass';
import { repositoryFiles, repositoryTree } from './repository';

type Architecture = QualorConfig['architecture'];

/** A file of the scan, with its imports when `importFilter` selected it. */
export interface ScannedFile {
  readonly file: ScopeFile;
  readonly imports?: readonly ImportRef[];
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

export interface ArchitectureCaptureOptions {
  readonly architecture: Architecture;
  readonly root: string;
  readonly git: Git;
  readonly files: readonly ScannedFile[];
  /** Also resolve to files that are not in git yet, which only `qualor check` meets. */
  readonly untracked: boolean;
  readonly log: Logger;
}

/** The architecture engine of a scan; undefined when qualor.yml has no such section. */
export async function architectureCapture(
  o: ArchitectureCaptureOptions,
): Promise<SarifCapture | undefined> {
  if (o.architecture === undefined) return undefined;
  const scanned = o.files.map(({ file }) => file.path);
  const files = await repositoryFiles({
    git: o.git,
    scanned,
    untracked: o.untracked,
    log: o.log,
  });
  const capture = runArchitecturePass({
    architecture: o.architecture,
    files: o.files.flatMap(({ file, imports }) =>
      imports === undefined || file.grammar === null
        ? []
        : [{ path: file.path, grammar: file.grammar, imports }],
    ),
    tree: repositoryTree(o.root, files),
    log: o.log,
  });
  logDuration(capture, o.log);
  if (capture.status === 'failed') o.log.warn(`architecture: ${capture.reason ?? 'failed'}`);
  return capture;
}

function parseImports(file: ScopeFile, parsers: Parsers): ImportRef[] {
  if (file.grammar === null || file.size > MAX_ANALYZED_BYTES) return [];
  let text: string | null;
  try {
    ({ text } = readSource(file.absPath));
  } catch {
    return []; // gone or locked since the changes were listed
  }
  const tree = text === null ? null : parsers.parse(file.grammar, text, DEFAULT_PARSE_TIMEOUT_MS);
  if (tree === null) return [];
  try {
    return collectImports(tree.rootNode, file.grammar);
  } finally {
    tree.delete();
  }
}

/** `architectureCapture` for files nothing has parsed yet: the changed files of `qualor check`. */
export async function checkArchitecture(
  o: Omit<ArchitectureCaptureOptions, 'files'> & {
    readonly files: readonly ScopeFile[];
    readonly signal: AbortSignal;
  },
): Promise<SarifCapture | undefined> {
  const selected = o.files.filter(importFilter(o.architecture));
  if (selected.length === 0) return undefined;
  const parsers = await loadParsers();
  const files: ScannedFile[] = [];
  try {
    for (const file of selected) {
      if (o.signal.aborted) return undefined;
      files.push({ file, imports: parseImports(file, parsers) });
    }
  } finally {
    parsers.delete();
  }
  const capture = await architectureCapture({ ...o, files });
  if (capture === undefined) return undefined;
  // A layer without files is the scan's to report, not every commit's.
  return { ...capture, warnings: [] };
}
