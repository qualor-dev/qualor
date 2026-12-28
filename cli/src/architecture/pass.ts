import { ARCHITECTURE_ENGINE, engineMapping, type ArchitectureConfig } from '@qualor/shared';
import type { SarifCapture } from '../analyzers/types';
import { VERSION } from '../index';
import type { Logger } from '../log';
import type { GrammarId } from '../parse/grammars';
import type { ImportRef } from './imports';
import { layerTable, type LayerTable } from './layers';
import { NotChecked } from './limits';
import { createResolver, type ImportResolver } from './resolve';
import type { SourceTree } from './tree';

export const FORBIDDEN_DEPENDENCY = 'forbidden-dependency';
const HELP_URI = 'https://qualor.dev/docs/architecture-rules';

/** A file of the scan with its import statements. */
export interface ImportingFile {
  readonly path: string;
  readonly grammar: GrammarId;
  readonly imports: readonly ImportRef[];
}

export interface ArchitecturePassInput {
  readonly architecture: ArchitectureConfig;
  readonly files: readonly ImportingFile[];
  /** Every file of the repository, not only those of the scan. */
  readonly tree: SourceTree;
  /** Whether a file of the repository is a test. */
  readonly isTest: (path: string) => boolean;
  /** Whether the time of the pass is up. */
  readonly expired: () => boolean;
  readonly log: Logger;
}

interface Violation {
  readonly path: string;
  readonly ref: ImportRef;
  readonly layer: string;
  readonly allowed: readonly string[];
  /** The layers the import reaches. */
  readonly reached: readonly string[];
}

/** Ends a pass whose time is up. */
class TimeLimit extends Error {}

const quoted = (names: readonly string[], word: 'and' | 'or'): string => {
  const list = names.map((name) => `\`${name}\``);
  const last = list.pop() ?? '';
  return list.length === 0 ? last : `${list.join(', ')} ${word} ${last}`;
};

/**
 * The layers an import reaches when none of them is allowed; undefined when one is. A package or
 * a namespace can lie in several layers, and the import does not say which of its files it means.
 */
function forbiddenLayers(
  targets: readonly string[],
  layers: LayerTable,
  own: string,
  allowed: readonly string[],
): string[] | undefined {
  const reached = new Set<string>();
  for (const target of targets) {
    const layer = layers.layerOf(target);
    if (layer === undefined || layer === own || allowed.includes(layer)) return undefined;
    reached.add(layer);
  }
  return reached.size === 0 ? undefined : [...reached];
}

function violationsOf(
  file: ImportingFile,
  layers: LayerTable,
  resolve: ImportResolver,
  isTest: (path: string) => boolean,
  checkTime: () => void,
): Violation[] {
  const layer = layers.layerOf(file.path);
  const allowed = layer === undefined ? undefined : layers.allowed(layer);
  if (layer === undefined || allowed === undefined) return [];
  const found = new Map<string, Violation>();
  for (const ref of file.imports) {
    checkTime();
    const targets = resolve(file.path, file.grammar, ref);
    // The tests of a Java package or a C# namespace lie in it too, and no import means them.
    const code = targets.length > 1 ? targets.filter((path) => !isTest(path)) : targets;
    const reached = forbiddenLayers(code, layers, layer, allowed);
    if (reached === undefined) continue;
    // `from infra import db, cache` is one import: one issue, at its first name.
    const key = `${ref.statement}\0${reached.join('\0')}`;
    if (!found.has(key)) found.set(key, { path: file.path, ref, layer, allowed, reached });
  }
  return [...found.values()];
}

function messageOf({ ref, layer, allowed, reached }: Violation): string {
  const from = `${reached.length === 1 ? 'layer' : 'layers'} ${quoted(reached, 'and')}`;
  const others = allowed.filter((name) => name !== layer);
  const rule =
    others.length === 0
      ? `lets \`${layer}\` depend on no other layer`
      : `lets \`${layer}\` depend only on ${quoted(others, 'and')}`;
  return `Layer \`${layer}\` imports \`${ref.specifier}\` from ${from}. \`qualor.yml\` ${rule}.`;
}

const resultOf = (violation: Violation) => ({
  ruleId: FORBIDDEN_DEPENDENCY,
  level: 'warning',
  message: { text: messageOf(violation) },
  locations: [
    {
      physicalLocation: {
        artifactLocation: { uri: violation.path.split('/').map(encodeURIComponent).join('/') },
        region: {
          startLine: violation.ref.line,
          startColumn: violation.ref.column,
          endLine: violation.ref.endLine,
          endColumn: violation.ref.endColumn,
        },
      },
    },
  ],
});

const RULE = {
  id: FORBIDDEN_DEPENDENCY,
  name: 'ForbiddenDependency',
  shortDescription: { text: 'A layer should depend only on the layers its rule allows' },
  helpUri: HELP_URI,
  defaultConfiguration: { level: 'warning' },
};

const sarifOf = (violations: readonly Violation[]) => ({
  version: '2.1.0',
  runs: [
    {
      tool: {
        driver: { name: 'Qualor architecture rules', informationUri: HELP_URI, rules: [RULE] },
      },
      columnKind: 'utf16CodeUnits',
      results: violations.map(resultOf),
    },
  ],
});

/**
 * Checks the imports of the files against the architecture rules of qualor.yml. It never throws:
 * whatever goes wrong fails this engine, and the scan uploads its report before it exits with 3.
 */
export function runArchitecturePass(input: ArchitecturePassInput): SarifCapture {
  const started = performance.now();
  const capture = {
    engineId: ARCHITECTURE_ENGINE,
    kind: 'builtin',
    version: VERSION,
    required: true, // whoever writes rules wants to know that nothing checked them
  } as const;
  const duration = () => Math.round(performance.now() - started);
  const checkTime = () => {
    if (input.expired()) throw new TimeLimit();
  };
  const tree: SourceTree = {
    ...input.tree,
    checkTime,
    // One import can lead to every C# file, and a configuration can name any number of paths.
    has: (path) => {
      checkTime();
      return input.tree.has(path);
    },
    read: (path) => {
      checkTime();
      return input.tree.read(path);
    },
  };
  try {
    const layers = layerTable(input.architecture);
    const resolve = createResolver(tree);
    const violations = input.files.flatMap((file) =>
      violationsOf(file, layers, resolve, input.isTest, checkTime),
    );
    const empty = layers.withoutFiles(tree.paths());
    const mapping = engineMapping(ARCHITECTURE_ENGINE);
    return {
      ...capture,
      status: 'ok',
      reason: null,
      durationMs: duration(),
      sarif: sarifOf(violations),
      ...(mapping !== undefined && { mapping }),
      ...(empty.length > 0 && {
        warnings: [
          {
            code: 'ARCHITECTURE_LAYER_EMPTY',
            message: `architecture: no file is in the ${empty.length === 1 ? 'layer' : 'layers'} ${quoted(empty, 'or')} of qualor.yml: its globs match none (a folder is written as \`src/app/**\`), or the layers before it take them all`,
            count: 1,
          },
        ],
      }),
    };
  } catch (error) {
    if (error instanceof TimeLimit) {
      const reason = 'the time limit was reached';
      return { ...capture, status: 'timeout', reason, durationMs: duration() };
    }
    if (error instanceof NotChecked) {
      return { ...capture, status: 'failed', reason: error.message, durationMs: duration() };
    }
    input.log.debug(
      `architecture: ${error instanceof Error ? (error.stack ?? '') : String(error)}`,
    );
    return {
      ...capture,
      status: 'failed',
      reason: 'the architecture rules could not be checked',
      durationMs: duration(),
    };
  }
}
