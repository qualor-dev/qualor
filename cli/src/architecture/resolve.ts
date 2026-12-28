import type { GrammarId } from '../parse/grammars';
import type { ImportRef } from './imports';
import { createCsharpResolver } from './resolve-csharp';
import { createGoResolver } from './resolve-go';
import { createJavaResolver } from './resolve-java';
import { createJsResolver } from './resolve-js';
import { createPythonResolver } from './resolve-python';
import { dirOf, type SourceTree } from './tree';

/**
 * The files of the repository an import stands for: several for a package or a namespace, none for
 * a library. A path that is not in the tree is a generated file, named by its folder.
 */
export type ImportResolver = (
  from: string,
  grammar: GrammarId,
  ref: ImportRef,
) => readonly string[];

/** The languages whose imports mean the same wherever they are written. */
const ANYWHERE: ReadonlySet<GrammarId> = new Set<GrammarId>(['java', 'csharp', 'go']);

/** Resolves imports from the list of files alone: it runs no tool and installs nothing. */
export function createResolver(tree: SourceTree): ImportResolver {
  const js = createJsResolver(tree);
  const python = createPythonResolver(tree);
  const java = createJavaResolver(tree);
  const go = createGoResolver(tree);
  const csharp = createCsharpResolver(tree);
  const known = new Map<string, Map<string, readonly string[]>>();

  const resolve: ImportResolver = (from, grammar, ref) => {
    switch (grammar) {
      case 'typescript':
      case 'tsx':
      case 'javascript':
        return js(from, ref.specifier);
      case 'python':
        return python(from, ref);
      case 'java':
        return java(ref.specifier);
      case 'csharp':
        return csharp(ref);
      case 'go':
        return go(ref.specifier);
      default:
        return [];
    }
  };

  return (from, grammar, ref) => {
    // The files of one folder import the same modules again and again.
    const place = ANYWHERE.has(grammar) ? '' : dirOf(from);
    const key = [grammar, place, ref.specifier].join('\0');
    const ofModule = known.get(key) ?? new Map<string, readonly string[]>();
    known.set(key, ofModule);
    const part = `${ref.name ?? ''}\0${ref.scope ?? ''}\0${String(ref.mayBeType === true)}`;
    const found = ofModule.get(part) ?? resolve(from, grammar, ref);
    ofModule.set(part, found);
    return found;
  };
}
