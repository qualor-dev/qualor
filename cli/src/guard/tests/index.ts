import type { Node } from 'web-tree-sitter';
import { familyOf, type SyntaxFamily } from '../../metrics/rules';
import { GRAMMARS, type GrammarId } from '../../parse/grammars';
import { extractCsharp } from './csharp';
import { extractEcmascript } from './ecmascript';
import { extractGo } from './go';
import { extractJava, extractKotlin } from './jvm';
import { extractPython } from './python';

export interface TestUnit {
  /** Full name; JS/TS: suites and the test joined by ' › '. */
  name: string;
  /** The test's own title or method name. */
  leaf: string;
  /** 1-based line of the test call or declaration (decorators and annotations excluded). */
  line: number;
  endLine: number;
  /** The marker as written ('it.skip', '.only', '@Disabled', 't.Skip', …); null when the test runs. */
  skip: string | null;
  assertions: number;
  /** The body's lines, trimmed, blank lines dropped (for similarity pairing). */
  body: string[];
}

export type TestExtractor = (root: Node, text: string) => TestUnit[];

/** One extractor per syntax family; a family without one has no test patterns. */
const EXTRACTORS: Partial<Record<SyntaxFamily, TestExtractor>> = {
  ecmascript: extractEcmascript,
  python: extractPython,
  go: extractGo,
  java: extractJava,
  kotlin: extractKotlin,
  csharp: extractCsharp,
};

/** The grammars that have test patterns: always those of the registered extractors. */
export const TEST_GRAMMARS: ReadonlySet<GrammarId> = new Set(
  GRAMMARS.filter((grammar) => EXTRACTORS[familyOf(grammar)] !== undefined),
);

/** null when the grammar has no test patterns (only the deletion rule applies then). */
export function extractTests(grammar: GrammarId, root: Node, text: string): TestUnit[] | null {
  const extractor = EXTRACTORS[familyOf(grammar)];
  return extractor === undefined ? null : extractor(root, text);
}
