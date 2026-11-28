import {
  effectiveCwe,
  enginePriority,
  equivalentPartners,
  sameEnginePrimaries,
  sameEngineRank,
} from './equivalences';
import type { Quality } from '../report/taxonomy';

/** Code-unit order, the same as `sortedBy` in the server's writes.ts (not locale-dependent). */
export function compareCodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/** What the duplicate rule reads of one finding. */
export interface DedupeItem {
  id: string;
  engineId: string;
  ruleKey: string;
  /** The rule's quality; absent ranks the engine as for a security rule. */
  quality?: Quality;
  cwe: readonly number[];
  path: string | null;
  startLine: number | null;
}

/** A root (an issue that is not a duplicate) of one (path, start line) group. */
interface Root {
  /** Its position in the group's priority order: lower is higher priority. */
  order: number;
  id: string;
  engineId: string;
}

/**
 * The earliest root carrying some index key, and the earliest one whose engine differs from it.
 * Whatever an issue's engine, the earliest root of *another* engine with that key is one of these
 * two, so a lookup is O(1).
 */
interface EarliestRoots {
  first: Root;
  second: Root | null;
}

function register<K>(index: Map<K, EarliestRoots>, key: K, root: Root): void {
  const at = index.get(key);
  if (!at) index.set(key, { first: root, second: null });
  else if (!at.second && at.first.engineId !== root.engineId) at.second = root;
}

function earliestOtherEngine<K>(
  index: ReadonlyMap<K, EarliestRoots>,
  key: K,
  engineId: string,
): Root | null {
  const at = index.get(key);
  if (!at) return null;
  return at.first.engineId !== engineId ? at.first : at.second;
}

/** The root of higher priority (the lower `order`) of two, either of which may be missing. */
const earlier = (a: Root | null, b: Root | null): Root | null => {
  if (!a) return b;
  if (!b) return a;
  return a.order <= b.order ? a : b;
};

/**
 * data-model.md §5.3: among the branch's issues that are not closed, two on the same path and
 * start line are duplicates when their rules are equivalent: from different engines with a shared
 * CWE or a curated cross-engine pair, or from one engine with a curated same-engine pair (plan 6A;
 * within one engine the CWE never matches). Across engines the issue of the higher-priority
 * engine is primary; in a same-engine pair the core rule is primary. The other points at it.
 * Recomputed from scratch on every analysis, so a duplicate whose primary was closed is promoted
 * automatically (its pointer becomes null, its status is untouched). Returns, for every item, the id of the
 * primary it duplicates, or null.
 *
 * Each group is walked in priority order (engine, then the same-engine rank of the rule); an
 * issue points at the highest-priority earlier root it is equivalent to, or becomes a root
 * itself. Roots are indexed by CWE and by rule key, so the matching roots are looked up (one per
 * CWE of the issue and per curated partner of its rule), never scanned: O(N log N) for N issues,
 * even when a minified file puts them all on one line.
 */
export function duplicatePrimaries(items: readonly DedupeItem[]): Map<string, string | null> {
  const groups = new Map<string, DedupeItem[]>();
  const primaryOf = new Map<string, string | null>();
  for (const issue of items) {
    primaryOf.set(issue.id, null);
    if (issue.path === null || issue.startLine === null) continue;
    const key = `${issue.path}\u0000${issue.startLine}`;
    const group = groups.get(key);
    if (group) group.push(issue);
    else groups.set(key, [issue]);
  }
  // effectiveCwe depends only on the engine and the rule's own CWE list: computed once per rule.
  const cweCache = new Map<string, readonly number[]>();
  const cweOf = (issue: DedupeItem): readonly number[] => {
    const key = `${issue.engineId}\u0000${issue.cwe.join(',')}`;
    let cwe = cweCache.get(key);
    if (!cwe) {
      cwe = effectiveCwe({ key: issue.ruleKey, engineId: issue.engineId, cwe: issue.cwe });
      cweCache.set(key, cwe);
    }
    return cwe;
  };
  for (const group of groups.values()) {
    if (group.length < 2) continue;
    group.sort(
      (a, b) =>
        enginePriority(b.engineId, b.quality) - enginePriority(a.engineId, a.quality) ||
        compareCodeUnits(a.engineId, b.engineId) ||
        sameEngineRank(b.ruleKey) - sameEngineRank(a.ruleKey) ||
        compareCodeUnits(a.id, b.id),
    );
    const byCwe = new Map<number, EarliestRoots>();
    const byRuleKey = new Map<string, EarliestRoots>();
    group.forEach((issue, order) => {
      const cwe = cweOf(issue);
      let primary: Root | null = null;
      for (const c of cwe)
        primary = earlier(primary, earliestOtherEngine(byCwe, c, issue.engineId));
      for (const partner of equivalentPartners(issue.ruleKey)) {
        primary = earlier(primary, earliestOtherEngine(byRuleKey, partner, issue.engineId));
      }
      // Plan 6A: a curated same-engine pair; its primary was walked first (the sort above).
      for (const key of sameEnginePrimaries(issue.ruleKey)) {
        primary = earlier(primary, byRuleKey.get(key)?.first ?? null);
      }
      if (primary) {
        primaryOf.set(issue.id, primary.id);
        return;
      }
      const root: Root = { order, id: issue.id, engineId: issue.engineId };
      for (const c of cwe) register(byCwe, c, root);
      register(byRuleKey, issue.ruleKey, root);
    });
  }
  return primaryOf;
}
