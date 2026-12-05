import {
  GUARD_ENGINE,
  hex32,
  REPORT_BOUNDS,
  truncate,
  type GuardRuleId,
  type ReportFinding,
  type RuleMeta,
} from '@qualor/shared';

const HELP_URI = 'https://qualor.dev/docs/test-protection';

function rule(id: GuardRuleId, name: string, shortDescription: string): RuleMeta {
  return {
    id,
    name,
    shortDescription,
    helpUri: HELP_URI,
    defaultSeverity: 'medium',
    quality: 'maintainability',
    kind: 'issue',
  };
}

/** The five rules of the `guard` engine. */
export const GUARD_RULES: readonly RuleMeta[] = [
  rule(
    'test-removed',
    'Tests removed',
    'A test that was at the merge base is gone, or a test file was deleted.',
  ),
  rule(
    'test-skipped',
    'Tests switched off',
    'A test that ran at the merge base is now switched off by a skip marker or a skip call.',
  ),
  rule(
    'assertions-removed',
    'Assertions removed',
    'Tests that exist before and after the change have fewer assertions.',
  ),
  rule(
    'suppression-added',
    'Suppressions added',
    'A new comment, annotation or attribute hides findings or takes lines out of coverage.',
  ),
  rule(
    'analysis-config-changed',
    'Analysis narrowed or its configuration edited',
    'The change makes the analysis see less, or edits a configuration file an analyzer of this scan loads.',
  ),
];

/** Identity of a finding: the rule, the file and the sorted names (duplicates stay). */
export function guardIdentity(ruleId: GuardRuleId, path: string, names: readonly string[]): string {
  return hex32([`${GUARD_ENGINE}:${ruleId}`, path, ...[...names].sort()].join('\u0000'));
}

/** What a finding states: the input of `guardFinding`, with the message as the finding carries it. */
export interface GuardStatement {
  ruleId: GuardRuleId;
  path: string;
  line: number | null;
  message: string;
  names: readonly string[];
}

const statements = new WeakMap<ReportFinding, GuardStatement>();

/**
 * The statement behind a finding `guardFinding` built: its path (kept even when the finding is
 * unlocated) and its names (the report only hashes them). The replay tool (`tools/guard/replay.ts`)
 * reads it; the product does not. A copy of the finding has no statement.
 */
export function guardStatementOf(finding: ReportFinding): GuardStatement | undefined {
  return statements.get(finding);
}

export function guardFinding(input: {
  ruleId: GuardRuleId;
  path: string;
  line: number | null;
  message: string;
  names: readonly string[];
  knownPaths: ReadonlySet<string>;
}): ReportFinding {
  const identity = guardIdentity(input.ruleId, input.path, input.names);
  const located = input.line !== null && input.knownPaths.has(input.path);
  const message = truncate(input.message, REPORT_BOUNDS.messageChars);
  const finding: ReportFinding = {
    engineId: GUARD_ENGINE,
    ruleId: input.ruleId,
    message,
    severity: 'medium',
    location: located ? { path: input.path, startLine: input.line as number } : null,
    lineHash: identity,
    contextHash: identity,
  };
  statements.set(finding, {
    ruleId: input.ruleId,
    path: input.path,
    line: input.line,
    message,
    names: [...input.names],
  });
  return finding;
}

/** Up to three quoted items, then "and N more". */
export function listed(items: readonly string[], quote: (s: string) => string): string {
  const shown = items.slice(0, 3).map(quote);
  const rest = items.length - shown.length;
  if (rest > 0) return `${shown.join(', ')} and ${rest} more`;
  if (shown.length <= 1) return shown.join('');
  return `${shown.slice(0, -1).join(', ')} and ${shown.at(-1)}`;
}
