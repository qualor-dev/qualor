import {
  computeFingerprints,
  filelessHash,
  normalizeRepoPath,
  REPORT_BOUNDS,
  validateRepoPath,
  type DependencyEntry,
  type Report,
} from '@qualor/shared';
import type { IngestionContext } from '../ingest/process';
import {
  requireState,
  type AcceptedFinding,
  type IngestedFinding,
  type ResolvedRule,
} from '../ingest/state';
import { mergeDependencyEntries, type DependencyRowInput } from '../measures/store';
import { LICENSE_ENGINE_ID } from './inventory';

/** The analysis warning for inventory entries whose lockfile path is not a repository path. */
export const DEPENDENCY_PATHS_INVALID = 'DEPENDENCY_PATHS_INVALID';

/** The CLI's warning for an inventory cut at the report's bound (cli/src/scan/dependencies.ts). */
const DEPENDENCIES_TRUNCATED = 'DEPENDENCIES_TRUNCATED';

/** What tells one entry of an inventory from the others. */
export const entryKey = ({ path, ecosystem, name, version }: DependencyRowInput): string =>
  JSON.stringify([path, ecosystem, name, version]);

/** A package of the inventory that a server engine makes an issue of. */
export interface FlaggedPackage {
  entry: DependencyRowInput;
  rule: ResolvedRule;
  message: string;
  /** What makes it the same issue next time; without it the package's name and version. */
  identity?: string;
}

/**
 * The report's dependency inventory, or null when it cannot be judged: the report has none, or its
 * pass (`trivy-licenses`), when the report names one, does not have status ok. An older scanner, a
 * failed or a timed-out pass must not close anything.
 */
export function inventoryOf(report: Report): readonly DependencyEntry[] | null {
  const pass = report.engines.filter((e) => e.id === LICENSE_ENGINE_ID);
  return pass.some((e) => e.status !== 'ok') ? null : (report.dependencies ?? null);
}

/**
 * Whether packages of the inventory were left out: the report warns `DEPENDENCIES_TRUNCATED`, or
 * it is as long as the report's bound. What is not in it says nothing then.
 */
export function isInventoryCut(report: Report): boolean {
  return (
    (report.dependencies?.length ?? 0) >= REPORT_BOUNDS.dependencies ||
    report.warnings.some((w) => w.code === DEPENDENCIES_TRUNCATED)
  );
}

function byCodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/** The entries merged as the inventory store merges them (one per path, ecosystem, name, version), sorted. */
export function sortedInventory(entries: readonly DependencyEntry[]): DependencyRowInput[] {
  return mergeDependencyEntries(entries).sort(
    (a, b) =>
      byCodeUnits(a.path, b.path) ||
      byCodeUnits(a.ecosystem, b.ecosystem) ||
      byCodeUnits(a.name, b.name) ||
      byCodeUnits(a.version, b.version),
  );
}

/**
 * Where a finding on this entry goes: its lockfile and line; the lockfile alone when the
 * scanner gave no line, or when the path is not a repository path as written but normalises to
 * one (`./web/package-lock.json`, backslashes: the line then may not be that file's); null when
 * no repository path can be made of it.
 */
function locationOf(entry: DependencyRowInput): IngestedFinding['location'] {
  if (validateRepoPath(entry.path) === null) {
    return entry.line === null
      ? { path: entry.path }
      : { path: entry.path, startLine: entry.line, endLine: entry.line };
  }
  try {
    const path = normalizeRepoPath(entry.path);
    return validateRepoPath(path) === null ? { path } : null;
  } catch {
    return null;
  }
}

/** The finding on one package, in its lockfile; `location` null: file-less. */
function packageFinding(
  { entry, rule, message, identity }: FlaggedPackage,
  location: IngestedFinding['location'],
): IngestedFinding {
  // The package's identity, as Trivy's findings use it (sarif/normalize.ts): stable when the
  // lockfile is re-ordered or the entry moves; a version bump is another package.
  const what = identity ?? `${entry.name}@${entry.version}`;
  const hash = filelessHash(rule.key, what, entry.path);
  return {
    engineId: rule.engineId,
    ruleId: rule.key.slice(rule.engineId.length + 1),
    message,
    severity: rule.defaultSeverity,
    location,
    lineHash: hash,
    contextHash: hash,
  };
}

/**
 * Adds a finding for each flagged package to those of the rules stage, before tracking, so they
 * become ordinary issues; answers how many.
 *
 * `leftOut`: a package whose lockfile path is not a repository path is left out, as a file-less
 * finding first seen now would count as new code; the analysis then warns, and the text names
 * those packages. Without it, such a package gets a file-less finding.
 */
export function addPackageFindings(
  ctx: IngestionContext,
  flagged: readonly FlaggedPackage[],
  leftOut?: string,
): number {
  const before = requireState(ctx.state, 'findings');
  const made = flagged.flatMap((one) => {
    const location = locationOf(one.entry);
    if (location === null && leftOut !== undefined) return [];
    return [{ rule: one.rule, finding: packageFinding(one, location) }];
  });
  const unplaced = flagged.length - made.length;
  if (unplaced > 0) {
    ctx.warnings.push({
      code: DEPENDENCY_PATHS_INVALID,
      message: `${unplaced} ${leftOut} were left out: their lockfile path is not a repository path`,
      count: unplaced,
    });
  }
  const fingerprints = computeFingerprints(
    made.map(({ finding, rule }) => ({
      ruleKey: rule.key,
      path: finding.location?.path ?? null,
      lineHash: finding.lineHash,
      contextHash: finding.contextHash,
      startLine: finding.location?.startLine ?? 0,
      startColumn: 0,
    })),
  );
  // After the report's findings, and after those of a server engine that ran before.
  const base = Math.max(ctx.report.findings.length, ...before.slice(-1).map((f) => f.index + 1));
  const accepted: AcceptedFinding[] = made.map(({ finding, rule }, i) => ({
    index: base + i,
    finding,
    rule,
    severity: rule.defaultSeverity,
    fingerprint: fingerprints[i] ?? '',
    packageName: null,
  }));
  ctx.state.findings = [...before, ...accepted];
  return accepted.length;
}

/** Tells tracking that a server engine ran: its issues that were not found again close. */
export function serverEngineRan(ctx: IngestionContext, engine: string): void {
  ctx.state.serverOkEngines = [...(ctx.state.serverOkEngines ?? []), engine];
}
