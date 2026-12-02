import {
  allMetricKeys,
  compareCodeUnits,
  type DependencyEntry,
  type Quality,
  type Report,
  type Severity,
} from '@qualor/shared';
import { and, eq, inArray, isNull, sql } from 'drizzle-orm';
import { jsonChunks, withoutNul } from '../db/bulk';
import type { Executor } from '../db/client';
import { branchDependencies, branchFiles, issues } from '../db/schema';
import type { MeasureValues } from '../ingest/state';
import type { NewCodeClassifier } from '../newcode/lines';
import { notAiIssue } from '../review/rules';
import {
  duplicationByFile,
  fileCoverageCounts,
  newLineRanges,
  type IssueCountRow,
  type VisibleIssueCounts,
} from './compute';

/**
 * gates.md §2: visible issues are open, not a duplicate, and of kind `issue`; those of the AI
 * review do not count (a review run owns them, and they never fail a gate). Counted by severity,
 * quality and new code, and (6M §7) the visible issues of rule `license:forbidden` on their own.
 */
export async function visibleIssueCounts(
  tx: Executor,
  branchId: string,
): Promise<VisibleIssueCounts> {
  const visible = and(
    eq(issues.branchId, branchId),
    eq(issues.status, 'open'),
    isNull(issues.duplicateOfIssueId),
    eq(issues.kind, 'issue'),
    notAiIssue(issues.ruleId),
  );
  const rows = await tx
    .select({
      severity: issues.severity,
      quality: issues.quality,
      inNewCode: issues.inNewCode,
      count: sql<number>`count(*)::int`,
    })
    .from(issues)
    .where(visible)
    .groupBy(issues.severity, issues.quality, issues.inNewCode);
  const [forbidden] = await tx
    .select({
      overall: sql<number>`count(*)::int`,
      new: sql<number>`count(*) FILTER (WHERE ${issues.inNewCode})::int`,
    })
    .from(issues)
    .where(
      and(
        visible,
        sql`${issues.ruleId} = (SELECT id FROM rules WHERE key = ${FORBIDDEN_LICENSE_RULE_KEY})`,
      ),
    );
  return {
    rows: rows.map((r): IssueCountRow => ({
      severity: r.severity as Severity,
      quality: r.quality as Quality,
      inNewCode: r.inNewCode,
      count: r.count,
    })),
    forbiddenLicenses: { overall: forbidden?.overall ?? 0, new: forbidden?.new ?? 0 },
  };
}

/** The rule of 6M's forbidden licence findings (licenses/stage.ts `FORBIDDEN_RULE_KEY`). */
const FORBIDDEN_LICENSE_RULE_KEY = 'license:forbidden';

/** 6M §7: how many entries the branch's inventory snapshot holds, and how many have no licence. */
export async function dependencyLicenseCounts(
  tx: Executor,
  branchId: string,
): Promise<{ total: number; unknown: number }> {
  const d = branchDependencies;
  const [row] = await tx
    .select({
      total: sql<number>`count(*)::int`,
      unknown: sql<number>`count(*) FILTER (WHERE cardinality(${d.licenses}) = 0)::int`,
    })
    .from(d)
    .where(eq(d.branchId, branchId));
  return { total: row?.total ?? 0, unknown: row?.unknown ?? 0 };
}

/**
 * `accepted_issues` (wont_fix) and `false_positive_issues`: kind `issue`, duplicates excluded
 * (ruling M1), and so are those of the AI review.
 */
export async function resolvedIssueCounts(
  tx: Executor,
  branchId: string,
): Promise<{ accepted: number; falsePositives: number }> {
  const rows = await tx
    .select({ status: issues.status, count: sql<number>`count(*)::int` })
    .from(issues)
    .where(
      and(
        eq(issues.branchId, branchId),
        inArray(issues.status, ['wont_fix', 'false_positive']),
        isNull(issues.duplicateOfIssueId),
        eq(issues.kind, 'issue'),
        notAiIssue(issues.ruleId),
      ),
    )
    .groupBy(issues.status);
  const count = (status: string) => rows.find((r) => r.status === status)?.count ?? 0;
  return { accepted: count('wont_fix'), falsePositives: count('false_positive') };
}

/**
 * One `measures` row per catalog metric and scope (data-model.md §4.3): `metric_key` is the base
 * key and `scope` says overall or new, so `new_coverage` is stored as (`coverage`, `new`).
 */
export async function writeMeasures(
  tx: Executor,
  analysisId: string,
  values: MeasureValues,
): Promise<void> {
  const rows = allMetricKeys().map((key) => {
    const isNew = key.startsWith('new_');
    return {
      metric_key: isNew ? key.slice(4) : key,
      scope: isNew ? 'new' : 'overall',
      value: values[key] ?? null,
    };
  });
  for (const chunk of jsonChunks(rows)) {
    await tx.execute(sql`
      INSERT INTO measures (analysis_id, metric_key, scope, value)
      SELECT ${analysisId}, r.metric_key, r.scope, r.value
      FROM jsonb_to_recordset(${chunk}::jsonb)
        AS r(metric_key text, scope text, value double precision)`);
  }
}

/** A branch_files.duplications entry: one block of this file and (some of) the blocks it duplicates. */
export interface FileDuplication {
  startLine: number;
  endLine: number;
  /** At most {@link MAX_DUPLICATION_OTHERS} of the other blocks of its group. */
  others: { path: string; startLine: number; endLine: number }[];
  /** How many other blocks the group has (`others.length` when none were cut). */
  othersTotal: number;
}

/**
 * Bounds on the stored duplication detail (`branch_files.duplications`). A report may hold 100 000
 * groups of up to 1 000 blocks (report-format.md §8), so listing every partner of every block is
 * quadratic, and even a per-block cap multiplies the input: a few MB of report became a 400 MB
 * jsonb. Line and block counts (`metrics`, `measures`) always use every block; only the listed
 * detail is cut, and the cut is recorded (`othersTotal`, `metrics.duplicationEntries`).
 */
export const MAX_DUPLICATION_OTHERS = 10;
/** Entries stored per file, and a byte budget per file row. */
export const MAX_FILE_DUPLICATIONS = 1_000;
export const MAX_FILE_DUPLICATION_BYTES = 1024 * 1024;
/** Entries and bytes stored per analysis, over all files. */
export const MAX_ANALYSIS_DUPLICATIONS = 50_000;
export const MAX_ANALYSIS_DUPLICATION_BYTES = 32 * 1024 * 1024;

/** Rough JSON size of an entry: fixed keys and numbers, plus each listed partner's encoded path. */
const ENTRY_BYTES = 64;
const PARTNER_BYTES = 48;

interface DuplicationIndex {
  /** Per file: `[group, block]` index pairs (flattened) of the entries that will be stored. */
  kept: Map<string, number[]>;
  /** Per file: every block of the report on that file (stored or not). */
  totals: Map<string, number>;
}

/**
 * Picks which duplication entries are stored, within the bounds above, keeping only index pairs
 * (never copies of blocks): memory stays proportional to what is stored, not to the report.
 */
function indexDuplications(report: Report): DuplicationIndex {
  const files = new Set(report.files.map((f) => f.path));
  const kept = new Map<string, number[]>();
  const totals = new Map<string, number>();
  const fileBytes = new Map<string, number>();
  // A path's size as written: JSON-escaped (a control character becomes six bytes) and UTF-8
  // encoded (up to four bytes per character), not its UTF-16 length. Paths repeat across
  // blocks, so each is measured once.
  const pathSizes = new Map<string, number>();
  const pathBytes = (path: string): number => {
    let size = pathSizes.get(path);
    if (size === undefined) {
      size = Buffer.byteLength(JSON.stringify(path), 'utf8');
      pathSizes.set(path, size);
    }
    return size;
  };
  let entries = 0;
  let bytes = 0;
  report.duplications.forEach((group, g) => {
    group.blocks.forEach((block, b) => {
      if (!files.has(block.path)) return;
      totals.set(block.path, (totals.get(block.path) ?? 0) + 1);
      if (entries >= MAX_ANALYSIS_DUPLICATIONS) return;
      const list = kept.get(block.path) ?? [];
      if (list.length / 2 >= MAX_FILE_DUPLICATIONS) return;
      let cost = ENTRY_BYTES;
      for (let i = 0, n = 0; i < group.blocks.length && n < MAX_DUPLICATION_OTHERS; i++) {
        const other = group.blocks[i];
        if (i === b || !other) continue;
        cost += PARTNER_BYTES + pathBytes(other.path);
        n++;
      }
      const used = fileBytes.get(block.path) ?? 0;
      if (used + cost > MAX_FILE_DUPLICATION_BYTES || bytes + cost > MAX_ANALYSIS_DUPLICATION_BYTES)
        return;
      list.push(g, b);
      kept.set(block.path, list);
      fileBytes.set(block.path, used + cost);
      entries++;
      bytes += cost;
    });
  });
  return { kept, totals };
}

function fileDuplications(report: Report, pairs: readonly number[]): FileDuplication[] {
  const out: FileDuplication[] = [];
  for (let p = 0; p + 1 < pairs.length; p += 2) {
    const g = pairs[p] as number;
    const b = pairs[p + 1] as number;
    const blocks = report.duplications[g]?.blocks ?? [];
    const block = blocks[b];
    if (!block) continue;
    const others: FileDuplication['others'] = [];
    for (let i = 0; i < blocks.length && others.length < MAX_DUPLICATION_OTHERS; i++) {
      const other = blocks[i];
      if (i !== b && other) {
        others.push({ path: other.path, startLine: other.startLine, endLine: other.endLine });
      }
    }
    out.push({
      startLine: block.startLine,
      endLine: block.endLine,
      others,
      othersTotal: blocks.length - 1,
    });
  }
  return out;
}

/**
 * data-model.md §4.3: `branch_files` is a snapshot of the latest analysis only, replaced in the
 * ingestion transaction. `metrics` holds the report's per-file metrics plus the counts the file
 * tree aggregates in SQL: `lines`, `newLines` (only when new code is available), coverage counts
 * (only when the file was covered), `duplicatedLines`/`duplicatedBlocks`, and
 * `duplicationEntries` (every block on the file, of which `duplications` lists a bounded part).
 * Rows are built lazily, one chunk at a time.
 */
export async function replaceBranchFiles(
  tx: Executor,
  branchId: string,
  analysisId: string,
  report: Report,
  classifier: NewCodeClassifier,
): Promise<void> {
  await tx.delete(branchFiles).where(eq(branchFiles.branchId, branchId));
  const duplicated = duplicationByFile(report);
  const { kept, totals } = indexDuplications(report);
  function* rows() {
    for (const f of report.files) {
      const metrics: Record<string, number> = { lines: f.lines, ...(f.metrics ?? {}) };
      if (classifier.available) {
        metrics.newLines = newLineRanges(f, classifier).reduce((n, [a, b]) => n + b - a + 1, 0);
      }
      if (f.coverage) {
        const c = fileCoverageCounts(f.coverage, f.lines);
        metrics.linesToCover = c.linesToCover;
        metrics.uncoveredLines = c.uncoveredLines;
        metrics.conditionsToCover = c.conditionsToCover;
        metrics.uncoveredConditions = c.uncoveredConditions;
      }
      const dup = duplicated.get(f.path);
      metrics.duplicatedLines = dup?.lines ?? 0;
      metrics.duplicatedBlocks = dup?.blocks.length ?? 0;
      metrics.duplicationEntries = totals.get(f.path) ?? 0;
      yield {
        path: f.path,
        language: f.language,
        kind: f.kind,
        sha256: f.sha256,
        metrics,
        coverage: f.coverage ?? null,
        new_lines: classifier.available ? (f.newLines ?? null) : null,
        duplications: fileDuplications(report, kept.get(f.path) ?? []),
      };
    }
  }
  for (const chunk of jsonChunks(rows())) {
    await tx.execute(sql`
      INSERT INTO branch_files (branch_id, path, language, kind, sha256, metrics, coverage,
        new_lines, duplications, analysis_id)
      SELECT ${branchId}, r.path, r.language, r.kind, r.sha256, r.metrics, r.coverage,
        r.new_lines, r.duplications, ${analysisId}
      FROM jsonb_to_recordset(${chunk}::jsonb) AS r(path text, language text, kind text,
        sha256 text, metrics jsonb, coverage jsonb, new_lines jsonb, duplications jsonb)`);
  }
}

/** Rows per INSERT of {@link replaceBranchDependencies}: a 50 000-entry inventory is 50 statements. */
const DEPENDENCY_BATCH = 1_000;

/** At most this many licences per stored entry (the report's own bound per entry). */
const MAX_DEPENDENCY_LICENSES = 16;

/**
 * An inventory entry of a version: a report's, or an uploaded SBOM's, whose OS packages name the
 * source package they were built from, their arch and an RPM's modularity label (0.16).
 */
export type VersionDependencyEntry = DependencyEntry & {
  sourceName?: string;
  sourceVersion?: string;
  arch?: string;
  modularityLabel?: string;
};

/** One stored inventory row before it gets its branch or version and its analysis. */
export interface DependencyRowInput {
  path: string;
  ecosystem: string;
  name: string;
  version: string;
  licenses: string[];
  direct: boolean | null;
  line: number | null;
  /** The source package; null unless an SBOM named one. Stored for versions only. */
  sourceName: string | null;
  sourceVersion: string | null;
  /**
   * An OS package's arch and an RPM's modularity label; null unless an SBOM named them. Stored for
   * versions only.
   */
  arch: string | null;
  modularityLabel: string | null;
}

/**
 * The rows of an inventory, one per key (path, ecosystem, name, version) as the table's primary
 * key sees it: after the NUL stripping that {@link jsonChunks} applies. The Qualor CLI never sends
 * a duplicate (spec §2), but nothing in the report schema forbids one, and a primary-key violation
 * would fail the whole ingestion. Duplicates are merged: the sorted union of their licences (at
 * most {@link MAX_DEPENDENCY_LICENSES}), `direct` true if any says so, else false if any says
 * so, the first known line, the first known source package, the first known arch and the first
 * known modularity label. An entry without a duplicate is kept as given.
 */
export function mergeDependencyEntries(
  entries: readonly VersionDependencyEntry[],
): DependencyRowInput[] {
  const rows = new Map<string, DependencyRowInput>();
  for (const e of entries) {
    const row = {
      path: withoutNul(e.path),
      ecosystem: withoutNul(e.ecosystem),
      name: withoutNul(e.name),
      version: withoutNul(e.version),
      licenses: e.licenses.map(withoutNul),
      direct: e.direct ?? null,
      line: e.line ?? null,
      sourceName: e.sourceName ?? null,
      sourceVersion: e.sourceVersion ?? null,
      arch: e.arch ?? null,
      modularityLabel: e.modularityLabel ?? null,
    };
    const key = JSON.stringify([row.path, row.ecosystem, row.name, row.version]);
    const seen = rows.get(key);
    if (seen === undefined) {
      rows.set(key, row);
      continue;
    }
    seen.licenses = [...new Set([...seen.licenses, ...row.licenses])]
      .sort(compareCodeUnits)
      .slice(0, MAX_DEPENDENCY_LICENSES);
    if (row.direct === true) seen.direct = true;
    else if (row.direct === false && seen.direct === null) seen.direct = false;
    seen.line ??= row.line;
    if (seen.sourceName === null) {
      seen.sourceName = row.sourceName;
      seen.sourceVersion = row.sourceVersion;
    }
    seen.arch ??= row.arch;
    seen.modularityLabel ??= row.modularityLabel;
  }
  return [...rows.values()];
}

/**
 * Inserts an inventory's merged rows into `branch_dependencies` or `version_dependencies` (the
 * two tables share their columns; the owner key differs, and only a version stores the source
 * package, the arch and the modularity label), in {@link DEPENDENCY_BATCH} chunks. `analysisId`
 * is null for an uploaded SBOM.
 */
export async function insertDependencyRows(
  tx: Executor,
  table: 'branch_dependencies' | 'version_dependencies',
  ownerId: string,
  analysisId: string | null,
  entries: readonly VersionDependencyEntry[],
): Promise<void> {
  const versions = table === 'version_dependencies';
  const owner = sql.identifier(versions ? 'version_id' : 'branch_id');
  const source = versions
    ? {
        columns: sql`, source_name, source_version, arch, modularity_label`,
        values: sql`, r."sourceName", r."sourceVersion", r.arch, r."modularityLabel"`,
        record: sql`, "sourceName" text, "sourceVersion" text, arch text, "modularityLabel" text`,
      }
    : { columns: sql``, values: sql``, record: sql`` };
  const rows = mergeDependencyEntries(entries);
  for (const chunk of jsonChunks(rows, { maxRows: DEPENDENCY_BATCH })) {
    await tx.execute(sql`
      INSERT INTO ${sql.identifier(table)} (${owner}, path, ecosystem, name, version, licenses,
        direct, line, analysis_id${source.columns})
      SELECT ${ownerId}, r.path, r.ecosystem, r.name, r.version, r.licenses, r.direct, r.line,
        ${analysisId}${source.values}
      FROM jsonb_to_recordset(${chunk}::jsonb) AS r(path text, ecosystem text, name text,
        version text, licenses text[], direct boolean, line integer${source.record})`);
  }
}

/**
 * 6M §4: `branch_dependencies` is the dependency inventory of the branch's latest analysis that
 * carried one, replaced in the ingestion transaction. The entries are stored as the report gives
 * them (the scanner already normalised the licences), except that duplicates are merged
 * ({@link mergeDependencyEntries}); `path` need not be one of the report's files.
 */
export async function replaceBranchDependencies(
  tx: Executor,
  branchId: string,
  analysisId: string,
  entries: readonly DependencyEntry[],
): Promise<void> {
  await tx.delete(branchDependencies).where(eq(branchDependencies.branchId, branchId));
  await insertDependencyRows(tx, 'branch_dependencies', branchId, analysisId, entries);
}
