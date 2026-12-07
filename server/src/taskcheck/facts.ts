import { and, eq, inArray, isNotNull } from 'drizzle-orm';
import type { Executor } from '../db/client';
import { branchFiles } from '../db/schema';
import type { FileCoverage } from './verify';

/** What the check's analysis scanned of one file. */
export interface FileFacts {
  kind: 'main' | 'test';
  /** The scanned raw bytes. */
  sha256: string;
  coverage: FileCoverage | null;
}

/** The rows of `branch_files` that the given analysis wrote, for the paths asked. */
export async function branchFileFacts(
  db: Executor,
  branchId: string,
  analysisId: string,
  paths: readonly string[],
): Promise<Map<string, FileFacts>> {
  if (paths.length === 0) return new Map();
  const rows = await db
    .select({
      path: branchFiles.path,
      kind: branchFiles.kind,
      sha256: branchFiles.sha256,
      coverage: branchFiles.coverage,
    })
    .from(branchFiles)
    .where(
      and(
        eq(branchFiles.branchId, branchId),
        eq(branchFiles.analysisId, analysisId),
        inArray(branchFiles.path, [...paths]),
      ),
    );
  return new Map(
    rows.map((row) => [
      row.path,
      {
        kind: row.kind,
        sha256: row.sha256,
        coverage: (row.coverage ?? null) as FileCoverage | null,
      },
    ]),
  );
}

/** Whether the analysis wrote coverage for any file of the branch. */
export async function analysisHasCoverage(
  db: Executor,
  branchId: string,
  analysisId: string,
): Promise<boolean> {
  const rows = await db
    .select({ path: branchFiles.path })
    .from(branchFiles)
    .where(
      and(
        eq(branchFiles.branchId, branchId),
        eq(branchFiles.analysisId, analysisId),
        isNotNull(branchFiles.coverage),
      ),
    )
    .limit(1);
  return rows.length > 0;
}
