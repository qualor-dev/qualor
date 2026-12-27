import path from 'node:path';
import { compareCodeUnits, type QualorConfig } from '@qualor/shared';
import type { NormalizedEngines } from '../analyzers/normalize';
import { globMatcher, isBinaryFile } from '../discovery/discover';
import { detectLanguage } from '../discovery/languages';
import { readSource } from '../discovery/source';
import type { Logger } from '../log';
import type { Warnings } from '../warnings';
import type { ReportedFile } from './analyze-files';

export interface SecretFilesOptions {
  root: string;
  config: QualorConfig;
  /** The committed hidden files: report path to path on disk, below `root`. */
  hidden: ReadonlyMap<string, string>;
  warnings: Warnings;
  log: Logger;
}

/**
 * The hidden files a secret was found in, for the report: it lists the file of every finding.
 * Hashed and counted, never measured, as no other analyzer reads them. The findings of a file that
 * cannot be listed are dropped.
 */
export function listSecretFiles(
  engines: NormalizedEngines,
  o: SecretFilesOptions,
): { files: ReportedFile[]; engines: NormalizedEngines } {
  const isTest = globMatcher(o.config.tests.include, true);
  const notTest = globMatcher(o.config.tests.exclude, true);
  const found = new Set(
    engines.findings.flatMap((f) =>
      f.location !== null && o.hidden.has(f.location.path) ? [f.location.path] : [],
    ),
  );
  const files: ReportedFile[] = [];
  const dropped = new Set<string>();
  for (const repoPath of [...found].sort(compareCodeUnits)) {
    const absPath = path.join(o.root, o.hidden.get(repoPath) ?? repoPath);
    const source = readText(absPath, o);
    if (source === null) {
      dropped.add(repoPath);
      continue;
    }
    const { language } = detectLanguage(repoPath, o.config.languages);
    const kind = isTest(repoPath) && !notTest(repoPath) ? 'test' : 'main';
    files.push({ file: { path: repoPath, language, kind }, ...source });
  }
  if (dropped.size === 0) return { files, engines };
  const findings = engines.findings.filter(
    (f) => f.location === null || !dropped.has(f.location.path),
  );
  return { files, engines: { ...engines, findings } };
}

/** A file's hash and line count; null, with a warning, for one that is binary or unreadable. */
function readText(
  absPath: string,
  { warnings, log }: SecretFilesOptions,
): { sha256: string; lines: number } | null {
  try {
    if (isBinaryFile(absPath)) {
      warnings.add(
        'FINDING_OUT_OF_SCOPE',
        'finding on a file outside the analysis scope was dropped',
      );
      return null;
    }
    const { sha256, lines } = readSource(absPath);
    return { sha256, lines };
  } catch (err) {
    warnings.add('FILE_UNREADABLE', 'a file could not be read and was left out of the report');
    log.debug(`cannot read ${absPath}: ${String(err)}`);
    return null;
  }
}
