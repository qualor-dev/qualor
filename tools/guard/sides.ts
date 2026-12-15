import path from 'node:path';
import type { Language, QualorConfig } from '@qualor/shared';
import { readsEslintrc } from '../../cli/src/analyzers/eslint';
import { builtinAnalyzers } from '../../cli/src/analyzers/registry';
import { detectLanguage } from '../../cli/src/discovery/languages';
import type { Git } from '../../cli/src/git/git';
import { gitText } from '../../cli/src/git/git';
import { parseLsTreeLong, readObjects } from '../../cli/src/git/objects';
import {
  analyzerConfigFiles,
  CONFIG_FILE_ANALYZERS,
  configurationPaths,
  configurationRead,
  eslintAskedFor,
  GUARD_REPORTS_CONFIG_EDITS,
  type AnalyzerId,
  type ConfigurationRead,
} from '../../cli/src/guard/analysis-config';
import { guardConfigs, inScopeUnder } from '../../cli/src/guard/config';
import {
  readGuardChanges,
  readTextsAt,
  regularFilesAt,
  removalHunks,
} from '../../cli/src/guard/git';
import type { GuardSides } from '../../cli/src/guard/pass';
import { isUnreadable, textOrNull, textsOf, type FileText } from '../../cli/src/guard/types';

/** One change: a commit and the parent it is compared with. */
export interface CommitPair {
  base: string;
  head: string;
}

/** Where a replay reads the configuration of each commit (the scan's default). */
const CONFIG_PATH = 'qualor.yml';
const GITIGNORE = /(?:^|\/)\.gitignore$/;
/** The scan's `binaryAt` looks at this many leading bytes. */
const BINARY_SNIFF_BYTES = 8000;

/** The configuration file at `rev`, as the scan reads its merge base's. */
async function configTextAt(git: Git, rev: string): Promise<FileText | undefined> {
  return (await readTextsAt(git, rev, [CONFIG_PATH])).get(CONFIG_PATH);
}

/**
 * The files the scan hands Gitleaks (`gitleaksRepoFiles`), chosen from the head: the configured
 * `configFile`, else none when the CI env names a config, else the root `.gitleaks.toml`; plus
 * the root `.gitleaksignore`. A replay does not count the files a gitleaks config extends (an
 * approximation in the spirit of R3).
 */
function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--;
  return end === value.length ? value : value.slice(0, end);
}

function gitleaksFilesAt(
  config: QualorConfig,
  env: NodeJS.ProcessEnv,
  atHead: ReadonlySet<string>,
): string[] {
  const own = config.analyzers.gitleaks.configFile;
  const found: string[] = [];
  if (own !== null) {
    const normal = stripTrailingSlashes(path.posix.normalize(own.replaceAll('\\', '/')));
    const inside =
      !normal.startsWith('/') &&
      !/^[A-Za-z]:/.test(normal) &&
      normal !== '' &&
      normal !== '.' &&
      normal !== '..' &&
      !normal.startsWith('../');
    if (inside) found.push(normal);
  } else if (!env['GITLEAKS_CONFIG'] && !env['GITLEAKS_CONFIG_TOML']) {
    found.push('.gitleaks.toml');
  }
  found.push('.gitleaksignore');
  return found.filter((p) => atHead.has(p));
}

/** R3: the analyzers that count as having run at the head, and those skipped for their configuration. */
export interface HeadEngines {
  ran: Set<string>;
  /** Skipped for their own configuration, as `SarifCapture.skippedForConfiguration`. */
  skippedForConfiguration: Set<string>;
}

/**
 * The analyzers whose `enabled` is not `false` and that, under `auto`, have a file of one of their
 * languages among `headFiles` (the rule of `notApplicableCapture` in `cli/src/analyzers/runner.ts`).
 */
function analyzersRunningOn(config: QualorConfig, headFiles: readonly string[]): Set<string> {
  const languages = new Set<Language>();
  for (const file of headFiles) {
    const { language } = detectLanguage(file, config.languages);
    if (language !== 'other') languages.add(language);
  }
  const ran = new Set<string>();
  for (const analyzer of builtinAnalyzers()) {
    const { enabled } = config.analyzers[analyzer.id];
    if (enabled === false) continue;
    if (
      enabled === 'auto' &&
      analyzer.languages.length > 0 &&
      !analyzer.languages.some((l) => languages.has(l))
    ) {
      continue;
    }
    ran.add(analyzer.id);
  }
  return ran;
}

/**
 * What the preparation of an analyzer under `auto` makes of what it reads at the head: it runs, it
 * is skipped for its configuration, or it does not run (Ruling V36: an ESLint the head's
 * `package.json` does not ask for).
 */
function preparationOf(
  id: AnalyzerId,
  reading: ConfigurationRead,
  eslint: { major: number | null } | null,
  env: NodeJS.ProcessEnv,
): 'runs' | 'skipped' | 'not_run' {
  if (reading.kind === 'none' || reading.kind === 'refused') return 'skipped';
  if (id === 'eslint' && eslint === null) return 'not_run';
  if (reading.kind === 'legacy' && !readsEslintrc(eslint?.major ?? null, env)) return 'skipped';
  return 'runs';
}

/**
 * R3: which analyzers ran at the head. An analyzer runs when its `enabled` is not `false` and,
 * under `auto`, the head has a file of one of its languages (the rule of `notApplicableCapture` in
 * `cli/src/analyzers/runner.ts`) and a configuration it reads.
 * - Ruling PF43: its preparation skips an analyzer whose `configFile` is missing, ESLint without a
 *   configuration and SwiftLint with one it refuses. ESLint reads a legacy configuration unless the
 *   head's `package.json` asks for ESLint 9 or later (`ESLINT_USE_FLAT_CONFIG=false` keeps it for 9).
 * - Ruling V36: ESLint runs only as the project's own, so an ESLint the head's `package.json` does
 *   not ask for does not run. Its preparation still skips it without a configuration: it looks for
 *   one first.
 * - Ruling V40: these are the skips the configuration causes. A replay takes every analyzer as
 *   installed, in a version Qualor runs, and clang-tidy's compile database as built.
 *
 * Under `enabled: true`, a skip is a failure, which counts as having run.
 */
export async function enginesAt(
  config: QualorConfig,
  headFiles: readonly string[],
  read: (paths: readonly string[]) => Promise<ReadonlyMap<string, FileText>>,
  env: NodeJS.ProcessEnv,
): Promise<HeadEngines> {
  const ran = analyzersRunningOn(config, headFiles);
  const skippedForConfiguration = new Set<string>();
  const judged = CONFIG_FILE_ANALYZERS.filter(
    (id) => ran.has(id) && config.analyzers[id].enabled === 'auto',
  );
  if (judged.length === 0) return { ran, skippedForConfiguration };
  const texts = await read(configurationPaths(config));
  const text = (p: string) => texts.get(p);
  const eslint = eslintAskedFor(text('package.json'));
  for (const id of judged) {
    const reading = configurationRead(id, config, text);
    if (reading === null) continue;
    const preparation = preparationOf(id, reading, eslint, env);
    if (preparation !== 'runs') ran.delete(id);
    if (preparation === 'skipped') skippedForConfiguration.add(id);
  }
  return { ran, skippedForConfiguration };
}

/**
 * The sides of `pair.head` against `pair.base`, both read from git objects: the construction of a
 * scan's `scanSides` with the head read from the head commit instead of the working tree. Only
 * `diff`, `ls-tree` and `cat-file` run (through TC-1's readers), so no checkout is touched.
 */
export async function sidesAtCommits(
  git: Git,
  pair: CommitPair,
  o: { env: NodeJS.ProcessEnv; reportEdits?: boolean },
): Promise<GuardSides> {
  const { base, head } = pair;
  const [baseText, headText, baseList, headEntries] = await Promise.all([
    configTextAt(git, base),
    configTextAt(git, head),
    regularFilesAt(git, base),
    gitText(git, ['ls-tree', '-r', '-z', '--long', head]).then(parseLsTreeLong),
  ]);
  const baseFiles = new Set(baseList);
  const headRegular = headEntries.filter(
    (e) => e.type === 'blob' && (e.mode === '100644' || e.mode === '100755'),
  );
  const headAll = new Set(headRegular.map((e) => e.path));

  const { configs } = guardConfigs({
    baseText: textOrNull(baseText),
    headText: textOrNull(headText),
    baseReadable: !isUnreadable(baseText),
    env: o.env,
  });

  // R3: the head's regular files in scope under the head configuration; no .gitignore, no binary check.
  const headFiles = new Set([...headAll].filter((p) => inScopeUnder(configs.head.config, p)));

  // `headTracked` also reads the head blobs of the tracked files outside `headFiles`, in one
  // `cat-file --batch`, and keeps whether a NUL is among their first bytes. `isBinaryAtHead` stays
  // synchronous (it is part of GuardSides): `filesLeavingScan` asks it only for head-tracked files
  // outside `headFiles`, after `guardFindings` has awaited `headTracked()`. A path never read
  // answers false.
  const binaryAtHead = new Map<string, boolean>();
  let tracked: Promise<string[]> | undefined;
  const headTracked = () =>
    (tracked ??= (async () => {
      const outside = headRegular.filter((e) => !headFiles.has(e.path));
      await readObjects(
        git,
        outside.map((e) => e.oid),
        (i, content) => {
          const p = outside[i]?.path;
          if (p !== undefined) {
            binaryAtHead.set(p, content?.subarray(0, BINARY_SNIFF_BYTES).includes(0) ?? true);
          }
          return true;
        },
      );
      return [...headAll];
    })());

  const engines = await enginesAt(
    configs.head.config,
    [...headFiles],
    (paths) => readTextsAt(git, head, paths),
    o.env,
  );
  const ranEngines = engines.ran;
  return {
    changes: await readGuardChanges(git, base, head),
    configs,
    configPath: CONFIG_PATH,
    headFiles,
    ranEngines,
    skippedForConfiguration: engines.skippedForConfiguration,
    // Ruling V36: a replay cannot see a checkout's node_modules; package.json alone decides.
    dependenciesInstalled: true,
    env: o.env,
    texts: (side, paths) => readTextsAt(git, side === 'base' ? base : head, paths),
    hunks: (paths) => removalHunks(git, base, head, paths),
    headTracked,
    isBinaryAtHead: (p) => binaryAtHead.get(p) ?? false,
    gitignores: async () => ({
      base: textsOf(
        await readTextsAt(
          git,
          base,
          [...baseFiles].filter((p) => GITIGNORE.test(p)),
        ),
      ),
      head: textsOf(
        await readTextsAt(
          git,
          head,
          [...headAll].filter((p) => GITIGNORE.test(p)),
        ),
      ),
    }),
    analyzerFiles: analyzerConfigFiles({
      configs,
      ranEngines,
      existsAtBase: (p) => baseFiles.has(p),
      existsAtHead: (p) => headAll.has(p),
      gitleaksFiles: gitleaksFilesAt(configs.head.config, o.env, headAll),
    }),
    reportEdits: o.reportEdits ?? GUARD_REPORTS_CONFIG_EDITS,
  };
}
