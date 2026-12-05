import path from 'node:path';
import type { Language, QualorConfig } from '@qualor/shared';
import { builtinAnalyzers } from '../../cli/src/analyzers/registry';
import { detectLanguage } from '../../cli/src/discovery/languages';
import type { Git } from '../../cli/src/git/git';
import { gitText } from '../../cli/src/git/git';
import { parseLsTreeLong, readObjects } from '../../cli/src/git/objects';
import {
  analyzerConfigFiles,
  GUARD_REPORTS_CONFIG_EDITS,
} from '../../cli/src/guard/analysis-config';
import { guardConfigs, inScopeUnder } from '../../cli/src/guard/config';
import {
  readGuardChanges,
  readTextsAt,
  regularFilesAt,
  removalHunks,
} from '../../cli/src/guard/git';
import type { GuardSides } from '../../cli/src/guard/pass';
import { type TextSkip } from '../../cli/src/guard/types';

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

const isSkip = (value: string | TextSkip): value is TextSkip =>
  value === 'too_large' || value === 'binary' || value === 'not_utf8' || value === 'missing';

/** The text of a readable file, else null (the scan's `textOrNull` for a configuration file). */
async function configTextAt(git: Git, rev: string): Promise<string | null | 'unreadable'> {
  const read = (await readTextsAt(git, rev, [CONFIG_PATH])).get(CONFIG_PATH);
  if (read === undefined || read === 'missing') return null;
  return isSkip(read) ? 'unreadable' : read;
}

/**
 * The files the scan hands Gitleaks (`gitleaksRepoFiles`), chosen from the head: the configured
 * `configFile`, else none when the CI env names a config, else the root `.gitleaks.toml`; plus
 * the root `.gitleaksignore`. A replay does not count the files a gitleaks config extends (an
 * approximation in the spirit of R3).
 */
function gitleaksFilesAt(
  config: QualorConfig,
  env: NodeJS.ProcessEnv,
  atHead: ReadonlySet<string>,
): string[] {
  const own = config.analyzers.gitleaks.configFile;
  const found: string[] = [];
  if (own !== null) {
    const normal = path.posix.normalize(own.replaceAll('\\', '/')).replace(/\/+$/, '');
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

/**
 * R3: the analyzers that count as having run at the head. An analyzer runs when its `enabled` is
 * not `false` and, under `auto`, the head has a file of one of its languages (the rule of
 * `notApplicableCapture` in `cli/src/analyzers/runner.ts`).
 */
export function ranEnginesAt(config: QualorConfig, headFiles: readonly string[]): Set<string> {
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
    baseText: baseText === 'unreadable' ? null : baseText,
    headText: headText === 'unreadable' ? null : headText,
    baseReadable: baseText !== 'unreadable',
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
  const keepText = (map: Map<string, string | TextSkip>): Map<string, string> =>
    new Map([...map].filter((e): e is [string, string] => !isSkip(e[1])));

  const ranEngines = ranEnginesAt(configs.head.config, [...headFiles]);
  return {
    changes: await readGuardChanges(git, base, head),
    configs,
    configPath: CONFIG_PATH,
    headFiles,
    ranEngines,
    texts: (side, paths) => readTextsAt(git, side === 'base' ? base : head, paths),
    hunks: (paths) => removalHunks(git, base, head, paths),
    headTracked,
    isBinaryAtHead: (p) => binaryAtHead.get(p) ?? false,
    gitignores: async () => ({
      base: keepText(
        await readTextsAt(
          git,
          base,
          [...baseFiles].filter((p) => GITIGNORE.test(p)),
        ),
      ),
      head: keepText(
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
