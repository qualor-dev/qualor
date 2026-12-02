import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  QUALOR_KIND_PROPERTY,
  QUALOR_QUALITY_PROPERTY,
  QUALOR_SEVERITY_PROPERTY,
  qualorRuleHelpUri,
  qualorRuleId,
  type Language,
  type QualorAstGrepRule,
  type SarifLog,
  type SarifResult,
  type SarifRule,
} from '@qualor/shared';
import { grammarExtensions } from '../discovery/languages';
import type { GrammarId } from '../parse/grammars';
import { deadProxyEnv } from './offline';
import type { QualorPack, QualorQuality } from './qualor';
import { shown, TransformFailure } from './reason';
import { excludeGlobs, isObject } from './semgrep';
import type { AnalyzerContext, AnalyzerPart } from './types';

// Qualor's code quality rules (plan 0.18-7): the pack's ast-grep rules, run as a part of the
// `qualor` engine next to its OpenGrep security rules, or alone (`part: 'quality'`).

export const AST_GREP_NOT_INSTALLED =
  "ast-grep is not installed, so Qualor's code quality rules did not run";
/** The reason's note when the security rules ran and the quality rules did not finish. */
export const MAIN_KEPT_NOTE = "Qualor's security rules' findings are included";
/** The reason's note when the quality rules ran and the security rules did not finish. */
export const PART_KEPT_NOTE = "Qualor's code quality rules' findings are included";

/** The skip of `part: 'quality'` when no quality rule applies. */
export const NO_QUALITY_RULES = 'no code quality rules for these languages';

/** The ast-grep command (an analyzer part's run). */
export type AstGrepCommand = Extract<AnalyzerPart['run'], { command: string }>;

/**
 * The Qualor languages each ast-grep language of the pack's rules analyses, and discovery's grammars
 * of their files (whose extensions it gets). qualor-rules writes every JavaScript and TypeScript
 * rule in ast-grep's tsx grammar, which parses JavaScript, JSX and TypeScript: a tsx rule runs on
 * every JS and TS file. `javascript` and `typescript` rules never apply (no pack has them), so no
 * extension has two ast-grep languages.
 */
const RULE_LANGUAGES: ReadonlyMap<
  string,
  { languages: readonly Language[]; grammars: readonly GrammarId[] }
> = new Map<string, { languages: readonly Language[]; grammars: readonly GrammarId[] }>([
  ['csharp', { languages: ['csharp'], grammars: ['csharp'] }],
  ['java', { languages: ['java'], grammars: ['java'] }],
  ['python', { languages: ['python'], grammars: ['python'] }],
  ['go', { languages: ['go'], grammars: ['go'] }],
  [
    'tsx',
    { languages: ['javascript', 'typescript'], grammars: ['javascript', 'typescript', 'tsx'] },
  ],
]);

/** The Qualor languages a quality rule analyses (none for an ast-grep language of no map entry). */
function ruleLanguages(rule: QualorAstGrepRule): readonly Language[] {
  return RULE_LANGUAGES.get(rule.languages[0])?.languages ?? [];
}

/** The quality rules whose ast-grep language analyses one of `languages` (csharp→csharp, java→java, python→python, go→go, tsx→javascript and typescript; any other never applies). */
export function applicableQualityRules(
  rules: readonly QualorAstGrepRule[],
  languages: ReadonlySet<Language>,
): QualorAstGrepRule[] {
  return rules.filter((r) => ruleLanguages(r).some((l) => languages.has(l)));
}

/** A position of ast-grep's output: 0-based line, and column in code points (0.51.3). */
interface Position {
  line: number;
  column: number;
}

/** What a scan's JSON line holds that the conversion reads. */
interface AstGrepMatch {
  ruleId: string;
  file: string;
  message: string;
  /** The source lines of the match, start to end, joined with `\n`. */
  lines: string;
  start: Position;
  end: Position;
}

const natural = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;

function position(v: unknown): Position | null {
  if (!isObject(v)) return null;
  const { line, column } = v;
  return natural(line) && natural(column) ? { line, column } : null;
}

/** Line `n` of the stream as a match; throws when it is not a JSON object with a match's fields. */
function parseMatch(text: string, n: number): AstGrepMatch {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    // The parser's message quotes the line: tool output stays out of the error.
    throw new Error(`ast-grep output line ${n} is not JSON`);
  }
  if (!isObject(value)) throw new Error(`ast-grep output line ${n} is not a JSON object`);
  const range = isObject(value['range']) ? value['range'] : {};
  const start = position(range['start']);
  const end = position(range['end']);
  const { ruleId, file, message, lines } = value;
  if (
    typeof ruleId !== 'string' ||
    typeof file !== 'string' ||
    typeof message !== 'string' ||
    typeof lines !== 'string' ||
    start === null ||
    end === null
  ) {
    throw new Error(`ast-grep output line ${n} is not a match`);
  }
  return { ruleId, file, message, lines, start, end };
}

/**
 * The UTF-16 offset of code point `column` of 0-based line `n` of the file, whose text is `line`
 * (ast-grep counts code points). A UTF-8 BOM, which ast-grep counts as the first column of line 0,
 * is left out: the lines the normaliser reads, and an editor shows, have none.
 */
function utf16Column(line: string, column: number, n: number): number {
  const bom = n === 0 && line.startsWith('\uFEFF');
  const text = bom ? line.slice(1) : line;
  const target = bom ? Math.max(0, column - 1) : column;
  let units = 0;
  let points = 0;
  for (const ch of text) {
    if (points === target) return units;
    units += ch.length;
    points += 1;
  }
  return units + (target - points);
}

/** A repository path as compared with the files of a run: case-insensitive on Windows. */
export function pathKey(rel: string): string {
  return process.platform === 'win32' ? rel.toLowerCase() : rel;
}

/** ast-grep's path of a match (relative to its cwd, `\`-separated below `.` on Windows) as the repository's. */
function repoPath(file: string, root: string): string {
  const rel = path.isAbsolute(file) ? path.relative(root, file) : file;
  const slashed = process.platform === 'win32' ? rel.replaceAll('\\', '/') : rel;
  return slashed.replace(/^(\.\/)+/, '');
}

const uriOf = (rel: string) => rel.split('/').map(encodeURIComponent).join('/');

/** One match as a SARIF result: 1-based lines, 1-based UTF-16 columns (the end one past it). */
function toResult(id: string, m: AstGrepMatch, root: string): SarifResult {
  const lines = m.lines.split('\n');
  const first = lines[0] ?? '';
  const last = lines[m.end.line - m.start.line] ?? '';
  return {
    ruleId: id,
    message: { text: m.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: uriOf(repoPath(m.file, root)) },
          region: {
            startLine: m.start.line + 1,
            startColumn: utf16Column(first, m.start.column, m.start.line) + 1,
            endLine: m.end.line + 1,
            endColumn: utf16Column(last, m.end.column, m.end.line) + 1,
          },
        },
      },
    ],
  };
}

/**
 * A matched rule's descriptor: its page, title, kind, severity and quality from the manifest, and
 * its CWE as tags, as the taint engine's rules carry theirs (without a `security` tag: the quality
 * is `qualorQuality`'s).
 */
function descriptor(rule: QualorAstGrepRule): SarifRule {
  const helpUri = qualorRuleHelpUri(rule.id);
  return {
    id: rule.id,
    name: rule.id,
    shortDescription: { text: rule.title },
    ...(helpUri !== null && { helpUri }),
    properties: {
      [QUALOR_KIND_PROPERTY]: rule.kind,
      [QUALOR_SEVERITY_PROPERTY]: rule.severity,
      [QUALOR_QUALITY_PROPERTY]: rule.quality,
      ...(rule.cwe.length > 0 && { tags: [...rule.cwe] }),
    },
  };
}

/** The order of a run's results: path, then position, then rule (ast-grep's threads interleave files). */
function resultKey(r: SarifResult): string {
  const l = r.locations?.[0]?.physicalLocation;
  const g = l?.region;
  const n = (v: number | undefined) => String(v ?? 0).padStart(10, '0');
  return [l?.artifactLocation?.uri ?? '', n(g?.startLine), n(g?.startColumn), r.ruleId].join('\0');
}

/** Code unit order, the same on every host (never the locale's). */
function byCodeUnits(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** ast-grep's `--json=stream` output as one SARIF run under Qualor ids; throws on a line that is not a JSON object. */
export function astGrepSarif(
  stdout: string,
  rules: readonly QualorAstGrepRule[],
  o: { root: string; version: string | null; packVersion: string },
): SarifLog {
  const byId = new Map(rules.map((r) => [r.id, r]));
  const matched = new Map<string, QualorAstGrepRule>();
  const results: SarifResult[] = [];
  stdout.split('\n').forEach((raw, i) => {
    const text = raw.trim();
    if (text === '') return;
    const m = parseMatch(text, i + 1);
    const id = qualorRuleId(m.ruleId);
    const rule = id === null ? undefined : byId.get(id);
    // Not the pack's: ast-grep's own diagnostics (`unused-suppression`, `no-suppress-all`).
    if (rule === undefined) return;
    matched.set(rule.id, rule);
    results.push(toResult(rule.id, m, o.root));
  });
  const keyed = results.map((r) => [resultKey(r), r] as const);
  keyed.sort(([a], [b]) => byCodeUnits(a, b));
  return {
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ast-grep',
            version: `${o.version ?? 'ast-grep'} + qualor-rules ${o.packVersion}`,
            rules: [...matched.values()].sort((a, b) => byCodeUnits(a.id, b.id)).map(descriptor),
          },
        },
        results: keyed.map(([, r]) => r),
      },
    ],
  };
}

/** The results of `sarif` on the files `targets` holds (keys as `pathKey`); the rest are dropped. */
function onTargets(sarif: SarifLog, targets: ReadonlySet<string>): SarifLog {
  return {
    ...sarif,
    runs: sarif.runs.map((run) => ({
      ...run,
      results: (run.results ?? []).filter((r) => {
        const uri = r.locations?.[0]?.physicalLocation?.artifactLocation?.uri;
        return uri !== undefined && targets.has(pathKey(decodeURIComponent(uri)));
      }),
    })),
  };
}

/**
 * The quality rules a scan of `languages` runs: the pack's verified rules that apply, or why they
 * cannot run; null when none apply (and for a pack without quality rules).
 */
export function qualityPlan(
  pack: QualorPack,
  languages: ReadonlySet<Language>,
): { quality: QualorQuality; rules: QualorAstGrepRule[] } | { problem: string } | null {
  const quality = pack.quality;
  if (quality === null) return null;
  if ('problem' in quality) {
    // The listed rules tell whether the problem concerns this scan, when the list is valid.
    const listed = pack.manifest.astGrepRules;
    const none = Array.isArray(listed) && applicableQualityRules(listed, languages).length === 0;
    return none ? null : { problem: quality.problem };
  }
  const rules = applicableQualityRules(quality.rules, languages);
  return rules.length === 0 ? null : { quality, rules };
}

/**
 * ast-grep's flags that make the files below `.` scanned whatever .gitignore, .ignore or hidden
 * names say (named files are scanned whatever they say).
 */
const NO_IGNORE = ['hidden', 'dot', 'exclude', 'global', 'parent', 'vcs'].flatMap((kind) => [
  '--no-ignore',
  kind,
]);

/** The version `ast-grep --version` prints, or null. */
async function probeVersion(ctx: AnalyzerContext, bin: string): Promise<string | null> {
  try {
    const r = await ctx.exec(bin, ['--version'], {
      timeoutMs: 10_000,
      reuse: true,
      cwd: ctx.workDir,
    });
    const m =
      r.exitCode === 0
        ? /^ast-grep (\d+\.\d+\.\d+[0-9A-Za-z.+-]{0,40})$/.exec(r.stdout.trim())
        : null;
    return m?.[1] ?? null;
  } catch {
    return null;
  }
}

/** `*<ext>` in any case (`.java` → `*.[jJ][aA][vV][aA]`), as discovery reads extensions. */
function anyCase(ext: string): string {
  const letters = [...ext].map((c) =>
    c.toLowerCase() === c.toUpperCase() ? c : `[${c.toLowerCase()}${c.toUpperCase()}]`,
  );
  return `*${letters.join('')}`;
}

/**
 * sgconfig.yml naming the pack's own `quality/<lang>` directories of `rules` by absolute path, and
 * for each of their ast-grep languages the extensions discovery gives its grammars, in any case:
 * ast-grep 0.51.3 knows only the lower-case ones and skips `V.JAVA` or `Store.CS` without a word,
 * and gives tsx only `.tsx` (here it gets every JavaScript and TypeScript extension).
 */
function sgconfig(packDir: string, rules: readonly QualorAstGrepRule[]): string {
  const dirs = [...new Set(rules.map((r) => r.path.split('/')[1] ?? ''))].sort(byCodeUnits);
  const languages = [...new Set(rules.map((r) => r.languages[0]))].sort(byCodeUnits);
  // A JSON string is a YAML double-quoted scalar: any path reads back as written.
  const quoted = (s: string) => JSON.stringify(s);
  const ruleDirs = dirs.map((d) => `  - ${quoted(path.join(packDir, 'quality', d))}\n`);
  const globs = languages.map((l) => {
    const grammars = RULE_LANGUAGES.get(l)?.grammars ?? [];
    const patterns = grammars.flatMap((g) => grammarExtensions(g)).map(anyCase);
    const entries = patterns.map((p) => `    - ${quoted(p)}\n`);
    return `  ${quoted(l)}:\n${entries.join('')}`;
  });
  return `ruleDirs:\n${ruleDirs.join('')}languageGlobs:\n${globs.join('')}`;
}

/**
 * `--globs` exclusions below `.`: what the scan never analyses (the globs OpenGrep is given),
 * each `**` + `/<dir>/**` also as the directory itself (a trailing `/` matches directories only),
 * so ast-grep does not walk it. Tracked files that `.gitignore` names are still read.
 */
function excludedGlobs(ctx: AnalyzerContext): string[] {
  return excludeGlobs(ctx.config, ctx.log, 'ast-grep').flatMap((g) => [
    '--globs',
    `!${g}`,
    ...(g.startsWith('**/') && g.endsWith('/**') ? ['--globs', `!${g.slice(0, -2)}`] : []),
  ]);
}

const utf8 = new TextDecoder('utf-8', { fatal: true });

/**
 * ast-grep 0.51.3 skips a file larger than this many bytes that also has more lines than
 * `AST_GREP_MAX_LINES` (`crates/cli/src/utils/mod.rs`, `file_too_large`).
 */
const AST_GREP_MAX_BYTES = 3_000_000;
const AST_GREP_MAX_LINES = 200_000;

/** The lines of `bytes` as Rust's `str::lines` counts them: one per `\n`, and a last one without it. */
function lineCount(bytes: Buffer): number {
  let n = 0;
  for (let at = bytes.indexOf(0x0a); at !== -1; at = bytes.indexOf(0x0a, at + 1)) n += 1;
  return bytes.length > 0 && bytes[bytes.length - 1] !== 0x0a ? n + 1 : n;
}

/**
 * How ast-grep 0.51.3 treats a named file. It reads it, or skips it as empty (which loses
 * nothing), or skips it without a word: not UTF-8 (a BOM is UTF-8), or too large. `unread`: the
 * CLI cannot read it either.
 */
function astGrepRead(absPath: string): 'read' | 'empty' | 'not-utf8' | 'too-large' | 'unread' {
  let bytes: Buffer;
  try {
    bytes = readFileSync(absPath);
  } catch {
    return 'unread';
  }
  if (bytes.length === 0) return 'empty';
  try {
    utf8.decode(bytes);
  } catch {
    return 'not-utf8';
  }
  const large = bytes.length > AST_GREP_MAX_BYTES && lineCount(bytes) > AST_GREP_MAX_LINES;
  return large ? 'too-large' : 'read';
}

/** `n` files, the first three of `rels` named. */
function counted(rels: readonly string[], one: string, many: string): string {
  const n = rels.length;
  const names = rels.slice(0, 3).map(shown).join(', ');
  return `${n} ${n === 1 ? one : many} (${names}${n > 3 ? ', …' : ''})`;
}

/**
 * The targets ast-grep reads, and how many of them are empty (it skips those, losing nothing).
 * One warn line names those that are not UTF-8, one those it does not read for their size or that
 * cannot be read (never a report warning).
 */
function readableTargets(
  ctx: AnalyzerContext,
  targets: readonly string[],
): { targets: string[]; empty: number } {
  const readable: string[] = [];
  const notUtf8: string[] = [];
  const unread: string[] = [];
  let empty = 0;
  for (const rel of targets) {
    const read = astGrepRead(path.join(ctx.root, ...rel.split('/')));
    if (read === 'not-utf8') notUtf8.push(rel);
    else if (read === 'too-large' || read === 'unread') unread.push(rel);
    else readable.push(rel);
    if (read === 'empty') empty += 1;
  }
  if (notUtf8.length > 0) {
    ctx.log.warn(
      `qualor: Qualor's code quality rules read UTF-8 only and skipped ${counted(notUtf8, 'file that is not UTF-8', 'files that are not UTF-8')}`,
    );
  }
  if (unread.length > 0) {
    ctx.log.warn(
      `qualor: Qualor's code quality rules skipped ${counted(unread, 'file that ast-grep does not read', 'files that ast-grep does not read')}`,
    );
  }
  return { targets: readable, empty };
}

/** The line `--inspect summary` ends its file counts with (`crates/cli/src/utils/inspect.rs`). */
const SUMMARY = /^sg: summary\|file: scannedFileCount=(\d{1,15}),skippedFileCount=(\d{1,15})\r?$/gm;

/**
 * Throws unless ast-grep read every named target that is not empty, by its stderr summary: a file
 * it skipped beyond the `empty` ones, or one it never found (it logs that and counts nothing),
 * fails the part. Without a summary, what it read is not known: a conversion failure.
 */
function checkRead(stderr: string | undefined, given: number, empty: number): void {
  // The last one: a path in an earlier line cannot forge it.
  const last = [...(stderr ?? '').matchAll(SUMMARY)].at(-1);
  if (last === undefined) throw new Error('ast-grep printed no summary of the files it read');
  const scanned = Number(last[1]);
  const skipped = Number(last[2]);
  const n = Math.max(0, skipped - empty) + Math.max(0, given - scanned);
  if (n > 0) throw new TransformFailure(`ast-grep skipped ${n} of the files it was given`);
}

/** The in-scope main files of the scan as the targets: repository path and language. */
export interface QualityFile {
  rel: string;
  language: Language;
}

/**
 * The ast-grep command of a plan with rules on the `files` whose language has one of them, or why
 * it cannot run here, or (`empty`) the SARIF of a run on no file when ast-grep reads none of them.
 * `fits` tells whether the targets fit one command line (it warns when not).
 */
export async function qualityCommand(
  ctx: AnalyzerContext,
  plan: Exclude<ReturnType<typeof qualityPlan>, null>,
  o: {
    pack: QualorPack;
    files: readonly QualityFile[];
    fits: (targets: readonly string[]) => boolean;
  },
): Promise<AstGrepCommand | { unavailable: string } | { empty: SarifLog }> {
  const bin = ctx.resolveBinary('ast-grep');
  if (bin === null) return { unavailable: AST_GREP_NOT_INSTALLED };
  if ('problem' in plan) return { unavailable: plan.problem };
  const { manifest } = o.pack;
  const version = await probeVersion(ctx, bin);
  if (version !== null && version !== plan.quality.astGrep) {
    ctx.log.warn(
      `qualor: the rules pack ${manifest.version} is tested with ast-grep ${plan.quality.astGrep}, not ${version}`,
    );
  }
  const rules = plan.quality.rules;
  const sarifOptions = { root: ctx.root, version, packVersion: manifest.version };
  const languages = new Set(plan.rules.flatMap(ruleLanguages));
  // The C# taint engine's files too: its drop of OpenGrep's C# results never applies here.
  const { targets, empty } = readableTargets(
    ctx,
    o.files.filter((f) => languages.has(f.language)).map((f) => f.rel),
  );
  // Never an empty list: ast-grep would scan `.` and report what the scan does not analyse.
  if (targets.length === 0) return { empty: astGrepSarif('', rules, sarifOptions) };
  const explicit = o.fits(targets);
  const config = path.join(ctx.workDir, 'sgconfig.yml');
  writeFileSync(config, sgconfig(o.pack.dir, plan.rules));
  const inTargets = new Set(targets.map(pathKey));
  return {
    command: bin,
    args: [
      'scan',
      '--config',
      config,
      '--json=stream',
      ...NO_IGNORE,
      ...(explicit ? [] : excludedGlobs(ctx)),
      // Every rule at severity warning: exit 0 with or without matches (an error match exits 1).
      // It turns on a rule whose YAML says `severity: off` too: qualor-rules refuses `off` for
      // its quality rules (tools/rules.mjs), so none is in a pack.
      '--warning',
      // The counts of the files it read and skipped, on stderr (it skips a file without a word).
      '--inspect',
      'summary',
      '--',
      ...(explicit ? targets : ['.']),
    ],
    cwd: ctx.root,
    env: deadProxyEnv(),
    sarifPath: path.join(ctx.workDir, 'ast-grep.jsonl'),
    stdoutToFile: true,
    outputFormat: 'text',
    okExitCodes: [0],
    version: null,
    transform: (output: unknown, _stdout: string, stderr?: string) => {
      if (typeof output !== 'string') throw new Error('ast-grep output is not text');
      // Below `.`, its counts take in files outside the targets: the pre-filter alone applies.
      if (explicit) checkRead(stderr, targets.length, empty);
      const sarif = astGrepSarif(output, rules, sarifOptions);
      // Below `.`, ast-grep reads files the scan does not analyse.
      return explicit ? sarif : onTargets(sarif, inTargets);
    },
  };
}
