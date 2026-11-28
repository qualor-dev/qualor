import { writeFileSync } from 'node:fs';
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
import { deadProxyEnv } from './offline';
import type { QualorPack, QualorQuality } from './qualor';
import { isObject } from './semgrep';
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

/** The Qualor language each ast-grep language of the pack's rules analyses. */
const RULE_LANGUAGES: ReadonlyMap<string, Language> = new Map<string, Language>([
  ['csharp', 'csharp'],
  ['java', 'java'],
  ['python', 'python'],
  ['go', 'go'],
  ['javascript', 'javascript'],
  ['typescript', 'typescript'],
  ['tsx', 'typescript'],
]);

/** The quality rules whose ast-grep language is one of `languages` (csharp→csharp, java→java, python→python, go→go, javascript→javascript, typescript and tsx→typescript; any other never applies). */
export function applicableQualityRules(
  rules: readonly QualorAstGrepRule[],
  languages: ReadonlySet<Language>,
): QualorAstGrepRule[] {
  return rules.filter((r) => {
    const language = RULE_LANGUAGES.get(r.languages[0]);
    return language !== undefined && languages.has(language);
  });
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

/** The UTF-16 offset of code point `column` of `line` (ast-grep counts code points). */
function utf16Column(line: string, column: number): number {
  let units = 0;
  let points = 0;
  for (const ch of line) {
    if (points === column) return units;
    units += ch.length;
    points += 1;
  }
  return units + (column - points);
}

/** A repository path as compared with the targets: case-insensitive on Windows. */
function pathKey(rel: string): string {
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
            startColumn: utf16Column(first, m.start.column) + 1,
            endLine: m.end.line + 1,
            endColumn: utf16Column(last, m.end.column) + 1,
          },
        },
      },
    ],
  };
}

/** A matched rule's descriptor: its page, title, kind, severity and quality from the manifest. */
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

/** ast-grep's flags that make the files below `.` scanned whatever .gitignore, .ignore or hidden names say. */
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

/** sgconfig.yml naming the pack's own `quality/<lang>` directories of `rules`, by absolute path. */
function sgconfig(packDir: string, rules: readonly QualorAstGrepRule[]): string {
  const langs = [...new Set(rules.map((r) => r.path.split('/')[1] ?? ''))].sort();
  // A JSON string is a YAML double-quoted scalar: any path reads back as written.
  const dirs = langs.map((l) => `  - ${JSON.stringify(path.join(packDir, 'quality', l))}\n`);
  return `ruleDirs:\n${dirs.join('')}`;
}

/** The in-scope main files of the scan as the targets: repository path and language. */
export interface QualityFile {
  rel: string;
  language: Language;
}

/**
 * The ast-grep command of a plan with rules on the `files` whose language has one of them, or why
 * it cannot run here. `fits` tells whether the targets fit one command line (it warns when not).
 */
export async function qualityCommand(
  ctx: AnalyzerContext,
  plan: Exclude<ReturnType<typeof qualityPlan>, null>,
  o: {
    pack: QualorPack;
    files: readonly QualityFile[];
    fits: (targets: readonly string[]) => boolean;
  },
): Promise<AstGrepCommand | { unavailable: string }> {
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
  const languages = new Set(plan.rules.map((r) => RULE_LANGUAGES.get(r.languages[0])));
  // The C# taint engine's files too: its drop of OpenGrep's C# results never applies here.
  const targets = o.files.filter((f) => languages.has(f.language)).map((f) => f.rel);
  const explicit = o.fits(targets);
  const config = path.join(ctx.workDir, 'sgconfig.yml');
  writeFileSync(config, sgconfig(o.pack.dir, plan.rules));
  const inTargets = new Set(targets.map(pathKey));
  const rules = plan.quality.rules;
  const sarifOptions = { root: ctx.root, version, packVersion: manifest.version };
  return {
    command: bin,
    args: [
      'scan',
      '--config',
      config,
      '--json=stream',
      ...NO_IGNORE,
      // Every rule at severity warning: exit 0 with or without matches (an error match exits 1).
      '--warning',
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
    transform: (output: unknown) => {
      if (typeof output !== 'string') throw new Error('ast-grep output is not text');
      const sarif = astGrepSarif(output, rules, sarifOptions);
      // Below `.`, ast-grep reads files the scan does not analyse.
      return explicit ? sarif : onTargets(sarif, inTargets);
    },
  };
}
