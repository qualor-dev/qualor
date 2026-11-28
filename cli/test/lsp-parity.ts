import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import {
  engineRuleDefaults,
  QUALOR_KIND_PROPERTY,
  QUALOR_QUALITY_PROPERTY,
  QUALOR_SEVERITY_PROPERTY,
  reportFingerprints,
  reportSchema,
  type IssueKind,
  type Report,
  type ReportQuality,
  type Severity,
} from '@qualor/shared';
import { checkGitleaksConfig } from '../src/analyzers/gitleaks';
import { QUALOR_LANGUAGES } from '../src/analyzers/qualor';
import type { Analyzer, AnalyzerContext, Preparation } from '../src/analyzers/types';
import { parseCommandLine } from '../src/args';
import type { ScopeFile } from '../src/discovery/discover';
import { readSourceLines } from '../src/discovery/source';
import { createLogger } from '../src/log';
import type { AnalyzeFileResult, LocalEngine } from '../src/lsp/analyze-file';
import { runScan } from '../src/scan/run';
import { SCAN_TEST_ENV } from './git';
import { captureIO } from './io';

/** One finding as the server would take it in: what the editor must show the same way. */
export interface ParityRow {
  ruleKey: string;
  severity: Severity;
  quality: ReportQuality;
  kind: IssueKind;
  cwe: readonly number[];
  message: string;
  path: string;
  startLine: number;
  startColumn: number | null;
  endLine: number | null;
  endColumn: number | null;
  lineHash: string;
  contextHash: string;
  fingerprint: string;
}

const compareText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Rows in one order whatever order the engines reported them in (a diagnostic list is a set). */
function sorted(rows: ParityRow[]): ParityRow[] {
  return rows.sort(
    (a, b) =>
      a.startLine - b.startLine ||
      (a.startColumn ?? 0) - (b.startColumn ?? 0) ||
      compareText(a.ruleKey, b.ruleKey) ||
      compareText(a.fingerprint, b.fingerprint),
  );
}

/**
 * The scan's view of `file`: its findings in the report, each with its rule's metadata (else the
 * engine's defaults, report-format.md §7.1) and the fingerprint the server computes over the whole
 * report.
 */
export function reportRows(report: Report, file: string): ParityRow[] {
  const fingerprints = reportFingerprints(report.findings);
  const rules = new Map(report.engines.map((e) => [e.id, new Map(e.rules.map((r) => [r.id, r]))]));
  const rows = report.findings.flatMap((f, i): ParityRow[] => {
    const l = f.location;
    if (l === null || l.path !== file) return [];
    const rule = rules.get(f.engineId)?.get(f.ruleId);
    const defaults = engineRuleDefaults(f.engineId);
    return [
      {
        ruleKey: `${f.engineId}:${f.ruleId}`,
        severity: f.severity ?? rule?.defaultSeverity ?? defaults.defaultSeverity,
        quality: rule?.quality ?? defaults.quality,
        kind: rule?.kind ?? 'issue',
        cwe: [...(rule?.cwe ?? [])],
        message: f.message,
        path: l.path,
        startLine: l.startLine,
        startColumn: l.startColumn ?? null,
        endLine: l.endLine ?? null,
        endColumn: l.endColumn ?? null,
        lineHash: f.lineHash,
        contextHash: f.contextHash,
        fingerprint: fingerprints[i] ?? '',
      },
    ];
  });
  return sorted(rows);
}

/** `analyzeFile`'s view, in the rows of `reportRows`. */
export function localRows(result: AnalyzeFileResult): ParityRow[] {
  return sorted(
    result.findings.map((f): ParityRow => {
      const l = f.finding.location;
      if (l === null) throw new Error(`${f.ruleKey}: a local finding without a location`);
      return {
        ruleKey: f.ruleKey,
        severity: f.severity,
        quality: f.quality,
        kind: f.kind,
        cwe: f.cwe,
        message: f.finding.message,
        path: l.path,
        startLine: l.startLine,
        startColumn: l.startColumn ?? null,
        endLine: l.endLine ?? null,
        endColumn: l.endColumn ?? null,
        lineHash: f.finding.lineHash,
        contextHash: f.finding.contextHash,
        fingerprint: f.fingerprint,
      };
    }),
  );
}

/** `qualor scan --dry-run` of `repo` with `analyzers`, offline; the report it wrote. */
export async function dryRunReport(
  repo: string,
  analyzers: readonly Analyzer[],
  env: Readonly<Record<string, string | undefined>>,
): Promise<Report> {
  const out = mkdtempSync(path.join(os.tmpdir(), 'qualor-parity-'));
  try {
    const file = path.join(out, 'report.json.gz');
    const command = parseCommandLine([
      'scan',
      '--dry-run',
      '--output',
      file,
      '--project-key',
      'parity/repo',
    ]);
    if (command.name !== 'scan') throw new Error('not a scan');
    const c = captureIO({ cwd: repo, env: { ...SCAN_TEST_ENV, ...env } });
    const code = await runScan(command.flags, c.io, createLogger('warn', c.io.stderr), {
      analyzers,
      baselineClient: null,
      serverVersion: null,
      vulnerabilityDb: null,
    });
    if (code !== 0) throw new Error(`qualor scan --dry-run exited ${code}: ${c.stderr()}`);
    return reportSchema.parse(JSON.parse(gunzipSync(readFileSync(file)).toString('utf8')));
  } finally {
    rmSync(out, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  }
}

/** A fake engine's rule: every match of `pattern` on a line is one result. */
interface FakeRule {
  id: string;
  description: string;
  /** Global: each match is a result. */
  pattern: RegExp;
  message(match: RegExpMatchArray, line: string): string;
  properties?: Record<string, unknown>;
  /** The match is a secret, which Gitleaks puts into `region.snippet.text`. */
  secret?: boolean;
}

/** Qualor's rules as the CLI's transform leaves them: kind and severity in the properties, CWE tags. */
const QUALOR_RULES: readonly FakeRule[] = [
  {
    id: 'fake/eval-call',
    description: 'Code built from a string is run',
    pattern: /\beval\(/g,
    message: () => 'eval() runs code built from a string',
    properties: {
      [QUALOR_KIND_PROPERTY]: 'issue',
      [QUALOR_SEVERITY_PROPERTY]: 'high',
      tags: ['CWE-95', 'security'],
    },
  },
  {
    id: 'fake/exec-call',
    description: 'A command is run',
    pattern: /\bexec\(/g,
    message: (_m, line) => `exec() call: ${line.trim()}`,
    properties: { [QUALOR_KIND_PROPERTY]: 'hotspot', [QUALOR_SEVERITY_PROPERTY]: 'medium' },
  },
];

const GITLEAKS_RULES: readonly FakeRule[] = [
  {
    id: 'fake-secret',
    description: 'A fake secret',
    pattern: /qk7-[A-Za-z0-9-]{8,}/g,
    message: () => 'a secret',
    secret: true,
  },
];

/** Ruff's codes; T201's message quotes the line, so a secret on it reaches the message. */
const RUFF_RULES: readonly FakeRule[] = [
  {
    id: 'F401',
    description: 'unused-import',
    pattern: /^import (\w+)/g,
    message: (m) => `\`${m[1] ?? ''}\` imported but unused`,
  },
  {
    id: 'T201',
    description: 'print',
    pattern: /\bprint\(/g,
    message: (_m, line) => `\`print\` found: ${line.trim()}`,
  },
];

/** go vet's printf check: its message quotes the call, as go vet quotes the argument it objects to. */
const GOVET_RULES: readonly FakeRule[] = [
  {
    id: 'printf',
    description: 'printf',
    pattern: /\bfmt\.Printf\(/g,
    message: (_m, line) => `fmt.Printf call has a wrong argument: ${line.trim()}`,
  },
];

/** The results of `rules` on one file, as lines the normaliser reads them (UTF-8, else Latin-1). */
function fileResults(rules: readonly FakeRule[], root: string, f: ScopeFile): unknown[] {
  const uri = path
    .relative(root, f.absPath)
    .split(path.sep)
    .map((s) => encodeURIComponent(s))
    .join('/');
  return (readSourceLines(f.absPath) ?? []).flatMap((line, i) =>
    rules.flatMap((rule) =>
      [...line.matchAll(rule.pattern)].map((m) => {
        const startColumn = (m.index ?? 0) + 1;
        return {
          ruleId: rule.id,
          message: { text: rule.message(m, line) },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri },
                region: {
                  startLine: i + 1,
                  startColumn,
                  endLine: i + 1,
                  endColumn: startColumn + m[0].length,
                  ...(rule.secret === true && { snippet: { text: m[0] } }),
                },
              },
            },
          ],
        };
      }),
    ),
  );
}

/** SARIF the engine "wrote" for `files`, read from their contents. */
function collected(
  tool: string,
  rules: readonly FakeRule[],
  ctx: AnalyzerContext,
  files: readonly ScopeFile[],
): Promise<Preparation> {
  const sarif = {
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: tool,
            version: '1.0.0',
            rules: rules.map((r) => ({
              id: r.id,
              shortDescription: { text: r.description },
              ...(r.properties !== undefined && { properties: r.properties }),
            })),
          },
        },
        results: files.flatMap((f) => fileResults(rules, ctx.root, f)),
      },
    ],
  };
  return Promise.resolve({ collected: { sarif, version: '1.0.0' } });
}

/** Qualor's code quality rules as the CLI's ast-grep part leaves them (properties set by the transform). */
const QUALITY_RULES: readonly FakeRule[] = [
  {
    id: 'fake/todo-comment',
    description: 'A to-do comment',
    pattern: /TODO/g,
    message: () => 'a to-do comment',
    properties: {
      [QUALOR_KIND_PROPERTY]: 'issue',
      [QUALOR_SEVERITY_PROPERTY]: 'low',
      [QUALOR_QUALITY_PROPERTY]: 'maintainability',
    },
  },
];

/**
 * A stand-in for the quality part of `qualor`: id `qualor`, variant `quality`, the matches of
 * QUALITY_RULES in the main files of Qualor's languages.
 */
export function fakeQualityEngine(): Analyzer {
  return {
    id: 'qualor',
    variant: 'quality',
    languages: QUALOR_LANGUAGES,
    ruleLanguages: QUALOR_LANGUAGES,
    prepare: (ctx) => {
      const main = ctx.files.filter(
        (f) => QUALOR_LANGUAGES.includes(f.language) && f.kind === 'main',
      );
      if (main.length === 0) return Promise.resolve({ skip: 'no main files in scope' });
      return collected('qualor-quality-fake', QUALITY_RULES, ctx, main);
    },
  };
}

/** A stand-in for go vet: GOVET_RULES on the Go files, as the scan and the editor's disk pass see them. */
export function fakeGovetEngine(): Analyzer {
  return {
    id: 'govet',
    languages: ['go'],
    ruleLanguages: ['go'],
    prepare: (ctx) => {
      const go = ctx.files.filter((f) => f.language === 'go');
      if (go.length === 0) return Promise.resolve({ skip: 'no Go file in scope' });
      return collected('govet', GOVET_RULES, ctx, go);
    },
  };
}

/**
 * Stand-ins for the three local engines that need no binary: each returns, as `collected` SARIF,
 * the matches of its rules in `ctx.files`' contents, choosing its files as the real adapter does
 * (qualor: main files of its languages; ruff: Python files; gitleaks: every file), so a scan of
 * the whole repository and `analyzeFile` on one file see the same engine output.
 */
export function fakeEngines(): Record<
  Extract<LocalEngine, 'qualor' | 'gitleaks' | 'ruff'>,
  Analyzer
> {
  return {
    qualor: {
      id: 'qualor',
      languages: QUALOR_LANGUAGES,
      ruleLanguages: QUALOR_LANGUAGES,
      prepare: (ctx) => {
        const ofLanguages = ctx.files.filter((f) => QUALOR_LANGUAGES.includes(f.language));
        if (ofLanguages.length === 0) {
          return Promise.resolve({
            skip: 'no JavaScript, TypeScript, Python, Java, Go or C# files in scope',
          });
        }
        const main = ofLanguages.filter((f) => f.kind === 'main');
        if (main.length === 0) return Promise.resolve({ skip: 'no main files in scope' });
        return collected('qualor-fake', QUALOR_RULES, ctx, main);
      },
    },
    gitleaks: {
      id: 'gitleaks',
      languages: [],
      checkConfig: checkGitleaksConfig,
      prepare: (ctx) => collected('gitleaks', GITLEAKS_RULES, ctx, ctx.files),
    },
    ruff: {
      id: 'ruff',
      languages: ['python'],
      ruleLanguages: ['python'],
      prepare: (ctx) => {
        const python = ctx.files.filter((f) => f.language === 'python');
        if (python.length === 0) return Promise.resolve({ skip: 'no Python files in scope' });
        return collected('ruff', RUFF_RULES, ctx, python);
      },
    },
  };
}
