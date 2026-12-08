import type {
  EngineMapping,
  Language,
  NormalizeWarning,
  QualorConfig,
  ReportEngine,
  SarifLog,
} from '@qualor/shared';
import type { ScopeFile } from '../discovery/discover';
import type { Logger } from '../log';
import type { ProcessResult } from './process';
import type { MergedLogs } from './roslyn-logs';

export type AnalyzerId = keyof QualorConfig['analyzers'];

/** Why Qualor's Roslyn taint engine did not replace the OpenGrep C# rules (6B-C# R, R-4). */
export type TaintFallbackReason =
  'no-engine' | 'engine-mismatch' | 'no-inputs' | 'budget' | 'crash' | 'dotnet-missing' | 'load';

/**
 * What Qualor's Roslyn taint engine gave `qualor dotnet end` (6B-C# R, R-4): its complete SARIF,
 * or why the OpenGrep C# rules run in its place (`detail` is a short line for the report warning).
 */
export type TaintRun =
  /** `sources`: the checkout's files the engine analysed (recorded as compiled), `/`-separated. */
  | {
      kind: 'ok';
      sarif: SarifLog;
      sources: readonly string[];
      /** R-E42: projects with load or compile errors in a run that is complete anyway. */
      problems?: { projects: number; unresolvedReferences: number };
    }
  | { kind: 'fallback'; reason: TaintFallbackReason; detail: string };

/** What `qualor dotnet end` found for the `roslyn` engine (config.md §6.1, ruling D7). */
export type DotnetRun =
  /** `taint`: the taint engine's run for the `qualor` engine; null when it was not attempted. */
  | { kind: 'collected'; merged: MergedLogs; taint: TaintRun | null }
  | { kind: 'no-session' }
  | { kind: 'no-build' }
  | { kind: 'not-compiled' }
  | { kind: 'hook-failed'; reason: string };

export interface AnalyzerContext {
  root: string;
  config: QualorConfig;
  /** Languages detected in scope (never 'other'). */
  languages: ReadonlySet<Language>;
  files: readonly ScopeFile[];
  /** Private temporary directory, removed after the run. */
  workDir: string;
  log: Logger;
  /** `qualor dotnet end`'s logs for the roslyn engine; null in a plain `qualor scan`. */
  dotnet: DotnetRun | null;
  /**
   * The Trivy database directory the scan chose (a server-verified copy, vuln plan 3), which the
   * Trivy adapter uses over `QUALOR_TRIVY_CACHE_DIR` and the image's; null or absent: none.
   */
  trivyDatabaseDir?: string | null;
  /**
   * The scan's vulnerability database cache directory when it lies inside the checkout
   * (repo-relative, `/`-separated): one more Trivy `--skip-dirs`. Null or absent: none.
   */
  trivyCacheSkipDir?: string | null;
  /**
   * config.md §6 (ruling V3): PATH, then the scanner image, never a file inside the repository;
   * null when the tool is not installed there.
   */
  resolveBinary(name: string): string | null;
  /**
   * A copy of the binary the repository itself provides, which `resolveBinary` refused. Never
   * run it: it only lets a skip reason say why that copy was not used.
   */
  repoBinary(name: string): string | null;
  /** The analyzer environment (secrets stripped, config.md §6) that `exec` and the run use. */
  env: Readonly<Record<string, string | undefined>>;
  /**
   * The only way an adapter may run a helper command during `prepare()` (e.g. `eslint
   * --version`): no shell, the analyzer environment (secrets stripped, config.md §6), the whole
   * process tree killed at `timeoutMs`, and tracked so Ctrl+C kills it too. `cwd` defaults to
   * `root`. Output tails are for parsing and the debug log only, never for the report.
   */
  exec(command: string, args: readonly string[], options: ExecOptions): Promise<ProcessResult>;
}

export interface ExecOptions {
  timeoutMs: number;
  cwd?: string;
  /**
   * Set over the analyzer environment for this command only, then sanitized again like a run's
   * `env` (the Go version probes: GOTOOLCHAIN=local, ruling G9-15).
   */
  env?: Readonly<Record<string, string>>;
  /**
   * Names removed from this command's environment, like a run's `dropEnv` (the PHPStan version
   * probe drops what configures php behind its command line, ruling A9-18).
   */
  dropEnv?(name: string): boolean;
  /**
   * A probe whose result may be reused for the life of a `ProbeCache` (a version probe of a
   * binary that has not changed). It is then never killed by one run's abort.
   */
  reuse?: boolean;
}

export interface AnalyzerCommand {
  command: string;
  args: readonly string[];
  cwd: string;
  /** Added to the analyzer environment; the result is sanitized again (config.md §6). */
  env?: Readonly<Record<string, string>>;
  /**
   * Variables removed from the tool's environment after `env` is added (Trivy: every `TRIVY_*`,
   * which would configure it behind the command line's back, config.md §6).
   */
  dropEnv?(name: string): boolean;
  /** Where the tool writes SARIF 2.1.0 (config.md §6). */
  sarifPath: string;
  /**
   * The tool prints its output on stdout: the runner writes stdout to `sarifPath` (bounded like a
   * SARIF file) and reads it from there.
   */
  stdoutToFile?: boolean;
  /**
   * Runs naming the same group never overlap within one scan: each waits for the other's process
   * to end. OpenGrep (`OPENGREP_GROUP`) unpacks itself into `$HOME/.cache/opengrep` on its first
   * run, and launchers unpacking at the same time crash each other (SIGBUS); across `qualor scan`
   * processes, `warmOpengrep` (semgrep.ts) keeps them apart.
   */
  exclusive?: string;
  /**
   * `text` (plan 9D): the output is not JSON (cppcheck's XML, clang-tidy's YAML); the runner reads
   * it as UTF-8, with the same size bound, and hands the string to `transform`, which must exist.
   */
  outputFormat?: 'json' | 'text';
  /** Exit codes that mean "ran fine" (many linters exit 1 when they found issues). */
  okExitCodes: readonly number[];
  version?: string | null;
  /** The vulnerability database the tool uses (report-format.md §5, `engines[].database`). */
  database?: NonNullable<ReportEngine['database']>;
  /** Report warnings the adapter already knows of (`VULNERABILITY_DB_STALE`). */
  warnings?: readonly NormalizeWarning[];
  /**
   * Turns the tool's own JSON output (read from `sarifPath` with the same size bound) into a SARIF
   * 2.1.0 log, for tools without a usable SARIF writer (ESLint: `json-with-metadata`). A throw
   * records the engine as failed with a fixed reason. `stdout` is the run's captured stdout tail
   * (same bound as `ProcessResult.stdout`), for a tool that reports extra detail there the SARIF
   * itself does not carry (sonarjs's one-line JSON summary); most adapters ignore it and return
   * `output` unchanged or converted, as before this parameter existed. `stderr` is the stderr tail
   * (the same bound), for a tool that reports there what it read (ast-grep's `--inspect summary`).
   * A thrown `TransformFailure` (reason.ts) records the engine as failed with its own fixed reason.
   */
  transform?(output: unknown, stdout: string, stderr?: string): unknown;
  /**
   * A run whose exit code is not in `okExitCodes`: one line from the tool's stderr tail that says
   * why, or null. It is logged at warn so the user sees the reason (a configuration stylelint
   * refuses); the report `reason` stays the fixed "exited with code N" (config.md §6).
   */
  failureDetail?(exitCode: number | null, stderr: string): string | null;
  /**
   * A run whose exit code is in `okExitCodes`: lines, built by the adapter from the tool's stderr
   * tail, about configuration the tool ignored (SwiftLint: a rule setting it could not read). Each
   * is logged at warn, never put in the report; the adapter bounds them (`reason.ts`) and never
   * copies environment text into them.
   */
  configWarnings?(stderr: string): readonly string[];
  /**
   * SARIF that is part of this analyzer's result whatever the process does (the qualor engine's
   * Roslyn taint findings, which do not depend on OpenGrep): kept when the run times out, fails or
   * cannot be converted; the engine still reports that status and reason.
   */
  salvage?: SalvagedSarif;
}

/** SARIF a run keeps although the tool did not finish (see `AnalyzerCommand.salvage`). */
export interface SalvagedSarif {
  sarif: unknown;
  version: string | null;
  /** Appended to the reason when kept; default `SALVAGE_NOTE`. */
  note?: string;
  /**
   * Put before the run's reason when kept (`ast-grep: exited with code 2; …`), as an analyzer
   * part's name: the run is another tool than the one whose findings are kept.
   */
  runName?: string;
}

/**
 * A second command of one analyzer, run before its main command; its SARIF joins the same capture
 * (plan 0.18-7 R1). The capture is `ok` only when both halves ran completely.
 */
export interface AnalyzerPart {
  /** The prefix of a part's reason (`ast-grep`). */
  name: string;
  /**
   * What runs. Only its SARIF joins the capture, so the fields that would be lost (a salvage,
   * a database, warnings) cannot be set.
   */
  run: Omit<AnalyzerCommand, 'salvage' | 'database' | 'warnings'> | { unavailable: string };
  /** Appended when the main run's findings are kept but the part did not finish. */
  mainKeptNote: string;
  /** Appended when the part's findings are kept but the main run did not finish. */
  partKeptNote: string;
}

/**
 * What a `prepare` skip comes from. `configuration`: the analyzer's own configuration, one that is
 * missing, refused, unread or outside the repository, or a `configFile` that does not exist. A skip
 * for anything else (no file it can be given, a version Qualor does not run, a program or a
 * compile database that is missing) carries no cause.
 */
export type SkipCause = 'configuration';

export type Preparation =
  | { run: AnalyzerCommand; part?: AnalyzerPart }
  /**
   * The scan did what the configuration asked and there is nothing to run (no ESLint
   * configuration, no PMD rulesets, no compiled classes, no Semgrep rules...): skipped under
   * auto, failed under true. Complete for ruling G6. `cause`: what the skip comes from, when it
   * is the analyzer's own configuration (`configurationSkip`, Ruling V40).
   */
  | { skip: string; cause?: SkipCause; warnings?: readonly NormalizeWarning[] }
  /**
   * The tool cannot run here at all (not installed, or a runtime it needs, such as java, is
   * missing): skipped under auto, failed under true, and marked `unavailable` on the capture, so
   * ruling G6 counts the engine as incomplete.
   */
  | { unavailable: string; salvage?: SalvagedSarif; warnings?: readonly NormalizeWarning[] }
  /**
   * SARIF the tool already wrote outside the CLI (Roslyn, inside the project's build between
   * `qualor dotnet begin` and `end`): recorded as `ok` without running anything.
   */
  | {
      collected: {
        sarif: unknown;
        version: string | null;
        warnings?: readonly NormalizeWarning[];
      };
    };

/** What the step 8–12 adapters implement. */
export interface Analyzer {
  id: AnalyzerId;
  /** Runs under `enabled: auto` only if one of these was detected; [] = always. */
  languages: readonly Language[];
  prepare(ctx: AnalyzerContext): Promise<Preparation>;
  /**
   * A configuration error in this analyzer's settings (exit 2, config.md §7), checked by
   * `qualor scan` before anything runs, or null. Only for problems no environment can fix (for
   * example a PMD ruleset that references a URL, ruling V4); a missing tool is a skip. `env` is
   * the CLI's own environment (Gitleaks lets `GITLEAKS_CONFIG` choose the config).
   */
  checkConfig?(
    root: string,
    config: QualorConfig,
    env?: Readonly<Record<string, string | undefined>>,
  ): string | null;
  /** Prefixes the normaliser tries for tool paths (e.g. SpotBugs class-relative paths). */
  sourceRoots?(ctx: AnalyzerContext): readonly string[];
  /** Copied into every rule's `languages` (report-format §5), e.g. `['java']` for PMD. */
  ruleLanguages?: readonly Language[];
  /** Tells two analyzers of one engine apart in a capture (the LSP's `quality` engine); never in a report. */
  variant?: string;
}

export type EngineStatus = 'ok' | 'failed' | 'skipped' | 'timeout';

/** One engine's raw outcome, before normalisation (built-in analyzers and external SARIF). */
export interface SarifCapture {
  engineId: string;
  kind: 'builtin' | 'external';
  status: EngineStatus;
  reason: string | null;
  durationMs: number;
  version: string | null;
  /** `enabled: true`: a failure or timeout makes the scan exit 3. */
  required: boolean;
  /** Parsed SARIF JSON when `status` is `ok`. */
  sarif?: unknown;
  /** `sarif` is a salvaged part of a run that did not finish (`AnalyzerCommand.salvage`). */
  salvaged?: boolean;
  mapping?: EngineMapping;
  sourceRoots?: readonly string[];
  /** The command's `database`, for the engine entry, when the tool ran. */
  database?: NonNullable<ReportEngine['database']>;
  /** The command's `warnings`, for the report, when the tool ran. */
  warnings?: readonly NormalizeWarning[];
  ruleLanguages?: readonly Language[];
  /** The analyzer's `variant`. */
  variant?: string;
  /**
   * The tool could not run here (a `Preparation` of `unavailable`): ruling G6 counts the engine
   * as incomplete, like a failure or a timeout. Never set for a disabled analyzer.
   */
  unavailable?: boolean;
  /**
   * The analyzer's own `prepare` skipped it for its configuration (a `skip` whose `cause` is
   * `configuration`), such as ESLint without a configuration: test protection tells a switch-off
   * by it (Rulings V36, V40). Never set for another skip, nor for an analyzer that is disabled, has
   * no file of its languages in scope, is unavailable or failed.
   */
  skippedForConfiguration?: boolean;
}
