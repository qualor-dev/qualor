import path from 'node:path';
import { parseArgs } from 'node:util';
import { SEVERITIES, trimEndChars } from '@qualor/shared';
import { FIX_LIMITS } from '@qualor/shared/fix';
import type { CheckFlags, CheckFormat, EnginesInstallFlags, HookInitFlags } from './check/types';
import { CliError, EXIT } from './errors';

export type { CheckFlags, CheckFormat, EnginesInstallFlags, HookInitFlags };

export interface ScanFlags {
  config?: string;
  projectKey?: string;
  organization?: string;
  sarif: string[];
  coverage: string[];
  branch?: string;
  mr?: string;
  mrTarget?: string;
  /** Record this scan as a version (a release tag). */
  tag?: string;
  wait: boolean;
  dryRun: boolean;
  output?: string;
  tokenFile?: string;
  serverUrl?: string;
  caFile?: string;
  /** scm.md §9: where to write GitLab's Code Quality report (in the working directory). */
  gitlabCodeQuality?: string;
  /** scm.md §9: where to write GitLab's SAST report (in the working directory). */
  gitlabSast?: string;
  /** scm.md §9 (plan 2B): where to write GitLab's Dependency Scanning report. */
  gitlabDependencyScanning?: string;
  /** Never download the engine bundle (0.21). The scan still talks to the server. */
  offline?: true;
}

/** `qualor upload-sbom` (0.16 SBOM, spec §6.10). */
export interface UploadSbomFlags {
  file: string;
  version?: string;
  projectKey?: string;
  organization?: string;
  config?: string;
  tokenFile?: string;
  serverUrl?: string;
  caFile?: string;
}

/** `qualor fix` (0.16 fix MRs §6.5, R4). */
export interface FixFlags {
  config?: string;
  projectKey?: string;
  tokenFile?: string;
  serverUrl?: string;
  caFile?: string;
  /** Fixes to prepare at most, 1–10. */
  max: number;
  /** The job's time, 2 min to 6 h. */
  timeoutSeconds: number;
}

/** `qualor lsp` (contracts §C5): absolute paths; null when not given. */
export interface LspFlags {
  enginesDir: string | null;
  rulesDir: string | null;
  /** The editor's Node, which runs the sonarjs worker; passed in a trusted workspace only. */
  node?: string;
  logFile?: string;
}

/** import-sonarqube.md §3: the steps of `--only`, in the order they run. */
export const IMPORT_STEPS = ['profiles', 'gates', 'projects', 'issues'] as const;
export type ImportStep = (typeof IMPORT_STEPS)[number];

/** import-sonarqube.md §3. */
export interface ImportFlags {
  url: string;
  token?: string;
  tokenFile?: string;
  organization?: string;
  sonarKind: 'auto' | 'server' | 'cloud';
  qualorOrganization?: string;
  projects: string[];
  only: ImportStep[];
  pathPrefix?: string;
  createProjects: boolean;
  setDefaults: boolean;
  overwrite: boolean;
  dryRun: boolean;
  output?: string;
  serverUrl?: string;
  qualorTokenFile?: string;
  caFile?: string;
  sonarCaFile?: string;
  sonarAuth: 'auto' | 'bearer' | 'basic';
  timeoutSeconds: number;
  maxIssues: number;
  /** Ruling S9: allow plain http to a host other than loopback (a token then goes in cleartext). */
  allowInsecureHttp: boolean;
}

export type Command =
  | { name: 'help' }
  | { name: 'version' }
  | { name: 'validate'; config?: string }
  | { name: 'scan'; flags: ScanFlags }
  | { name: 'check'; flags: CheckFlags }
  | { name: 'engines-install'; flags: EnginesInstallFlags }
  | { name: 'hook-init'; flags: HookInitFlags }
  | { name: 'import-sonarqube'; flags: ImportFlags }
  | { name: 'upload-sbom'; flags: UploadSbomFlags }
  | { name: 'fix'; flags: FixFlags }
  | { name: 'lsp'; flags: LspFlags }
  | { name: 'dotnet-begin'; config?: string }
  | { name: 'dotnet-end'; flags: ScanFlags }
  | { name: 'dotnet-abort' };

export const USAGE = `Usage:
  qualor check [--base REF] [--format text|json|claude-hook|openhands-hook]
               [--min-severity info|low|medium|high|blocker] [--all-lines]
               [--no-guard] [--max-retries N] [--timeout SECONDS]
               [--engines-dir DIR] [--rules-dir DIR] [--node FILE] [--offline]
               [--config PATH] [--project-key KEY]
               [--server-url URL] [--token-file PATH] [--ca-file PATH]
               [--require-server] [FILE...]
  qualor engines install [--version VERSION] [--dir DIR] [--from-file VSIX] [--ca-file PATH]
  qualor hook init --agent claude|codex|copilot|openhands [--dir PATH] [--base REF] [--offline]
  qualor scan [--config PATH] [--project-key KEY] [--organization KEY] [--sarif PATH]... [--coverage PATH]...
              [--branch NAME] [--mr ID --mr-target BRANCH] [--tag NAME] [--no-wait] [--token-file PATH]
              [--server-url URL] [--ca-file PATH] [--offline] [--dry-run --output report.json.gz]
              [--gitlab-code-quality FILE] [--gitlab-sast FILE]
              [--gitlab-dependency-scanning FILE]
  qualor import sonarqube --url URL [--token TOKEN | --token-file PATH]
              [--organization SONAR_ORG] [--sonar-kind auto|server|cloud]
              [--qualor-organization KEY] [--project KEY]... [--only STEPS]
              [--path-prefix DIR] [--create-projects] [--set-defaults] [--overwrite]
              [--dry-run] [--output FILE] [--server-url URL] [--qualor-token-file PATH]
              [--ca-file PATH] [--sonar-ca-file PATH] [--sonar-auth auto|bearer|basic]
              [--timeout SECONDS] [--max-issues N] [--allow-insecure-http]
  qualor upload-sbom FILE [--version LABEL] [--project-key KEY] [--organization KEY] [--config PATH] [--token-file PATH] [--server-url URL] [--ca-file PATH]
  qualor fix [--project-key KEY] [--max N] [--timeout 30m] [--config PATH] [--token-file PATH]
             [--server-url URL] [--ca-file PATH]
  qualor dotnet begin [--config PATH]
  qualor dotnet end [qualor scan options]
  qualor dotnet abort [--config PATH]
  qualor lsp --stdio [--engines-dir DIR] [--rules-dir DIR] [--node FILE] [--log-file FILE]
  qualor validate [--config PATH]
  qualor version
`;

function usageError(message: string): CliError {
  return new CliError(EXIT.USAGE, `${message}\n\n${USAGE}`);
}

function strict<T>(parse: () => T): T {
  try {
    return parse();
  } catch (err) {
    throw usageError(err instanceof Error ? err.message : String(err));
  }
}

function value(name: string, v: string | undefined): string | undefined {
  if (v !== undefined && v.trim() === '') throw usageError(`--${name} needs a non-empty value`);
  return v;
}

function values(name: string, list: string[] | undefined): string[] {
  return (list ?? []).map((v) => value(name, v) ?? v);
}

/** report-format §4 bounds for branch names and merge request ids. */
const MAX_BRANCH_CHARS = 255;
const MR_ID = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;
// eslint-disable-next-line no-control-regex -- control characters are exactly what is rejected
const REF_FORBIDDEN = /[\u0000- \u007f~^:?*[\\]|\.\.|@\{|\/\/|^[-/.]|[/.]$|\.lock$|\/\./;

/** Why `v` is not a usable branch or tag name, or null when it is. */
export function refNameProblem(v: string): string | null {
  if (v.length > MAX_BRANCH_CHARS) return `is longer than ${MAX_BRANCH_CHARS} characters`;
  if (REF_FORBIDDEN.test(v)) return 'is not a valid git branch name';
  return null;
}

/**
 * A light version of `git check-ref-format` (the SCM step still asks git itself): rejects names
 * git would refuse and, above all, names that could be read as a git option.
 */
function branchName(name: string, v: string | undefined): string | undefined {
  if (v === undefined) return v;
  const problem = refNameProblem(v);
  if (problem !== null) throw usageError(`--${name} ${problem}`);
  return v;
}

function mrId(v: string | undefined): string | undefined {
  if (v !== undefined && !MR_ID.test(v)) {
    throw usageError('--mr must be 1-64 letters, digits, ".", "_" or "-"');
  }
  return v;
}

function parseScan(args: string[]): Command {
  const { values: v } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: false,
      options: {
        config: { type: 'string' },
        'project-key': { type: 'string' },
        organization: { type: 'string' },
        sarif: { type: 'string', multiple: true },
        coverage: { type: 'string', multiple: true },
        branch: { type: 'string' },
        mr: { type: 'string' },
        'mr-target': { type: 'string' },
        tag: { type: 'string' },
        'no-wait': { type: 'boolean' },
        'dry-run': { type: 'boolean' },
        output: { type: 'string' },
        'token-file': { type: 'string' },
        'server-url': { type: 'string' },
        'ca-file': { type: 'string' },
        'gitlab-code-quality': { type: 'string' },
        'gitlab-sast': { type: 'string' },
        'gitlab-dependency-scanning': { type: 'string' },
        offline: { type: 'boolean' },
      },
    }),
  );
  const flags: ScanFlags = {
    sarif: values('sarif', v.sarif),
    coverage: values('coverage', v.coverage),
    wait: v['no-wait'] !== true,
    dryRun: v['dry-run'] === true,
    ...(v.offline === true && { offline: true as const }),
  };
  const optional = {
    config: value('config', v.config),
    projectKey: value('project-key', v['project-key']),
    organization: value('organization', v.organization),
    branch: branchName('branch', value('branch', v.branch)),
    mr: mrId(value('mr', v.mr)),
    mrTarget: branchName('mr-target', value('mr-target', v['mr-target'])),
    tag: branchName('tag', value('tag', v.tag)),
    output: value('output', v.output),
    tokenFile: value('token-file', v['token-file']),
    serverUrl: value('server-url', v['server-url']),
    caFile: value('ca-file', v['ca-file']),
    gitlabCodeQuality: value('gitlab-code-quality', v['gitlab-code-quality']),
    gitlabSast: value('gitlab-sast', v['gitlab-sast']),
    gitlabDependencyScanning: value('gitlab-dependency-scanning', v['gitlab-dependency-scanning']),
  };
  for (const [key, val] of Object.entries(optional)) {
    if (val !== undefined) Object.assign(flags, { [key]: val });
  }
  if ((flags.mr === undefined) !== (flags.mrTarget === undefined)) {
    throw usageError('--mr and --mr-target must be given together');
  }
  if (flags.tag !== undefined && (flags.branch !== undefined || flags.mr !== undefined)) {
    throw usageError('--tag cannot be combined with --branch or --mr');
  }
  if (flags.dryRun && flags.output === undefined) throw usageError('--dry-run needs --output FILE');
  if (!flags.dryRun && flags.output !== undefined) {
    throw usageError('--output is only valid with --dry-run');
  }
  return { name: 'scan', flags };
}

/** import-sonarqube.md §3: a SonarQube Cloud organisation key. */
const SONAR_ORG = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/;
// eslint-disable-next-line no-control-regex -- control characters are what is refused
const PROJECT_KEY = /^[^\u0000-\u001f\u007f]{1,400}$/;
const MAX_PROJECTS = 1000;
/** data-model.md `organizations.key`: a slug (no control character, safe anywhere in a URL). */
const QUALOR_ORG = /^[a-z0-9][a-z0-9-]{1,63}$/;
/** The C0 and C1 control characters (Unicode `Cc`), which are refused. */
const CONTROL = /\p{Cc}/u;

function oneOf<T extends string>(
  name: string,
  v: string | undefined,
  allowed: readonly T[],
  fallback: T,
): T {
  if (v === undefined) return fallback;
  if (!(allowed as readonly string[]).includes(v)) {
    throw usageError(`--${name} must be one of ${allowed.join(', ')}`);
  }
  return v as T;
}

function integer(
  name: string,
  v: string | undefined,
  min: number,
  max: number,
  fallback: number,
): number {
  if (v === undefined) return fallback;
  if (!/^\d{1,9}$/.test(v) || Number(v) < min || Number(v) > max) {
    throw usageError(`--${name} must be a whole number from ${min} to ${max}`);
  }
  return Number(v);
}

/** A relative directory with `/` separators and no empty, `.` or `..` part; a trailing `/` dropped. */
function relativeDir(name: string, v: string | undefined): string | undefined {
  if (v === undefined) return v;
  if (CONTROL.test(v)) throw usageError(`--${name} must not contain control characters`);
  const parts = trimEndChars(v, '/').split('/');
  if (
    v.startsWith('/') ||
    v.includes('\\') ||
    /^[A-Za-z]:/.test(v) ||
    parts.some((p) => p === '' || p === '.' || p === '..')
  ) {
    throw usageError(`--${name} must be a relative directory without . or .. segments`);
  }
  return parts.join('/');
}

function parseImport(args: string[]): Command {
  const [source, ...rest] = args;
  if (source !== 'sonarqube') throw usageError('qualor import supports one source: sonarqube');
  const { values: v } = strict(() => {
    try {
      return parseArgs({
        args: rest,
        strict: true,
        allowPositionals: false,
        options: {
          url: { type: 'string' },
          token: { type: 'string' },
          'token-file': { type: 'string' },
          organization: { type: 'string' },
          'sonar-kind': { type: 'string' },
          'qualor-organization': { type: 'string' },
          project: { type: 'string', multiple: true },
          only: { type: 'string' },
          'path-prefix': { type: 'string' },
          'create-projects': { type: 'boolean' },
          'set-defaults': { type: 'boolean' },
          overwrite: { type: 'boolean' },
          'dry-run': { type: 'boolean' },
          output: { type: 'string' },
          'server-url': { type: 'string' },
          'qualor-token-file': { type: 'string' },
          'ca-file': { type: 'string' },
          'sonar-ca-file': { type: 'string' },
          'sonar-auth': { type: 'string' },
          timeout: { type: 'string' },
          'max-issues': { type: 'string' },
          'allow-insecure-http': { type: 'boolean' },
        },
      });
    } catch (err) {
      // parseArgs quotes a stray argument, which may be a token pasted in the wrong place (§14),
      // so the original error is dropped rather than kept as a cause.
      if (
        err instanceof Error &&
        'code' in err &&
        err.code === 'ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL'
      ) {
        // eslint-disable-next-line preserve-caught-error -- its message would carry the token
        throw new Error('qualor import sonarqube takes no positional arguments (not shown here)');
      }
      throw err;
    }
  });
  const url = value('url', v.url);
  if (url === undefined) throw usageError('qualor import sonarqube needs --url');
  if (v.token !== undefined && v['token-file'] !== undefined) {
    throw usageError('give the SonarQube token once: --token or --token-file, not both');
  }
  const only = v.only === undefined ? [...IMPORT_STEPS] : v.only.split(',').map((s) => s.trim());
  if (only.length === 0 || only.some((s) => !(IMPORT_STEPS as readonly string[]).includes(s))) {
    throw usageError(`--only takes a comma-separated subset of ${IMPORT_STEPS.join(',')}`);
  }
  const projects = values('project', v.project);
  if (projects.length > MAX_PROJECTS || projects.some((p) => !PROJECT_KEY.test(p))) {
    throw usageError('--project takes at most 1 000 project keys of 1-400 printable characters');
  }
  const organization = value('organization', v.organization);
  if (organization !== undefined && !SONAR_ORG.test(organization)) {
    throw usageError('--organization must be a SonarQube Cloud organisation key');
  }
  const qualorOrganization = value('qualor-organization', v['qualor-organization']);
  if (qualorOrganization !== undefined && !QUALOR_ORG.test(qualorOrganization)) {
    throw usageError(
      '--qualor-organization must be a Qualor organisation key (2-64 lower-case letters, digits or "-")',
    );
  }
  const flags: ImportFlags = {
    url,
    sonarKind: oneOf('sonar-kind', v['sonar-kind'], ['auto', 'server', 'cloud'] as const, 'auto'),
    projects: [...new Set(projects)],
    only: IMPORT_STEPS.filter((s) => only.includes(s)),
    createProjects: v['create-projects'] === true,
    setDefaults: v['set-defaults'] === true,
    overwrite: v.overwrite === true,
    dryRun: v['dry-run'] === true,
    sonarAuth: oneOf('sonar-auth', v['sonar-auth'], ['auto', 'bearer', 'basic'] as const, 'auto'),
    timeoutSeconds: integer('timeout', v.timeout, 1, 600, 30),
    maxIssues: integer('max-issues', v['max-issues'], 1, 1_000_000, 100_000),
    allowInsecureHttp: v['allow-insecure-http'] === true,
  };
  // The token's value is never part of a message (import-sonarqube.md §14).
  const optional = {
    token: value('token', v.token),
    tokenFile: value('token-file', v['token-file']),
    organization,
    qualorOrganization,
    pathPrefix: relativeDir('path-prefix', value('path-prefix', v['path-prefix'])),
    output: value('output', v.output),
    serverUrl: value('server-url', v['server-url']),
    qualorTokenFile: value('qualor-token-file', v['qualor-token-file']),
    caFile: value('ca-file', v['ca-file']),
    sonarCaFile: value('sonar-ca-file', v['sonar-ca-file']),
  };
  for (const [key, val] of Object.entries(optional)) {
    if (val !== undefined) Object.assign(flags, { [key]: val });
  }
  return { name: 'import-sonarqube', flags };
}

function parseUploadSbom(args: string[]): Command {
  const { values: v, positionals } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: true,
      options: {
        version: { type: 'string' },
        'project-key': { type: 'string' },
        organization: { type: 'string' },
        config: { type: 'string' },
        'token-file': { type: 'string' },
        'server-url': { type: 'string' },
        'ca-file': { type: 'string' },
      },
    }),
  );
  const [file, ...more] = positionals;
  if (file === undefined || more.length > 0) {
    throw usageError('upload-sbom takes exactly one FILE');
  }
  if (file.trim() === '') throw usageError('the SBOM file name is empty');
  const flags: UploadSbomFlags = { file };
  const optional = {
    version: value('version', v.version),
    projectKey: value('project-key', v['project-key']),
    organization: value('organization', v.organization),
    config: value('config', v.config),
    tokenFile: value('token-file', v['token-file']),
    serverUrl: value('server-url', v['server-url']),
    caFile: value('ca-file', v['ca-file']),
  };
  for (const [key, val] of Object.entries(optional)) {
    if (val !== undefined) Object.assign(flags, { [key]: val });
  }
  return { name: 'upload-sbom', flags };
}

/** `<n>s`, `<n>m` or `<n>h`. */
const DURATION = /^(\d{1,6})([smh])$/;
const UNIT_SECONDS: Readonly<Record<string, number>> = { s: 1, m: 60, h: 3600 };

/** A duration flag in seconds (`90s`, `30m`, `2h`), from `min` to `max` seconds. */
function duration(
  name: string,
  v: string | undefined,
  range: { min: number; max: number; fallback: number },
): number {
  if (v === undefined) return range.fallback;
  const m = DURATION.exec(v);
  const unit = UNIT_SECONDS[m?.[2] ?? ''];
  const seconds = m === null || unit === undefined ? Number.NaN : Number(m[1]) * unit;
  if (!(seconds >= range.min && seconds <= range.max)) {
    throw usageError(
      `--${name} must be a duration such as 300s, 30m or 2h, from ${range.min / 60} minutes to ${range.max / 3600} hours`,
    );
  }
  return seconds;
}

/**
 * R4, §6.5, ruling T12k: 2 min to 6 h, 30 minutes unless given. No fix is claimed with less than a
 * minute left (T12g), so a shorter job could claim nothing.
 */
const FIX_TIMEOUT_SECONDS = { min: 120, max: 6 * 3600, fallback: 1800 } as const;

/** `qualor fix` (0.16 fix MRs §6.5, R4): the server flags of `qualor scan`, `--max` and `--timeout`. */
function parseFix(args: string[]): Command {
  const { values: v } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: false,
      options: {
        config: { type: 'string' },
        'project-key': { type: 'string' },
        'token-file': { type: 'string' },
        'server-url': { type: 'string' },
        'ca-file': { type: 'string' },
        max: { type: 'string' },
        timeout: { type: 'string' },
      },
    }),
  );
  const flags: FixFlags = {
    max: integer('max', v.max, 1, FIX_LIMITS.claimMax, FIX_LIMITS.claimMax),
    timeoutSeconds: duration('timeout', v.timeout, FIX_TIMEOUT_SECONDS),
  };
  const optional = {
    config: value('config', v.config),
    projectKey: value('project-key', v['project-key']),
    tokenFile: value('token-file', v['token-file']),
    serverUrl: value('server-url', v['server-url']),
    caFile: value('ca-file', v['ca-file']),
  };
  for (const [key, val] of Object.entries(optional)) {
    if (val !== undefined) Object.assign(flags, { [key]: val });
  }
  return { name: 'fix', flags };
}

/** A path flag of `qualor lsp`: absent, or a non-empty absolute path (contracts §C5). */
function absolute(name: string, v: string | undefined): string | undefined {
  const given = value(name, v);
  if (given !== undefined && !path.isAbsolute(given)) {
    throw usageError(`--${name} must be an absolute path`);
  }
  return given;
}

/**
 * `qualor lsp --stdio` (contracts §C5): the editor's language server. `--stdio` is required and
 * may repeat (the VS Code client appends one); there is no server URL or token flag.
 */
function parseLsp(args: string[]): Command {
  const { values: v } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: false,
      options: {
        stdio: { type: 'boolean' },
        'engines-dir': { type: 'string' },
        'rules-dir': { type: 'string' },
        node: { type: 'string' },
        'log-file': { type: 'string' },
      },
    }),
  );
  if (v.stdio !== true) throw usageError('qualor lsp needs --stdio');
  const flags: LspFlags = {
    enginesDir: absolute('engines-dir', v['engines-dir']) ?? null,
    rulesDir: absolute('rules-dir', v['rules-dir']) ?? null,
  };
  const node = absolute('node', v.node);
  if (node !== undefined) flags.node = node;
  const logFile = absolute('log-file', v['log-file']);
  if (logFile !== undefined) flags.logFile = logFile;
  return { name: 'lsp', flags };
}

function checkBase(v: string | undefined): string | undefined {
  const given = value('base', v);
  if (given === undefined) return undefined;
  if (
    given.trim().startsWith('-') ||
    CONTROL.test(given) ||
    /\s/.test(given) ||
    given.length > MAX_BRANCH_CHARS
  ) {
    throw usageError('--base is not a valid git revision');
  }
  return given;
}

function applyOptional<T extends object>(target: T, optional: Record<string, unknown>): void {
  for (const [key, val] of Object.entries(optional)) {
    if (val !== undefined) Object.assign(target, { [key]: val });
  }
}

function parseCheck(args: string[]): Command {
  const { values: v, positionals } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: true,
      options: {
        base: { type: 'string' },
        format: { type: 'string' },
        'min-severity': { type: 'string' },
        'all-lines': { type: 'boolean' },
        'no-guard': { type: 'boolean' },
        'max-retries': { type: 'string' },
        timeout: { type: 'string' },
        'engines-dir': { type: 'string' },
        'rules-dir': { type: 'string' },
        node: { type: 'string' },
        offline: { type: 'boolean' },
        config: { type: 'string' },
        'project-key': { type: 'string' },
        'server-url': { type: 'string' },
        'token-file': { type: 'string' },
        'ca-file': { type: 'string' },
        'require-server': { type: 'boolean' },
      },
    }),
  );
  if (positionals.some((f) => f.trim() === '' || CONTROL.test(f))) {
    throw usageError('FILE arguments must be non-empty file paths');
  }
  const flags: CheckFlags = {
    format: oneOf(
      'format',
      v.format,
      ['text', 'json', 'claude-hook', 'openhands-hook'] as const,
      'text',
    ),
    minSeverity: oneOf('min-severity', v['min-severity'], SEVERITIES, 'info'),
    allLines: v['all-lines'] === true,
    noGuard: v['no-guard'] === true,
    maxRetries: integer('max-retries', v['max-retries'], 0, 10, 2),
    offline: v.offline === true,
    requireServer: v['require-server'] === true,
    files: positionals,
  };
  applyOptional(flags, {
    base: checkBase(v.base),
    timeoutSeconds:
      v.timeout === undefined ? undefined : integer('timeout', v.timeout, 5, 300, 120),
    enginesDir: absolute('engines-dir', v['engines-dir']),
    rulesDir: absolute('rules-dir', v['rules-dir']),
    node: absolute('node', v.node),
    config: value('config', v.config),
    projectKey: value('project-key', v['project-key']),
    serverUrl: value('server-url', v['server-url']),
    tokenFile: value('token-file', v['token-file']),
    caFile: value('ca-file', v['ca-file']),
  });
  return { name: 'check', flags };
}

function parseEngines(rest: string[]): Command {
  const [sub, ...args] = rest;
  if (sub !== 'install') throw usageError('qualor engines supports one command: install');
  const { values: v } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: false,
      options: {
        version: { type: 'string' },
        dir: { type: 'string' },
        'from-file': { type: 'string' },
        'ca-file': { type: 'string' },
      },
    }),
  );
  const flags: EnginesInstallFlags = {};
  applyOptional(flags, {
    version: value('version', v.version),
    dir: value('dir', v.dir),
    fromFile: value('from-file', v['from-file']),
    caFile: value('ca-file', v['ca-file']),
  });
  return { name: 'engines-install', flags };
}

function parseHook(rest: string[]): Command {
  const [sub, ...args] = rest;
  if (sub !== 'init') throw usageError('qualor hook supports one command: init');
  const { values: v } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: false,
      options: {
        agent: { type: 'string' },
        dir: { type: 'string' },
        base: { type: 'string' },
        offline: { type: 'boolean' },
      },
    }),
  );
  if (v.agent === undefined) {
    throw usageError('qualor hook init needs --agent claude|codex|copilot|openhands');
  }
  const flags: HookInitFlags = {
    agent: oneOf('agent', v.agent, ['claude', 'codex', 'copilot', 'openhands'] as const, 'claude'),
    offline: v.offline === true,
  };
  applyOptional(flags, {
    dir: value('dir', v.dir),
    base: branchName('base', value('base', v.base)),
  });
  return { name: 'hook-init', flags };
}

const isHelp = (arg: string) => arg === '--help' || arg === '-h';

export function parseCommandLine(argv: readonly string[]): Command {
  const [name, ...rest] = argv;
  // `--help` or `-h` anywhere (`qualor import sonarqube --help`) asks for the usage, never an error.
  if (name === undefined || name === 'help' || argv.some(isHelp)) return { name: 'help' };
  if (name === 'version' || name === '--version') {
    strict(() => parseArgs({ args: rest, strict: true, allowPositionals: false, options: {} }));
    return { name: 'version' };
  }
  if (name === 'validate') {
    const config = configOnly(rest);
    return config === undefined ? { name: 'validate' } : { name: 'validate', config };
  }
  if (name === 'scan') return parseScan(rest);
  if (name === 'check') return parseCheck(rest);
  if (name === 'engines') return parseEngines(rest);
  if (name === 'hook') return parseHook(rest);
  if (name === 'import') return parseImport(rest);
  if (name === 'upload-sbom') return parseUploadSbom(rest);
  if (name === 'fix') return parseFix(rest);
  if (name === 'lsp') return parseLsp(rest);
  if (name === 'dotnet') return parseDotnet(rest);
  throw usageError(`unknown command ${JSON.stringify(name)}`);
}

/** The `--config` value of a command that takes no other option. */
function configOnly(args: string[]): string | undefined {
  const { values: v } = strict(() =>
    parseArgs({
      args,
      strict: true,
      allowPositionals: false,
      options: { config: { type: 'string' } },
    }),
  );
  return value('config', v.config);
}

/** `qualor dotnet begin|end|abort`. */
function parseDotnet(rest: string[]): Command {
  const [sub, ...args] = rest;
  if (sub === 'begin') {
    const config = configOnly(args);
    return config === undefined ? { name: 'dotnet-begin' } : { name: 'dotnet-begin', config };
  }
  if (sub === 'end') {
    const scan = parseScan(args);
    if (scan.name !== 'scan') throw new Error('internal error: parseScan returned another command');
    return { name: 'dotnet-end', flags: scan.flags };
  }
  if (sub === 'abort') {
    // config.md §6.1: abort reads no configuration; --config is accepted so a job can pass
    // begin's arguments unchanged, and is ignored.
    configOnly(args);
    return { name: 'dotnet-abort' };
  }
  throw usageError('qualor dotnet needs begin, end or abort (see https://qualor.dev/docs/cli)');
}
