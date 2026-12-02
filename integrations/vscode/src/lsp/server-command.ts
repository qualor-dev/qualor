import path from 'node:path';
import { trimTrailingSeparators } from '../trim-slashes';

export interface ServerCommandInput {
  extensionPath: string;
  platform: NodeJS.Platform;
  enginesPath: string;
  cliPath: string;
  trusted: boolean;
  workspaceFolders: readonly string[];
  storageDir: string;
  logFile: string;
  env: NodeJS.ProcessEnv;
  exists: (p: string) => boolean;
  testStub: string | null;
  nodePath: string;
}

/**
 * The CLI that runs: the integration tests' stub, qualor.cliPath (E11 checks its version), the
 * bundled JavaScript CLI (`cli/qualor.mjs`) or a bundled `bin/` binary (older layouts, fixtures).
 */
export type CliKind = 'stub' | 'cliPath' | 'bundledJs' | 'bundled';

export type ServerCommand =
  | {
      ok: true;
      command: string;
      args: string[];
      env: Record<string, string>;
      cli: CliKind;
    }
  | { ok: false; reason: 'no-cli' | 'inside-workspace' | 'not-absolute'; message: string };

export const EMPTY_ENGINES = 'no-engines';
export const EMPTY_RULES = 'no-rules';

type PathApi = typeof path.posix;

/** Resolves `.` and `..` and strips trailing separators, keeping a root as it is. */
function normalise(api: PathApi, value: string): string {
  const n = api.normalize(value);
  return n !== api.parse(n).root ? trimTrailingSeparators(n) : n;
}

/** Windows long-path prefix removed, so `\\?\E:\x` compares as `E:\x`; `/` read as `\`. */
function stripLongPrefix(value: string): string {
  const v = value.replace(/\//g, '\\');
  if (/^\\\\\?\\UNC\\/i.test(v)) return '\\\\' + v.slice(8);
  if (v.startsWith('\\\\?\\')) return v.slice(4);
  return v;
}

function isInside(api: PathApi, ci: boolean, candidate: string, folder: string): boolean {
  let c = normalise(api, candidate);
  let f = normalise(api, folder);
  if (ci) {
    c = c.toLowerCase();
    f = f.toLowerCase();
  }
  if (c === f) return true;
  return c.startsWith(f.endsWith(api.sep) ? f : f + api.sep);
}

/** E14: the editor's environment without any QUALOR_ variable, telemetry off. */
export function lspEnv(base: NodeJS.ProcessEnv): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(base)) {
    if (value === undefined) continue;
    if (key.toUpperCase().startsWith('QUALOR_')) continue;
    out[key] = value;
  }
  out.QUALOR_TELEMETRY = 'false';
  return out;
}

/** Why a path the user set cannot be used (not absolute, or inside the workspace), or null. */
function pathProblem(
  input: ServerCommandInput,
  raw: string,
  setting: string,
  what: string,
): Extract<ServerCommand, { ok: false }> | null {
  const win = input.platform === 'win32';
  const ci = win || input.platform === 'darwin';
  const api: PathApi = win ? path.win32 : path.posix;
  if (win && /^[\\/]{2}\.[\\/]/.test(raw)) {
    return {
      ok: false,
      reason: 'not-absolute',
      message: `${setting} must be a plain absolute path.`,
    };
  }
  const value = win ? stripLongPrefix(raw) : raw;
  if (!api.isAbsolute(value)) {
    return {
      ok: false,
      reason: 'not-absolute',
      message: `${setting} must be an absolute path.`,
    };
  }
  if (input.workspaceFolders.some((f) => isInside(api, ci, value, win ? stripLongPrefix(f) : f))) {
    return {
      ok: false,
      reason: 'inside-workspace',
      message: `${setting} is inside the workspace; Qualor runs only ${what} from outside it.`,
    };
  }
  return null;
}

/** The CLI to run, in the order the F5 list gives, or why there is none. */
function chooseCli(
  input: ServerCommandInput,
  bundledJs: string,
  bundled: string,
): { ok: true; cli: CliKind } | Extract<ServerCommand, { ok: false }> {
  if (input.testStub !== null) return { ok: true, cli: 'stub' };
  if (input.cliPath !== '') {
    return (
      pathProblem(input, input.cliPath, 'qualor.cliPath', 'a CLI') ?? { ok: true, cli: 'cliPath' }
    );
  }
  if (input.exists(bundledJs)) return { ok: true, cli: 'bundledJs' };
  if (input.exists(bundled)) return { ok: true, cli: 'bundled' };
  return {
    ok: false,
    reason: 'no-cli',
    message:
      'This Qualor extension has no CLI. Reinstall it, or set qualor.cliPath to a Qualor CLI.',
  };
}

/**
 * Pure: returns paths, creates nothing. The caller passes canonical (real) paths for the
 * workspace folders, qualor.enginesPath and qualor.cliPath; 8.3 names and junctions are not
 * resolved here.
 *
 * The CLI (F5): the test stub, else qualor.cliPath on any build, else the bundled JavaScript CLI
 * `cli/qualor.mjs`, else a bundled `bin/` binary, else none. The JavaScript CLI is the same file
 * on every platform and runs, like the stub, on the editor's own runtime (`nodePath` with
 * ELECTRON_RUN_AS_NODE), so Windows application control has no separate program to block. The stub
 * and the bundled CLIs get the bundled `engines/` and `rules/`; a CLI from qualor.cliPath gets
 * each of them when the build has it, and the empty folder otherwise. In a trusted workspace
 * qualor.enginesPath replaces the engines folder.
 */
export function serverCommand(input: ServerCommandInput): ServerCommand {
  const win = input.platform === 'win32';
  const api: PathApi = win ? path.win32 : path.posix;
  const bundledJs = api.join(input.extensionPath, 'cli', 'qualor.mjs');
  const bundled = api.join(input.extensionPath, 'bin', win ? 'qualor.exe' : 'qualor');

  const chosen = chooseCli(input, bundledJs, bundled);
  if (!chosen.ok) return chosen;
  const cli = chosen.cli;

  const folder = (name: string, empty: string): string => {
    const own = api.join(input.extensionPath, name);
    return cli !== 'cliPath' || input.exists(own) ? own : api.join(input.storageDir, empty);
  };
  let enginesDir = folder('engines', EMPTY_ENGINES);
  const rulesDir = folder('rules', EMPTY_RULES);
  if (input.trusted && input.enginesPath !== '') {
    const bad = pathProblem(input, input.enginesPath, 'qualor.enginesPath', 'engines');
    if (bad) return bad;
    enginesDir = input.enginesPath;
  }

  const lspArgs = [
    'lsp',
    '--stdio',
    '--engines-dir',
    enginesDir,
    '--rules-dir',
    rulesDir,
    // The editor's Node runs the sonarjs worker; a repository's workspace settings cannot change it,
    // and an untrusted workspace gets none (the engine is then skipped).
    ...(input.trusted ? ['--node', input.nodePath] : []),
    '--log-file',
    input.logFile,
  ];
  const env = lspEnv(input.env);
  const script = input.testStub ?? (cli === 'bundledJs' ? bundledJs : null);
  if (script !== null) {
    env.ELECTRON_RUN_AS_NODE = '1';
    return { ok: true, command: input.nodePath, args: [script, ...lspArgs], env, cli };
  }
  return {
    ok: true,
    command: cli === 'cliPath' ? input.cliPath : bundled,
    args: lspArgs,
    env,
    cli,
  };
}
