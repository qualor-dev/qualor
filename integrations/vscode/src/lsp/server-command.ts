import path from 'node:path';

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

export type ServerCommand =
  | {
      ok: true;
      command: string;
      args: string[];
      env: Record<string, string>;
      build: 'platform' | 'universal';
    }
  | { ok: false; reason: 'no-cli' | 'inside-workspace' | 'not-absolute'; message: string };

export const EMPTY_ENGINES = 'no-engines';
export const EMPTY_RULES = 'no-rules';

type PathApi = typeof path.posix;

/** Resolves `.` and `..` and strips trailing separators, keeping a root as it is. */
function normalise(api: PathApi, value: string): string {
  const n = api.normalize(value);
  return n !== api.parse(n).root ? n.replace(/[\\/]+$/, '') : n;
}

function isInside(api: PathApi, win: boolean, candidate: string, folder: string): boolean {
  let c = normalise(api, candidate);
  let f = normalise(api, folder);
  if (win) {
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

export function serverCommand(input: ServerCommandInput): ServerCommand {
  const win = input.platform === 'win32';
  const api: PathApi = win ? path.win32 : path.posix;
  const bundled = api.join(input.extensionPath, 'bin', win ? 'qualor.exe' : 'qualor');
  const universal = input.testStub === null && !input.exists(bundled);

  const check = (
    value: string,
    setting: string,
    what: string,
  ): Extract<ServerCommand, { ok: false }> | null => {
    if (!api.isAbsolute(value)) {
      return {
        ok: false,
        reason: 'not-absolute',
        message: `${setting} must be an absolute path.`,
      };
    }
    if (input.workspaceFolders.some((f) => isInside(api, win, value, f))) {
      return {
        ok: false,
        reason: 'inside-workspace',
        message: `${setting} is inside the workspace; Qualor runs only ${what} from outside it.`,
      };
    }
    return null;
  };

  let command: string;
  let enginesDir: string;
  let rulesDir: string;
  if (universal) {
    if (input.cliPath === '') {
      return {
        ok: false,
        reason: 'no-cli',
        message: 'Qualor has no build for this platform. Set qualor.cliPath to a Qualor CLI.',
      };
    }
    const bad = check(input.cliPath, 'qualor.cliPath', 'a CLI');
    if (bad) return bad;
    command = input.cliPath;
    enginesDir = api.join(input.storageDir, EMPTY_ENGINES);
    rulesDir = api.join(input.storageDir, EMPTY_RULES);
  } else {
    command = bundled;
    enginesDir = api.join(input.extensionPath, 'engines');
    rulesDir = api.join(input.extensionPath, 'rules');
    if (input.trusted && input.enginesPath !== '') {
      const bad = check(input.enginesPath, 'qualor.enginesPath', 'engines');
      if (bad) return bad;
      enginesDir = input.enginesPath;
    }
  }

  const lspArgs = [
    'lsp',
    '--stdio',
    '--engines-dir',
    enginesDir,
    '--rules-dir',
    rulesDir,
    '--log-file',
    input.logFile,
  ];
  const env = lspEnv(input.env);
  if (input.testStub !== null) {
    env.ELECTRON_RUN_AS_NODE = '1';
    return {
      ok: true,
      command: input.nodePath,
      args: [input.testStub, ...lspArgs],
      env,
      build: 'platform',
    };
  }
  return {
    ok: true,
    command,
    args: lspArgs,
    env,
    build: universal ? 'universal' : 'platform',
  };
}
