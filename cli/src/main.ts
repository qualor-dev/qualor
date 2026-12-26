import { parseCommandLine, USAGE } from './args';
import { formatOpenhandsHookOutput } from './check/format';
import { writeClaudeHookNotice } from './check/hook-host';
import { parseHookStdin, runHookInit } from './check/hooks';
import { runEnginesInstall } from './check/install-engines';
import { readHookStdin, runCheck } from './check/run';
import type { HookStdin } from './check/types';
import { runFix } from './commands/fix';
import { runImportSonarqube } from './commands/import-sonarqube';
import { runUploadSbom } from './commands/upload-sbom';
import { runValidate } from './commands/validate';
import { runVersion } from './commands/version';
import { consumeTokenFd, consumeTokenFdAtStartUp } from './config/token-fd';
import { runDotnetAbort } from './dotnet/abort';
import { runDotnetBegin } from './dotnet/begin';
import { runDotnetEnd } from './dotnet/end';
import { CliError, EXIT, type ExitCode } from './errors';
import type { CliIO } from './io';
import { createLogger, parseLogLevel, type Logger, type LogLevel } from './log';
import { connectedExtension } from './lsp/connected/extension';
import { gitProbe } from './lsp/connected/git';
import { runLsp } from './lsp/run';
import { maskSecrets, prepareSecrets, redactLongText } from './review/redact';
import { runScan } from './scan/run';

type HookFormat = 'claude-hook' | 'openhands-hook';

function parseHookFormatValue(val: string): HookFormat | null {
  return val === 'claude-hook' || val === 'openhands-hook' ? val : null;
}

function detectHookFormat(argv: readonly string[]): HookFormat | null {
  if (argv[0] !== 'check') return null;
  let detected: HookFormat | null = null;
  let i = 1;
  while (i < argv.length) {
    const arg = argv[i];
    if (arg === undefined || arg === '--') break;
    if (arg === '--format') {
      const val = argv[i + 1];
      if (val !== undefined && !val.startsWith('-')) {
        detected = parseHookFormatValue(val);
        i += 2;
        continue;
      }
    } else if (arg.startsWith('--format=')) {
      detected = parseHookFormatValue(arg.slice('--format='.length));
    }
    i += 1;
  }
  return detected;
}

function scrubHookWarning(raw: string, env: CliIO['env']): string {
  const withoutUsage = raw.replace(/\n\nUsage:[\s\S]*$/, '').trim();
  const rawSecrets: string[] = [];
  if (typeof env['QUALOR_TOKEN'] === 'string') rawSecrets.push(env['QUALOR_TOKEN']);
  try {
    const fdToken = consumeTokenFd(env);
    if (fdToken !== null) rawSecrets.push(fdToken);
  } catch {
    // Ignore unreadable token descriptor when formatting a fail-open warning.
  }
  const masks = prepareSecrets(rawSecrets);
  const masked = masks.length > 0 ? maskSecrets(withoutUsage, masks).text : withoutUsage;
  const cleaned = redactLongText(masked).text;
  return `Qualor check failed (failing open): ${cleaned}`;
}

/** Hook output is read by the agent and the person: engine progress lines do not belong there. */
export function startLogLevel(argv: readonly string[], env: CliIO['env']): LogLevel {
  const set = env['QUALOR_LOG_LEVEL'];
  const isSet = set !== undefined && set.trim() !== '';
  return !isSet && detectHookFormat(argv) !== null ? 'warn' : parseLogLevel(set);
}

async function dispatch(
  argv: readonly string[],
  io: CliIO,
  log: Logger,
  hookInput: string,
): Promise<ExitCode> {
  const command = parseCommandLine(argv);
  switch (command.name) {
    case 'help':
      io.stdout(USAGE);
      return EXIT.OK;
    case 'version':
      return await runVersion(io);
    case 'validate':
      return runValidate(command, io, log);
    case 'scan':
      return await runScan(command.flags, io, log);
    case 'check':
      return await runCheck(command.flags, io, log, { readStdin: async () => hookInput });
    case 'engines-install':
      return await runEnginesInstall(command.flags, io, log);
    case 'hook-init':
      return await runHookInit(command.flags, io, log);
    case 'import-sonarqube':
      return await runImportSonarqube(command.flags, io, log);
    case 'upload-sbom':
      return await runUploadSbom(command.flags, io, log);
    case 'fix':
      return await runFix(command.flags, io, log);
    case 'dotnet-begin':
      return runDotnetBegin(
        command.config === undefined ? {} : { config: command.config },
        io,
        log,
      );
    case 'dotnet-end':
      return await runDotnetEnd(command.flags, io, log);
    case 'dotnet-abort':
      return runDotnetAbort(io, log);
    case 'lsp':
      return await runLsp(command.flags, io, log, {
        extension: connectedExtension({ git: gitProbe(io.env) }),
      });
  }
}

function failOpenHook(
  hookFormat: HookFormat,
  stdin: HookStdin,
  err: unknown,
  io: CliIO,
  log: Logger,
): ExitCode {
  const detail = err instanceof Error ? err.message : String(err);
  const message = scrubHookWarning(detail, io.env);
  if (err instanceof Error && err.stack !== undefined) log.debug(err.stack);
  if (hookFormat === 'claude-hook') return writeClaudeHookNotice(io, stdin, message);
  const out = formatOpenhandsHookOutput({ action: 'allow', warning: message });
  if (out.stderr !== '') io.stderr(out.stderr);
  return EXIT.OK;
}

/** The whole CLI. No globals: tests call it with a captured `CliIO`. */
export async function main(argv: readonly string[], io: CliIO): Promise<ExitCode> {
  let log = createLogger('info', io.stderr);
  const hookFormat = detectHookFormat(argv);
  let hookInput = '';
  try {
    // The scanner image hands the token over on a descriptor: closed before any command runs.
    consumeTokenFdAtStartUp(io.env);
    // Read first: how to show a notice, also one about a bad flag, depends on the agent.
    if (hookFormat !== null) hookInput = await readHookStdin();
    log = createLogger(startLogLevel(argv, io.env), io.stderr);
    return await dispatch(argv, io, log, hookInput);
  } catch (err) {
    if (hookFormat !== null) {
      return failOpenHook(hookFormat, parseHookStdin(hookInput), err, io, log);
    }
    if (err instanceof CliError) {
      log.error(err.message);
      return err.exitCode;
    }
    // Ruling C14: an unexpected failure exits 4; the stack is only useful with debug logging.
    log.error(`internal error: ${err instanceof Error ? err.message : String(err)}`);
    if (err instanceof Error && err.stack !== undefined) log.debug(err.stack);
    return EXIT.SERVER;
  }
}
