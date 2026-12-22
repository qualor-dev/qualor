import { EXIT, type ExitCode } from '../errors';
import type { CliIO } from '../io';
import { formatClaudeHookOutput } from './format';
import type { HookStdin } from './types';

/** GitHub Copilot shows the person a hook's stderr when it exits 2, and the agent still stops. */
const COPILOT_NOTICE_EXIT: ExitCode = 2;

/**
 * Whether GitHub Copilot runs this `claude-hook`: it does not show `systemMessage`. An agent started
 * from Copilot's shell inherits the variable but sends no `stop_reason`, and there exit 2 would
 * block the stop.
 */
export function noticeByExitCode(
  env: Readonly<Record<string, string | undefined>>,
  stdin: HookStdin,
): boolean {
  return env['COPILOT_CLI'] === '1' && stdin.stop_reason !== undefined;
}

/** Lets the agent stop and tells the person something, in the way their agent shows it. */
export function writeClaudeHookNotice(io: CliIO, stdin: HookStdin, message: string): ExitCode {
  if (noticeByExitCode(io.env, stdin)) {
    io.stderr(`${message}\n`);
    return COPILOT_NOTICE_EXIT;
  }
  const out = formatClaudeHookOutput({ action: 'allow', systemMessage: message });
  if (out !== '') io.stdout(`${out}\n`);
  return EXIT.OK;
}
