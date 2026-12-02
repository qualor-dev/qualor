import path from 'node:path';
import type { CliKind, ServerCommand } from './server-command';
import { versionMismatch } from './version-check';

/** The decisions of QualorClient, kept free of VS Code so unit tests can run them. */

export const STOPPED_AFTER_CRASHES = "Qualor's analysis stopped after it crashed 5 times.";
export const QUALOR_SECTION = 'qualor';

export interface ConfigurationItemLike {
  scopeUri?: string;
  section?: string;
}

/** The items the default handler answers: every section but `qualor`, in request order. */
export function otherSections<T extends ConfigurationItemLike>(items: readonly T[]): T[] {
  return items.filter((item) => item.section !== QUALOR_SECTION);
}

/**
 * The workspace/configuration answer: section `qualor` from settingsFor(scopeUri), every other
 * item from `answered`, the default handler's answer to otherSections(items), in the same order.
 */
export function mergeConfiguration(
  items: readonly ConfigurationItemLike[],
  answered: readonly unknown[],
  settingsFor: (scopeUri: string | undefined) => unknown,
): unknown[] {
  let k = 0;
  return items.map((item) =>
    item.section === QUALOR_SECTION ? settingsFor(item.scopeUri) : (answered[k++] ?? null),
  );
}

/** E11: why an initialized LSP is refused, or null. Only a CLI from qualor.cliPath is checked, on any build. */
export function versionRefusal(i: {
  cli: CliKind;
  expectVersion: string | null;
  serverVersion: string | undefined;
}): string | null {
  if (i.cli !== 'cliPath' || i.expectVersion === null) return null;
  return versionMismatch(i.expectVersion, i.serverVersion);
}

/**
 * What a closed connection means. A client that is no longer the current one, or a close after a
 * stop, is ignored and not counted as a crash; otherwise the restart budget decides.
 */
export function closeAction(i: {
  current: boolean;
  stopped: boolean;
  policy: { onClosed(): 'restart' | 'stop' };
}): 'ignore' | 'restart' | 'stop' {
  if (!i.current || i.stopped) return 'ignore';
  return i.policy.onClosed();
}

/**
 * Whether a new launch command starts the same LSP as the one in use (null: none yet). The
 * environment is the editor's own and is not compared; a refusal compares by its message.
 */
export function sameLaunch(running: ServerCommand | null, next: ServerCommand): boolean {
  if (running === null) return false;
  if (!running.ok || !next.ok) {
    return !running.ok && !next.ok && running.message === next.message;
  }
  return (
    running.command === next.command &&
    running.cli === next.cli &&
    running.args.length === next.args.length &&
    running.args.every((arg, i) => arg === next.args[i])
  );
}

/**
 * Whether the LSP must restart for a new launch command. `next` builds it and throws when a folder
 * it names cannot be created: that is logged (the message only) and counts as no change, so the
 * running LSP keeps the command it started with.
 */
export function launchChanged(
  running: ServerCommand | null,
  next: () => ServerCommand,
  log: (line: string) => void,
): boolean {
  let command: ServerCommand;
  try {
    command = next();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    log(`Qualor did not apply the changed settings: ${message}`);
    return false;
  }
  return !sameLaunch(running, command);
}

/**
 * What to tell the person when `qualor lsp` itself cannot start because Windows (Smart App
 * Control or an application control policy) refuses the program: a spawn that fails with UNKNOWN
 * although the file exists. Null for any other failure, and for the bundled JavaScript CLI and the
 * test stub, whose program is the editor's own runtime.
 */
export function blockedStartMessage(
  error: unknown,
  launch: { command: string; cli: CliKind },
  platform: NodeJS.Platform,
  exists: (p: string) => boolean,
): string | null {
  const { command, cli } = launch;
  if (cli === 'bundledJs' || cli === 'stub') return null;
  if (platform !== 'win32' || !exists(command)) return null;
  const code = (error as { code?: unknown } | null | undefined)?.code;
  let text = '';
  if (error instanceof Error) text = error.message;
  else if (typeof error === 'string') text = error;
  const unknown = code === 'UNKNOWN' || code === 'EUNKNOWN' || /spawn E?UNKNOWN/.test(text);
  if (!unknown) return null;
  return `Windows blocked ${path.win32.basename(command)} (Smart App Control or an application control policy), so Qualor does not run in this editor.`;
}
