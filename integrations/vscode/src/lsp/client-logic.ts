import type { ServerCommand } from './server-command';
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

/** E11: why an initialized LSP is refused, or null. Only the universal build (qualor.cliPath) is checked. */
export function versionRefusal(i: {
  build: 'platform' | 'universal';
  expectVersion: string | null;
  serverVersion: string | undefined;
}): string | null {
  if (i.build !== 'universal' || i.expectVersion === null) return null;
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
    running.build === next.build &&
    running.args.length === next.args.length &&
    running.args.every((arg, i) => arg === next.args[i])
  );
}
