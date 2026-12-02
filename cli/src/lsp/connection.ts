import {
  createProtocolConnection,
  StreamMessageReader,
  StreamMessageWriter,
  type Logger,
} from 'vscode-languageserver-protocol/node';
import {
  createConnection,
  ProposedFeatures,
  type Connection,
  type InitializeParams,
  type WatchDog,
} from 'vscode-languageserver';
import type { Logger as CliLogger } from '../log';

export interface LspConnection {
  connection: Connection;
  /** 0 after shutdown + exit; 1 on exit without shutdown, input end/close, or the parent pid gone. */
  exited: Promise<0 | 1>;
  shutdownReceived(): boolean;
  /**
   * Ends the protocol connection, clears the parent check and destroys the input stream. After
   * this nothing of the connection keeps the event loop alive. Idempotent.
   */
  dispose(): void;
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    // EPERM: the process exists but is not ours.
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/**
 * The protocol library's own lines (a handler that failed with its message, a malformed message
 * echoed whole, a reply it cannot write) go to `log`, which masks them like every other line,
 * never unmasked to the client console. Its `log` level is our debug. Never throws: from a handler
 * that finishes after the session ended, a throw became an unhandled rejection, which ends the
 * process.
 */
function libraryLogger(log: CliLogger): Logger {
  const safe =
    (write: (message: string) => void) =>
    (message: string): void => {
      try {
        write(message);
      } catch {
        // The connection is gone; there is no one left to tell.
      }
    };
  return {
    error: safe((m) => log.error(m)),
    warn: safe((m) => log.warn(m)),
    info: safe((m) => log.info(m)),
    log: safe((m) => log.debug(m)),
  };
}

/**
 * The server connection of `qualor lsp` (design §7.8). Built on the common entry of
 * vscode-languageserver with our own watchdog: the `node` entry arms an import-time exit timer and
 * calls `process.exit`, which a library embedded in the CLI must not do. Every way the session can
 * end resolves `exited` instead.
 */
export function createLspConnection(o: {
  input: NodeJS.ReadableStream;
  output: NodeJS.WritableStream;
  /** Where the protocol library's own lines go (the session's LspLog). */
  log: CliLogger;
  parentCheckMs?: number;
  isAlive?: (pid: number) => boolean;
}): LspConnection {
  const isAlive = o.isAlive ?? processAlive;
  const parentCheckMs = o.parentCheckMs ?? 3000;
  // The promise's resolver, kept on an object: a bare `let` is narrowed to its no-op initialiser.
  const exitSignal: { resolve: (code: 0 | 1) => void } = { resolve: () => undefined };
  const exited = new Promise<0 | 1>((resolve) => {
    exitSignal.resolve = resolve;
  });
  const resolveExit = (code: 0 | 1): void => exitSignal.resolve(code);
  let timer: NodeJS.Timeout | undefined;
  const stopTimer = (): void => {
    if (timer !== undefined) clearInterval(timer);
    timer = undefined;
  };

  const watchDog: WatchDog = {
    shutdownReceived: false,
    initialize(params: InitializeParams): void {
      const pid = params.processId;
      if (typeof pid !== 'number' || timer !== undefined) return;
      timer = setInterval(() => {
        if (!isAlive(pid)) {
          stopTimer();
          resolveExit(1);
        }
      }, parentCheckMs);
      timer.unref();
    },
    exit(code: number): void {
      stopTimer();
      resolveExit(code === 0 ? 0 : 1);
    },
  };

  const connection = createConnection(
    // Not the client console the library hands in: it sends every line to the client unmasked.
    () =>
      createProtocolConnection(
        new StreamMessageReader(o.input),
        new StreamMessageWriter(o.output),
        libraryLogger(o.log),
      ),
    watchDog,
    ProposedFeatures.all,
  );

  const onEnd = (): void => {
    stopTimer();
    resolveExit(watchDog.shutdownReceived ? 0 : 1);
  };
  o.input.on('end', onEnd);
  o.input.on('close', onEnd);

  return {
    connection,
    exited,
    shutdownReceived: () => watchDog.shutdownReceived,
    dispose(): void {
      stopTimer();
      o.input.removeListener('end', onEnd);
      o.input.removeListener('close', onEnd);
      connection.dispose();
      (o.input as { destroy?: () => void }).destroy?.();
    },
  };
}
