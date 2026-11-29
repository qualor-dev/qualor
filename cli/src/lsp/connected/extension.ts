import {
  CancellationTokenSource,
  ErrorCodes,
  LSPErrorCodes,
  ResponseError,
  type CancellationToken,
  type CodeAction,
  type Diagnostic,
} from 'vscode-languageserver';
import { localDiagnostics, type QualorDiagnosticData } from '../diagnostics';
import type { DiagnosticsInput, LspExtension, LspHost } from '../host';
import { ApiError } from './api';
import type { CodeActionAt } from './diagnostic';
import {
  ConnectedMode,
  InvalidParamsError,
  type ConnectedOptions,
  type ConnectedPort,
} from './mode';
import type {
  AiParams,
  BranchIssuesParams,
  RuleDescriptionParams,
  SelectProjectResult,
  SetTokenParams,
  TransitionParams,
} from './protocol';

/** A token's cancellation as an AbortSignal; `stop` removes the listener once the work is done. */
function signalOf(token: CancellationToken): { signal: AbortSignal; stop: () => void } {
  const controller = new AbortController();
  if (token.isCancellationRequested) {
    controller.abort();
    return { signal: controller.signal, stop: () => undefined };
  }
  const listener = token.onCancellationRequested(() => {
    controller.abort();
  });
  return { signal: controller.signal, stop: () => listener.dispose() };
}

const isAbort = (err: unknown): boolean => err instanceof Error && err.name === 'AbortError';

function cancelled(): ResponseError {
  return new ResponseError(LSPErrorCodes.RequestCancelled, 'the request was cancelled');
}

/** What the extension's request handlers answer for an error: a ResponseError, or the error itself. */
function responseErrorOf(err: unknown): unknown {
  if (isAbort(err)) return cancelled();
  if (err instanceof InvalidParamsError) {
    return new ResponseError(ErrorCodes.InvalidParams, err.message);
  }
  return err;
}

/** What a failing diagnostics call logs: the kind and the status, never a message that may hold a token. */
function describe(err: unknown): string {
  if (err instanceof ApiError) return `${err.name} (status ${err.status})`;
  return err instanceof Error ? err.name : 'an error';
}

/** ConnectedMode's view of the plan 3 host. */
export function portOf(host: LspHost): ConnectedPort {
  const { connection } = host;
  return {
    notify(method, params) {
      void connection.sendNotification(method, params);
    },
    selectProject(p, signal) {
      // The client's pick is closed when the bind that asked is aborted.
      const source = new CancellationTokenSource();
      const stop = (): void => source.cancel();
      if (signal.aborted) stop();
      else signal.addEventListener('abort', stop, { once: true });
      return connection
        .sendRequest<SelectProjectResult>('qualor/selectProject', p, source.token)
        .finally(() => {
          signal.removeEventListener('abort', stop);
          source.dispose();
        });
    },
    showMessage(type, message) {
      void connection.sendNotification('window/showMessage', { type, message });
    },
    refreshDiagnostics: () => {
      host.refreshDiagnostics();
    },
    log: host.log,
  };
}

/** Plan 3's LspExtension around a ConnectedMode. */
export function connectedExtension(o: ConnectedOptions = {}): LspExtension {
  let mode: ConnectedMode | null = null;
  let host: LspHost | null = null;

  /** A request handler: the token's signal, errors mapped to what the client expects. */
  const handler =
    <P, R>(run: (params: P, signal: AbortSignal) => Promise<R>) =>
    async (params: P, token: CancellationToken): Promise<R> => {
      const { signal, stop } = signalOf(token);
      try {
        return await run(params, signal);
      } catch (err) {
        throw responseErrorOf(err);
      } finally {
        stop();
      }
    };

  return {
    attach(h) {
      host = h;
      const m = new ConnectedMode(portOf(h), o);
      mode = m;
      const { connection } = h;
      connection.onNotification('qualor/setToken', (p: SetTokenParams) => {
        m.setToken(p);
      });
      connection.onNotification('qualor/refresh', () => {
        m.refresh();
      });
      connection.onRequest(
        'qualor/ruleDescription',
        handler((p: RuleDescriptionParams) => m.ruleDescription(p)),
      );
      connection.onRequest(
        'qualor/transition',
        handler((p: TransitionParams) => m.transition(p)),
      );
      connection.onRequest(
        'qualor/branchIssues',
        handler((p: BranchIssuesParams, signal) => m.branchIssues(p, signal)),
      );
      connection.onRequest(
        'qualor/ai',
        handler((p: AiParams, signal) => m.ai(p, signal)),
      );
      m.foldersChanged(h.folders());
    },

    async diagnostics(input: DiagnosticsInput, token: CancellationToken): Promise<Diagnostic[]> {
      if (mode === null) return input.local === null ? [] : localDiagnostics(input);
      const { signal, stop } = signalOf(token);
      try {
        return await mode.diagnostics(input, signal);
      } catch (err) {
        if (isAbort(err) || token.isCancellationRequested) throw cancelled();
        host?.log.once(
          `connected diagnostics|${describe(err)}`,
          'warn',
          `connected diagnostics failed for ${input.document.relPath}: ${describe(err)}; showing local findings only`,
        );
        return localDiagnostics(input);
      } finally {
        stop();
      }
    },

    codeActions(data: QualorDiagnosticData, at: CodeActionAt): CodeAction[] {
      try {
        return mode?.codeActions(data, at) ?? [];
      } catch {
        return [];
      }
    },

    foldersChanged(folders) {
      mode?.foldersChanged(folders);
    },

    async dispose() {
      await mode?.dispose();
    },
  };
}
