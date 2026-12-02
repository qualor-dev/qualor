/** The few editor dialogs the sign-in flow needs; the extension implements them with `vscode.window`. */
export interface Prompts {
  inputBox(o: {
    prompt: string;
    placeHolder?: string;
    password?: boolean;
    value?: string;
    validate?: (v: string) => string | null;
  }): Promise<string | undefined>;
  quickPick<T extends { label: string }>(
    items: readonly T[],
    o: { placeHolder: string },
  ): Promise<T | undefined>;
  /** A modal question. */
  confirm(message: string, detail: string, action: string): Promise<boolean>;
  choose<T extends string>(message: string, actions: readonly T[]): Promise<T | undefined>;
  info(message: string): void;
  error(message: string): void;
  openExternal(url: string): Promise<boolean>;
  /** A cancellable progress notification: 'cancelled' when the user cancels it. */
  progress<T>(title: string, task: (signal: AbortSignal) => Promise<T>): Promise<T | 'cancelled'>;
}

/**
 * The one Prompts object every flow gets. `set` changes what it forwards to (the integration
 * tests' fakes), so objects built earlier never hold a stale implementation.
 */
export class PromptsRef implements Prompts {
  constructor(private current: Prompts) {}

  set(prompts: Prompts): void {
    this.current = prompts;
  }

  inputBox(o: Parameters<Prompts['inputBox']>[0]): Promise<string | undefined> {
    return this.current.inputBox(o);
  }

  quickPick<T extends { label: string }>(
    items: readonly T[],
    o: { placeHolder: string },
  ): Promise<T | undefined> {
    return this.current.quickPick(items, o);
  }

  confirm(message: string, detail: string, action: string): Promise<boolean> {
    return this.current.confirm(message, detail, action);
  }

  choose<T extends string>(message: string, actions: readonly T[]): Promise<T | undefined> {
    return this.current.choose(message, actions);
  }

  info(message: string): void {
    this.current.info(message);
  }

  error(message: string): void {
    this.current.error(message);
  }

  openExternal(url: string): Promise<boolean> {
    return this.current.openExternal(url);
  }

  progress<T>(title: string, task: (signal: AbortSignal) => Promise<T>): Promise<T | 'cancelled'> {
    return this.current.progress(title, task);
  }
}

/** The part of vscode.CancellationToken that runCancellable uses. */
export interface CancellationLike {
  readonly isCancellationRequested: boolean;
  onCancellationRequested(listener: () => void): { dispose(): void };
}

/**
 * Runs `task` with an AbortSignal that aborts when `token` is cancelled (the user cancelled the
 * progress notification). Then it answers 'cancelled' at once, without waiting for the task.
 */
export function runCancellable<T>(
  task: (signal: AbortSignal) => Promise<T>,
  token: CancellationLike,
): Promise<T | 'cancelled'> {
  const controller = new AbortController();
  const subscription = token.onCancellationRequested(() => {
    controller.abort();
  });
  if (token.isCancellationRequested) controller.abort();
  const cancelled = new Promise<'cancelled'>((resolve) => {
    if (controller.signal.aborted) resolve('cancelled');
    else controller.signal.addEventListener('abort', () => resolve('cancelled'), { once: true });
  });
  // An async wrapper runs the task now, as a plain call would, and turns a synchronous throw into a rejection.
  const running = (async (): Promise<T> => task(controller.signal))();
  // A task that fails after the cancel was answered is not an unhandled rejection.
  running.catch(() => undefined);
  return Promise.race([running, cancelled]).finally(() => {
    subscription.dispose();
  });
}
