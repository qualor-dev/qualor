import type { Prompts } from '../../src/ui/prompts';

interface Call {
  method: string;
  args: unknown[];
}

/** Queued answers per method (an empty queue answers undefined or false) and every call recorded. */
export class FakePrompts implements Prompts {
  readonly calls: Call[] = [];
  readonly infos: string[] = [];
  readonly errors: string[] = [];
  readonly opened: string[] = [];
  readonly progressTitles: string[] = [];
  readonly inputAnswers: Array<string | undefined> = [];
  readonly chooseAnswers: Array<string | undefined> = [];
  readonly confirmAnswers: boolean[] = [];
  /** Queued quickPick answers: the index of the item to pick (undefined, or an empty queue, dismisses). */
  readonly quickPickIndexes: Array<number | undefined> = [];
  /** When set, choose() answers after it: plays what the user does while the question is shown. */
  onChoose: ((message: string, actions: readonly string[]) => Promise<void>) | null = null;
  /** Called with each URL passed to openExternal: plays the browser. */
  onOpen: (url: string) => void = () => undefined;
  openResult = true;
  /** One entry per progress() call: true aborts its signal and answers cancelled (default false). */
  readonly progressCancels: boolean[] = [];
  /** The signal of each progress() call. */
  readonly progressSignals: AbortSignal[] = [];

  private record(method: string, ...args: unknown[]): void {
    this.calls.push({ method, args });
  }

  callsOf(method: string): unknown[][] {
    return this.calls.filter((c) => c.method === method).map((c) => c.args);
  }

  inputBox(o: Parameters<Prompts['inputBox']>[0]): Promise<string | undefined> {
    this.record('inputBox', o);
    return Promise.resolve(this.inputAnswers.shift());
  }

  quickPick<T extends { label: string }>(items: readonly T[]): Promise<T | undefined> {
    this.record('quickPick', items);
    const at = this.quickPickIndexes.shift();
    return Promise.resolve(at === undefined ? undefined : items[at]);
  }

  confirm(message: string, detail: string, action: string): Promise<boolean> {
    this.record('confirm', message, detail, action);
    return Promise.resolve(this.confirmAnswers.shift() ?? false);
  }

  choose<T extends string>(message: string, actions: readonly T[]): Promise<T | undefined> {
    this.record('choose', message, actions);
    const answer = (): T | undefined => this.chooseAnswers.shift() as T | undefined;
    if (this.onChoose === null) return Promise.resolve(answer());
    return this.onChoose(message, actions).then(answer);
  }

  info(message: string): void {
    this.infos.push(message);
  }

  error(message: string): void {
    this.errors.push(message);
  }

  openExternal(url: string): Promise<boolean> {
    this.opened.push(url);
    if (this.openResult) this.onOpen(url);
    return Promise.resolve(this.openResult);
  }

  async progress<T>(
    title: string,
    task: (signal: AbortSignal) => Promise<T>,
  ): Promise<T | 'cancelled'> {
    this.progressTitles.push(title);
    const controller = new AbortController();
    this.progressSignals.push(controller.signal);
    const running = task(controller.signal);
    if (this.progressCancels.shift() === true) {
      controller.abort();
      await running.catch(() => undefined);
      return 'cancelled';
    }
    return running;
  }
}
