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
