import type * as vscode from 'vscode';
import { redactSecrets } from './redact';

function part(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value instanceof Error) return value.stack ?? `${value.name}: ${value.message}`;
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

/** One line from a log call and its arguments, as text, so nothing reaches the channel unredacted. */
function line(message: string | Error, args: readonly unknown[]): string {
  return redactSecrets([message, ...args].map(part).join(' '));
}

/**
 * E15: the output channel the language client writes to, its trace included. Every write passes
 * `redactSecrets` first; with `keep` (test mode) the redacted text is also kept for `text()`.
 */
export class RedactingChannel implements vscode.LogOutputChannel {
  private kept = '';

  constructor(
    private readonly inner: vscode.LogOutputChannel,
    private readonly keep: boolean,
  ) {}

  get name(): string {
    return this.inner.name;
  }

  get logLevel(): vscode.LogLevel {
    return this.inner.logLevel;
  }

  get onDidChangeLogLevel(): vscode.Event<vscode.LogLevel> {
    return this.inner.onDidChangeLogLevel;
  }

  /** What was written, redacted; empty unless the channel keeps its text. */
  text(): string {
    return this.kept;
  }

  append(value: string): void {
    const text = redactSecrets(value);
    this.remember(text);
    this.inner.append(text);
  }

  appendLine(value: string): void {
    const text = redactSecrets(value);
    this.remember(`${text}\n`);
    this.inner.appendLine(text);
  }

  replace(value: string): void {
    const text = redactSecrets(value);
    if (this.keep) this.kept = text;
    this.inner.replace(text);
  }

  clear(): void {
    this.kept = '';
    this.inner.clear();
  }

  trace(message: string, ...args: unknown[]): void {
    const text = line(message, args);
    this.remember(`${text}\n`);
    this.inner.trace(text);
  }

  debug(message: string, ...args: unknown[]): void {
    const text = line(message, args);
    this.remember(`${text}\n`);
    this.inner.debug(text);
  }

  info(message: string, ...args: unknown[]): void {
    const text = line(message, args);
    this.remember(`${text}\n`);
    this.inner.info(text);
  }

  warn(message: string, ...args: unknown[]): void {
    const text = line(message, args);
    this.remember(`${text}\n`);
    this.inner.warn(text);
  }

  error(error: string | Error, ...args: unknown[]): void {
    const text = line(error, args);
    this.remember(`${text}\n`);
    this.inner.error(text);
  }

  show(preserveFocus?: boolean): void;
  show(column?: vscode.ViewColumn, preserveFocus?: boolean): void;
  show(columnOrPreserveFocus?: vscode.ViewColumn | boolean, preserveFocus?: boolean): void {
    if (typeof columnOrPreserveFocus === 'number') {
      this.inner.show(columnOrPreserveFocus, preserveFocus);
    } else {
      this.inner.show(columnOrPreserveFocus);
    }
  }

  hide(): void {
    this.inner.hide();
  }

  dispose(): void {
    this.inner.dispose();
  }

  private remember(text: string): void {
    if (this.keep) this.kept += text;
  }
}
