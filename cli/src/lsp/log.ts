import { appendFileSync, closeSync, openSync, renameSync, statSync } from 'node:fs';
import { REDACTED } from '@qualor/shared';
import { CliError, EXIT } from '../errors';
import { LOG_LEVELS, type Logger, type LogLevel } from '../log';
import { maskSecrets, prepareSecrets } from '../review/redact';
import { clean } from '../server/http';

export const LOG_FILE_MAX_BYTES = 10 * 1024 * 1024;
export const MAX_LOG_SECRETS = 1_000;
const MAX_LINE_CHARS = 2_000;
/** `clean` cuts at 500 characters, so a line goes through it in pieces. */
const CLEAN_PIECE = 400;

const QUALOR_TOKEN = /qlr_(?:pat|prj|oat|ort|oac)_[0-9A-Za-z]+/g;
const AUTHORIZATION = /(authorization\s*[:=]\s*)[^\r\n]*/gi;
const BEARER = /(bearer\s+)[^\s"',;]+/gi;

/** Masks registered secrets, qlr_xxx_ tokens, Bearer values and Authorization values; strips control characters; at most 2 000 characters. */
export function maskLogLine(line: string, secrets: readonly string[]): string {
  let text = maskSecrets(line, prepareSecrets(secrets)).text;
  text = text
    .replace(QUALOR_TOKEN, REDACTED)
    .replace(AUTHORIZATION, `$1${REDACTED}`)
    .replace(BEARER, `$1${REDACTED}`);
  const pieces = text.match(new RegExp(`[^ ]{1,${CLEAN_PIECE}}| `, 'g')) ?? [];
  return pieces
    .map((p) => (p === ' ' ? p : clean(p)))
    .join('')
    .slice(0, MAX_LINE_CHARS);
}

type Sender = (level: LogLevel, line: string) => void;

export class LspLog implements Logger {
  readonly level: LogLevel;
  private readonly file: string | null;
  private readonly now: () => Date;
  private fd: number | null = null;
  private size = 0;
  private send: Sender | null = null;
  private secrets: string[] = [];
  private readonly seen = new Set<string>();
  private closed = false;
  private rotationFailed = false;
  private writeFailed = false;

  /** Throws CliError(EXIT.USAGE) when `file` cannot be opened for appending (mode 0600). */
  constructor(o: { level: LogLevel; file: string | null; now?: () => Date }) {
    this.level = o.level;
    this.file = o.file;
    this.now = o.now ?? (() => new Date());
    if (o.file !== null) {
      try {
        this.fd = openSync(o.file, 'a', 0o600);
        this.size = statSync(o.file).size;
      } catch (e) {
        throw new CliError(
          EXIT.USAGE,
          `cannot open the log file ${o.file} for appending: ${(e as Error).message}`,
        );
      }
    }
  }

  error(m: string): void {
    this.emit('error', m);
  }
  warn(m: string): void {
    this.emit('warn', m);
  }
  info(m: string): void {
    this.emit('info', m);
  }
  debug(m: string): void {
    this.emit('debug', m);
  }

  /** window/logMessage from now on (warn and error always, info and debug at their level). */
  attach(send: Sender): void {
    this.send = send;
  }

  addSecrets(texts: readonly string[]): void {
    const usable = prepareSecrets(texts.filter((t) => t !== ''));
    if (usable.length === 0) return;
    const merged = [...new Set([...this.secrets, ...usable])];
    this.secrets = merged.slice(-MAX_LOG_SECRETS);
  }

  once(key: string, level: LogLevel, message: string): void {
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.emit(level, message);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.closeFd();
  }

  private closeFd(): void {
    if (this.fd === null) return;
    try {
      closeSync(this.fd);
    } catch {
      // Nothing is left to do with a descriptor that will not close.
    }
    this.fd = null;
  }

  private wanted(level: LogLevel): boolean {
    if (level === 'warn' || level === 'error') return true;
    return LOG_LEVELS.indexOf(level) <= LOG_LEVELS.indexOf(this.level);
  }

  private emit(level: LogLevel, message: string): void {
    if (this.closed || !this.wanted(level)) return;
    let line: string;
    try {
      line = maskLogLine(message, this.secrets);
    } catch {
      return;
    }
    this.toFile(level, line);
    this.forward(level, line);
  }

  private forward(level: LogLevel, line: string): void {
    try {
      this.send?.(level, line);
    } catch {
      // A failing client connection never reaches the caller.
    }
  }

  private toFile(level: LogLevel, line: string): void {
    if (this.fd === null) return;
    const text = `${this.now().toISOString()} ${level.toUpperCase()} ${line}\n`;
    const bytes = Buffer.byteLength(text);
    if (this.size + bytes > LOG_FILE_MAX_BYTES) this.rotate();
    try {
      appendFileSync(this.fd, text);
      this.size += bytes;
    } catch (e) {
      if (!this.writeFailed) {
        this.writeFailed = true;
        this.forward(
          'warn',
          maskLogLine(`log file write failed: ${(e as Error).message}`, this.secrets),
        );
      }
    }
  }

  private rotate(): void {
    if (this.file === null) return;
    try {
      this.closeFd();
      renameSync(this.file, `${this.file}.1`);
      this.fd = openSync(this.file, 'a', 0o600);
      this.size = 0;
    } catch (e) {
      try {
        this.fd = openSync(this.file, 'a', 0o600);
        this.size = statSync(this.file).size;
      } catch {
        this.fd = null;
      }
      if (!this.rotationFailed) {
        this.rotationFailed = true;
        this.forward(
          'warn',
          maskLogLine(`log file rotation failed: ${(e as Error).message}`, this.secrets),
        );
      }
    }
  }
}
