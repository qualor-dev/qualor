import { appendFileSync, closeSync, openSync, renameSync, statSync } from 'node:fs';
import { REDACTED } from '@qualor/shared';
import { CliError, EXIT } from '../errors';
import { LOG_LEVELS, type Logger, type LogLevel } from '../log';
import { maskSecrets, prepareSecrets } from '../review/redact';

export const LOG_FILE_MAX_BYTES = 10 * 1024 * 1024;
export const MAX_LOG_SECRETS = 1_000;
const MAX_LINE_CHARS = 2_000;
const MIN_SECRET_CHARS = 8;

const QUALOR_TOKEN = /qlr_(?:pat|prj|oat|ort|oac)_[0-9A-Za-z]+/g;
const AUTHORIZATION = /(authorization["']?\s*[:=]\s*)("[^"]*"?|'[^']*'?|[^\r\n]*)/gi;
const BEARER = /(bearer\s+)[^\s"',;]+/gi;
/* eslint-disable no-control-regex */
const CSI = /(?:\u001b\[|\u009b)[0-?]*[ -/]*[@-~]/g;
const WHITESPACE_CONTROL = /[\t\r\n]/g;
const DROPPED = /[\u0000-\u001f\u007f-\u009f]|\p{Cf}/gu;
/* eslint-enable no-control-regex */

/** ANSI sequences and control and invisible characters removed, tab and line ends as spaces: done before masking so no control character can split a secret. */
function normalise(text: string): string {
  return text.replace(CSI, '').replace(WHITESPACE_CONTROL, ' ').replace(DROPPED, '');
}

/**
 * Masks registered secrets, qlr_xxx_ tokens, Bearer values and Authorization values; strips control
 * characters; at most 2 000 characters. Order: normalise, mask, then cut (a cut never leaves half a
 * secret). Accepted residual: a token split by a whitespace control (tab, CR) leaves the part after
 * it readable.
 */
export function maskLogLine(line: string, secrets: readonly string[]): string {
  return maskWithPrepared(line, prepareSecrets(secrets.map(normalise)));
}

/** `maskLogLine` with secrets already normalised and prepared (LspLog caches them). */
function maskWithPrepared(line: string, prepared: readonly string[]): string {
  const masked = maskSecrets(normalise(line), prepared)
    .text.replace(QUALOR_TOKEN, REDACTED)
    .replace(AUTHORIZATION, `$1${REDACTED}`)
    .replace(BEARER, `$1${REDACTED}`);
  return masked.slice(0, MAX_LINE_CHARS);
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
  /** addPinnedSecrets': never evicted, not counted against MAX_LOG_SECRETS. */
  private pinned: string[] = [];
  private prepared: string[] | null = null;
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

  /** Texts the engines found: the newest MAX_LOG_SECRETS are masked. */
  addSecrets(texts: readonly string[]): void {
    const usable = texts.filter((x) => x.length >= MIN_SECRET_CHARS);
    if (usable.length === 0) return;
    this.secrets = [...new Set([...this.secrets, ...usable])].slice(-MAX_LOG_SECRETS);
    this.prepared = null;
  }

  /**
   * Texts masked for the rest of the session, whatever the engines find later (access tokens):
   * kept apart from addSecrets', never evicted and not counted against MAX_LOG_SECRETS.
   */
  addPinnedSecrets(texts: readonly string[]): void {
    const usable = texts.filter((x) => x.length >= MIN_SECRET_CHARS);
    if (usable.length === 0) return;
    this.pinned = [...new Set([...this.pinned, ...usable])];
    this.prepared = null;
  }

  once(key: string, level: LogLevel, message: string): void {
    if (this.seen.has(key) || this.closed || !this.wanted(level)) return;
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

  private preparedSecrets(): string[] {
    return (this.prepared ??= prepareSecrets([...this.pinned, ...this.secrets].map(normalise)));
  }

  private wanted(level: LogLevel): boolean {
    if (level === 'warn' || level === 'error') return true;
    return LOG_LEVELS.indexOf(level) <= LOG_LEVELS.indexOf(this.level);
  }

  private emit(level: LogLevel, message: string): void {
    if (this.closed || !this.wanted(level)) return;
    let line: string;
    try {
      line = maskWithPrepared(message, this.preparedSecrets());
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
          maskWithPrepared(
            `log file write failed: ${(e as Error).message}`,
            this.preparedSecrets(),
          ),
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
          maskWithPrepared(
            `log file rotation failed: ${(e as Error).message}`,
            this.preparedSecrets(),
          ),
        );
      }
    }
  }
}
