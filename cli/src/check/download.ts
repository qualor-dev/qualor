import { createHash } from 'node:crypto';
import { createWriteStream, mkdirSync, rmSync } from 'node:fs';
import type { IncomingHttpHeaders } from 'node:http';
import type net from 'node:net';
import path from 'node:path';
import { trimChars } from '@qualor/shared';
import { VERSION } from '../index';
import { isLoopback, openConnection } from '../server/raw-http';

export const RELEASE_HOST_ALLOWLIST: ReadonlySet<string> = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);
export const DEFAULT_DOWNLOAD_TIMEOUT_MS = 120_000;
/**
 * The limit for one connection (TCP, the proxy's answer and TLS): a runner whose firewall drops
 * packets learns in seconds that there is no download, not after the whole deadline.
 */
export const CONNECT_TIMEOUT_MS = 15_000;
export const MAX_DOWNLOAD_BYTES = 300 * 1024 * 1024;

const MAX_REDIRECT_HOPS = 5;
const MAX_HEAD_BYTES = 64 * 1024;
const MAX_INFORMATIONAL = 8;
const MAX_CHUNK_LINE = 1024;
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const STATUS_LINE = /^HTTP\/1\.[01] (\d{3})(?: [^\r\n]*)?$/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export interface DownloadOptions {
  url: URL;
  destPath: string;
  maxBytes?: number;
  timeoutMs?: number;
  /** At most `CONNECT_TIMEOUT_MS` by default; `timeoutMs` still bounds the whole download. */
  connectTimeoutMs?: number;
  ca?: string[];
  env?: Readonly<Record<string, string | undefined>>;
  allowedHosts?: ReadonlySet<string>;
  allowLoopbackHttp?: boolean;
  signal?: AbortSignal;
}

export class DownloadError extends Error {
  override name = 'DownloadError';
}

function validFieldValue(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c === 0x09) continue;
    if (c < 0x20 || c === 0x7f || c > 0xff) return false;
  }
  return true;
}

function normalizedHost(url: URL): string {
  return url.hostname.replace(/^\[(.*)\]$/, '$1').toLowerCase();
}

function validateDownloadUrl(
  url: URL,
  allowedHosts: ReadonlySet<string>,
  allowLoopbackHttp: boolean,
): void {
  if (url.protocol === 'http:') {
    if (!allowLoopbackHttp || !isLoopback(url)) {
      throw new DownloadError(`refusing non-HTTPS download URL (${url.origin}${url.pathname})`);
    }
  } else if (url.protocol !== 'https:') {
    throw new DownloadError(`refusing unsupported download protocol (${url.protocol})`);
  }
  const host = normalizedHost(url);
  if (!allowedHosts.has(host)) {
    throw new DownloadError(`refusing download from non-allowlisted host: ${host}`);
  }
}

interface ParsedHead {
  status: number;
  headers: IncomingHttpHeaders;
}

function parseHead(text: string): ParsedHead {
  const [statusLine = '', ...lines] = text.split('\r\n');
  const status = STATUS_LINE.exec(statusLine);
  if (status === null) throw new DownloadError('the server did not answer with HTTP/1.1');
  const headers = Object.create(null) as IncomingHttpHeaders;
  for (const line of lines) {
    const colon = line.indexOf(':');
    const name = line.slice(0, colon).toLowerCase();
    const value = trimChars(line.slice(colon + 1), ' \t');
    if (colon <= 0 || !TOKEN.test(name) || !validFieldValue(value)) {
      throw new DownloadError('the server sent an invalid response header');
    }
    const prev = headers[name];
    if (name === 'set-cookie') {
      headers[name] = [...(Array.isArray(prev) ? prev : []), value];
    } else {
      headers[name] = typeof prev === 'string' ? `${prev}, ${value}` : value;
    }
  }
  return { status: Number(status[1]), headers };
}

function headEnd(buffer: Buffer): number {
  const end = buffer.indexOf('\r\n\r\n');
  if (end < 0 ? buffer.length > MAX_HEAD_BYTES : end > MAX_HEAD_BYTES) {
    throw new DownloadError('the response head is too large');
  }
  if (end < 0 && buffer.indexOf('\n\n') >= 0) {
    throw new DownloadError('the server answered with bare LF line endings (not HTTP/1.1)');
  }
  return end;
}

type Framing = { kind: 'length'; remaining: number } | { kind: 'chunked' } | { kind: 'close' };

function parseFraming(status: number, headers: IncomingHttpHeaders, maxBytes: number): Framing {
  if (status === 204 || status === 304) return { kind: 'length', remaining: 0 };
  const te = headers['transfer-encoding'];
  if (typeof te === 'string') {
    const codings = te.toLowerCase().split(',');
    if (codings[codings.length - 1]?.trim() === 'chunked') return { kind: 'chunked' };
    return { kind: 'close' };
  }
  const cl = headers['content-length'];
  if (cl === undefined) return { kind: 'close' };
  const values = new Set(
    String(cl)
      .split(',')
      .map((v) => v.trim()),
  );
  const [only] = values;
  if (values.size !== 1 || only === undefined || !/^\d{1,15}$/.test(only)) {
    throw new DownloadError('the server sent an invalid Content-Length');
  }
  const length = Number(only);
  if (length > maxBytes) {
    throw new DownloadError(`download exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return { kind: 'length', remaining: length };
}

interface DownloadSink {
  write(chunk: Buffer): boolean;
  onDrain(cb: () => void): void;
  finish(): Promise<{ bytes: number; sha256: string }>;
  abort(): Promise<void>;
}

function createFileSink(
  destPath: string,
  onWriteError: (err: DownloadError) => void,
): DownloadSink {
  mkdirSync(path.dirname(destPath), { recursive: true });
  const ws = createWriteStream(destPath, { flags: 'w' });
  const hash = createHash('sha256');
  let bytes = 0;
  let closed = false;
  let finishing = false;
  let writeErr: DownloadError | undefined;
  ws.once('close', () => {
    closed = true;
  });
  ws.on('error', (err) => {
    const dlErr = new DownloadError(`failed writing download: ${err.message}`, { cause: err });
    writeErr = dlErr;
    onWriteError(dlErr);
  });

  const waitClose = async (): Promise<void> => {
    if (closed || ws.closed) return;
    await new Promise<void>((resolve) => {
      const done = () => resolve();
      ws.once('close', done);
      if (ws.closed) {
        ws.off('close', done);
        resolve();
      }
    });
  };

  return {
    write(chunk: Buffer): boolean {
      hash.update(chunk);
      bytes += chunk.length;
      return ws.write(chunk);
    },
    onDrain(cb: () => void): void {
      ws.on('drain', cb);
    },
    async finish(): Promise<{ bytes: number; sha256: string }> {
      if (!finishing) {
        finishing = true;
        ws.end();
      }
      await waitClose();
      if (writeErr !== undefined) throw writeErr;
      return { bytes, sha256: hash.digest('hex') };
    },
    async abort(): Promise<void> {
      ws.destroy();
      await waitClose();
      try {
        rmSync(destPath, { force: true, maxRetries: 5, retryDelay: 20 });
      } catch {
        // Best-effort cleanup of partial download file.
      }
    },
  };
}

function createBufferSink(): DownloadSink & { buffer: () => Buffer } {
  const chunks: Buffer[] = [];
  const hash = createHash('sha256');
  let bytes = 0;
  return {
    write(chunk: Buffer): boolean {
      hash.update(chunk);
      bytes += chunk.length;
      chunks.push(chunk);
      return true;
    },
    onDrain(): void {
      // In-memory sink never applies backpressure.
    },
    async finish(): Promise<{ bytes: number; sha256: string }> {
      return { bytes, sha256: hash.digest('hex') };
    },
    async abort(): Promise<void> {
      chunks.length = 0;
    },
    buffer(): Buffer {
      return Buffer.concat(chunks);
    },
  };
}

function buildGetRequest(url: URL): string {
  const target = `${url.pathname}${url.search}`;
  const lines = [
    `GET ${target} HTTP/1.1`,
    `host: ${url.host}`,
    `user-agent: qualor-cli/${VERSION}`,
    'accept: */*',
    'accept-encoding: identity',
    'connection: close',
  ];
  for (const line of lines) {
    if (!validFieldValue(line)) throw new DownloadError('invalid download request header');
  }
  return `${lines.join('\r\n')}\r\n\r\n`;
}

function toDownloadError(err: unknown): DownloadError {
  if (err instanceof DownloadError) return err;
  return new DownloadError(err instanceof Error ? err.message : String(err), { cause: err });
}

function abortSinkAndReject(
  sink: DownloadSink | undefined,
  err: DownloadError,
  reject: (reason?: unknown) => void,
): void {
  if (sink === undefined) {
    reject(err);
    return;
  }
  sink
    .abort()
    .finally(() => reject(err))
    .catch(() => undefined);
}

async function connectWithAbort(
  o: Parameters<typeof openConnection>[0],
  signal?: AbortSignal,
): Promise<net.Socket> {
  if (signal?.aborted) {
    throw new DownloadError('the download was aborted', { cause: signal.reason });
  }
  return new Promise((resolve, reject) => {
    let done = false;
    const onAbort = () => {
      if (done) return;
      done = true;
      reject(new DownloadError('the download was aborted', { cause: signal?.reason }));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    openConnection(o).then(
      (socket) => {
        signal?.removeEventListener('abort', onAbort);
        if (done) {
          socket.destroy();
          return;
        }
        done = true;
        resolve(socket);
      },
      (err: unknown) => {
        signal?.removeEventListener('abort', onAbort);
        if (done) return;
        done = true;
        reject(toDownloadError(err));
      },
    );
  });
}

/**
 * Streaming HTTP/1.1 `Transfer-Encoding: chunked` decoder that forwards data slices directly to
 * the sink without buffering whole chunks in memory.
 */
class ChunkedDecoder {
  private state: 'size' | 'data' | 'crlf' | 'trailers' = 'size';
  private buf: Buffer = Buffer.alloc(0);
  private chunkRemaining = 0;
  private trailerBytes = 0;

  private stepSize(checkMax: (nextBytes: number) => void): boolean {
    const lineEnd = this.buf.indexOf('\r\n');
    const exceedsLine = lineEnd < 0 ? this.buf.length > MAX_CHUNK_LINE : lineEnd > MAX_CHUNK_LINE;
    if (exceedsLine) throw new DownloadError('the server sent an invalid chunked response');
    if (lineEnd < 0) {
      if (this.buf.indexOf('\n') >= 0) {
        throw new DownloadError('the server sent an invalid chunked response');
      }
      return false;
    }
    const sizeText = this.buf.subarray(0, lineEnd).toString('latin1').split(';')[0]?.trim();
    if (sizeText === undefined || !/^[0-9a-fA-F]{1,8}$/.test(sizeText)) {
      throw new DownloadError('the server sent an invalid chunked response');
    }
    this.buf = this.buf.subarray(lineEnd + 2);
    const size = parseInt(sizeText, 16);
    if (size === 0) {
      this.state = 'trailers';
    } else {
      checkMax(size);
      this.chunkRemaining = size;
      this.state = 'data';
    }
    return true;
  }

  private stepData(onChunk: (slice: Buffer) => boolean): boolean {
    if (this.buf.length === 0) return false;
    const take = this.buf.subarray(0, this.chunkRemaining);
    this.buf = this.buf.subarray(take.length);
    this.chunkRemaining -= take.length;
    if (!onChunk(take)) return false;
    if (this.chunkRemaining === 0) this.state = 'crlf';
    return true;
  }

  private stepCrlf(): boolean {
    if (this.buf.length < 2) return false;
    if (this.buf[0] !== 0x0d || this.buf[1] !== 0x0a) {
      throw new DownloadError('the server sent an invalid chunked response');
    }
    this.buf = this.buf.subarray(2);
    this.state = 'size';
    return true;
  }

  private stepTrailers(onFinish: () => void): 'continue' | 'pause' | 'done' {
    const lineEnd = this.buf.indexOf('\r\n');
    if (lineEnd < 0) {
      if (this.trailerBytes + this.buf.length > MAX_HEAD_BYTES) {
        throw new DownloadError('chunked response trailers are too large');
      }
      if (this.buf.indexOf('\n') >= 0) {
        throw new DownloadError('the server sent an invalid chunked response');
      }
      return 'pause';
    }
    this.trailerBytes += lineEnd + 2;
    if (this.trailerBytes > MAX_HEAD_BYTES) {
      throw new DownloadError('chunked response trailers are too large');
    }
    this.buf = this.buf.subarray(lineEnd + 2);
    if (lineEnd === 0) {
      onFinish();
      return 'done';
    }
    return 'continue';
  }

  private step(
    onChunk: (slice: Buffer) => boolean,
    onFinish: () => void,
    checkMax: (nextBytes: number) => void,
  ): 'continue' | 'pause' | 'done' {
    switch (this.state) {
      case 'size':
        return this.stepSize(checkMax) ? 'continue' : 'pause';
      case 'data':
        return this.stepData(onChunk) ? 'continue' : 'pause';
      case 'crlf':
        return this.stepCrlf() ? 'continue' : 'pause';
      case 'trailers':
        return this.stepTrailers(onFinish);
    }
  }

  feed(
    incoming: Buffer,
    onChunk: (slice: Buffer) => boolean,
    onFinish: () => void,
    checkMax: (nextBytes: number) => void,
  ): boolean {
    if (incoming.length > 0) {
      this.buf = this.buf.length === 0 ? incoming : Buffer.concat([this.buf, incoming]);
    }
    for (;;) {
      const outcome = this.step(onChunk, onFinish, checkMax);
      if (outcome !== 'continue') return outcome === 'done';
    }
  }
}

type HopResult =
  { kind: 'redirect'; location: string } | { kind: 'done'; bytes: number; sha256: string };

async function fetchHop(
  url: URL,
  timeoutMs: number,
  maxBytes: number,
  o: Omit<DownloadOptions, 'url' | 'destPath' | 'maxBytes' | 'timeoutMs'>,
  createSink: (onWriteError: (err: DownloadError) => void) => DownloadSink,
): Promise<HopResult> {
  const reqHead = buildGetRequest(url);
  const connectMs = Math.min(timeoutMs, o.connectTimeoutMs ?? CONNECT_TIMEOUT_MS);
  const socket = await connectWithAbort(
    { url, ca: o.ca, timeoutMs: connectMs, env: o.env },
    o.signal,
  );

  return new Promise((resolve, reject) => {
    let settled = false;
    let headBuf: Buffer = Buffer.alloc(0);
    let informational = 0;
    let finalHead: ParsedHead | undefined;
    let frame: Framing | undefined;
    let sink: DownloadSink | undefined;
    let writtenBytes = 0;
    const chunked = new ChunkedDecoder();

    const cleanupTimers = () => {
      clearTimeout(deadlineTimer);
      o.signal?.removeEventListener('abort', onAbort);
    };

    const fail = (err: DownloadError) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      socket.destroy();
      abortSinkAndReject(sink, err, reject);
    };

    const onAbort = () =>
      fail(new DownloadError('the download was aborted', { cause: o.signal?.reason }));

    const handleFinishSuccess = (res: { bytes: number; sha256: string }) => {
      cleanupTimers();
      if (o.signal?.aborted) {
        abortSinkAndReject(
          sink,
          new DownloadError('the download was aborted', { cause: o.signal?.reason }),
          reject,
        );
        return;
      }
      resolve({ kind: 'done', ...res });
    };

    const handleFinishError = (err: unknown) => {
      cleanupTimers();
      abortSinkAndReject(sink, toDownloadError(err), reject);
    };

    const finish = () => {
      if (settled || sink === undefined) return;
      settled = true;
      socket.destroy();
      sink.finish().then(handleFinishSuccess, handleFinishError);
    };

    const redirect = (location: string) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      socket.destroy();
      resolve({ kind: 'redirect', location });
    };

    const checkMax = (additional: number) => {
      if (writtenBytes + additional > maxBytes) {
        throw new DownloadError(`download exceeds maximum allowed size (${maxBytes} bytes)`);
      }
    };

    const writeChunk = (slice: Buffer): boolean => {
      if (settled || sink === undefined) return false;
      checkMax(slice.length);
      writtenBytes += slice.length;
      if (!sink.write(slice)) socket.pause();
      return !settled;
    };

    const feedBody = (chunk: Buffer) => {
      if (frame === undefined) return;
      if (frame.kind === 'length') {
        const take = chunk.subarray(0, frame.remaining);
        frame.remaining -= take.length;
        if (take.length > 0 && !writeChunk(take)) return;
        if (frame.remaining === 0) finish();
        return;
      }
      if (frame.kind === 'close') {
        if (chunk.length > 0) writeChunk(chunk);
        return;
      }
      chunked.feed(chunk, writeChunk, finish, checkMax);
    };

    const handleParsedHead = (parsed: ParsedHead): 'continue' | 'redirect' | 'ready' => {
      if (parsed.status === 101) throw new DownloadError('the server switched protocols');
      if (parsed.status >= 100 && parsed.status < 200) {
        informational += 1;
        if (informational > MAX_INFORMATIONAL) {
          throw new DownloadError('the server sent too many informational (1xx) answers');
        }
        return 'continue';
      }
      if (REDIRECT_STATUSES.has(parsed.status)) {
        const loc = parsed.headers['location'];
        if (typeof loc !== 'string' || loc.trim() === '') {
          throw new DownloadError(`redirect response (${parsed.status}) is missing Location`);
        }
        redirect(loc.trim());
        return 'redirect';
      }
      if (parsed.status < 200 || parsed.status >= 300) {
        throw new DownloadError(
          `download failed with HTTP ${parsed.status} (${url.origin}${url.pathname})`,
        );
      }
      return 'ready';
    };

    const consumeHead = (): Buffer | null => {
      for (;;) {
        const end = headEnd(headBuf);
        if (end < 0) return null;
        const parsed = parseHead(headBuf.subarray(0, end).toString('latin1'));
        headBuf = headBuf.subarray(end + 4);
        const outcome = handleParsedHead(parsed);
        if (outcome === 'continue') continue;
        if (outcome === 'redirect') return null;
        finalHead = parsed;
        frame = parseFraming(parsed.status, parsed.headers, maxBytes);
        sink = createSink(fail);
        sink.onDrain(() => {
          if (!settled) socket.resume();
        });
        const leftover = headBuf;
        headBuf = Buffer.alloc(0);
        return leftover;
      }
    };

    const deadlineTimer = setTimeout(
      () => fail(new DownloadError(`download timed out after ${timeoutMs} ms`)),
      timeoutMs,
    );
    o.signal?.addEventListener('abort', onAbort, { once: true });
    if (o.signal?.aborted) {
      onAbort();
      return;
    }

    const handleSocketData = (d: Buffer) => {
      if (finalHead !== undefined) {
        feedBody(d);
        return;
      }
      headBuf = headBuf.length === 0 ? d : Buffer.concat([headBuf, d]);
      const leftover = consumeHead();
      if (leftover === null || settled) return;
      if (frame?.kind === 'length' && frame.remaining === 0) {
        finish();
        return;
      }
      if (leftover.length > 0) feedBody(leftover);
    };

    socket.on('data', (d: Buffer) => {
      if (settled) return;
      try {
        handleSocketData(d);
      } catch (err) {
        fail(toDownloadError(err));
      }
    });

    socket.on('end', () => {
      if (settled) return;
      if (finalHead === undefined) {
        fail(new DownloadError('the connection closed without a response'));
      } else if (frame?.kind === 'close') {
        finish();
      } else {
        fail(new DownloadError('the connection closed before the download completed'));
      }
    });

    socket.on('error', (err: NodeJS.ErrnoException) => {
      fail(new DownloadError(err.code ?? err.message, { cause: err }));
    });

    socket.on('close', () => {
      if (settled) return;
      fail(
        new DownloadError(
          finalHead === undefined
            ? 'the connection closed without a response'
            : 'the connection closed before the download completed',
        ),
      );
    });

    socket.resume();
    socket.write(reqHead);
  });
}

async function runDownload(
  o: Omit<DownloadOptions, 'destPath'>,
  createSink: (onWriteError: (err: DownloadError) => void) => DownloadSink,
): Promise<{ bytes: number; sha256: string }> {
  const maxBytes = o.maxBytes ?? MAX_DOWNLOAD_BYTES;
  if (!Number.isFinite(maxBytes) || maxBytes < 0) {
    throw new DownloadError(`invalid maxBytes: ${String(maxBytes)}`);
  }
  const timeoutMs = o.timeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new DownloadError(`invalid timeoutMs: ${String(timeoutMs)}`);
  }
  const allowedHosts = o.allowedHosts ?? RELEASE_HOST_ALLOWLIST;
  const allowLoopbackHttp = o.allowLoopbackHttp === true;
  const deadlineAt = Date.now() + timeoutMs;

  let currentUrl = new URL(o.url.href);
  const hopOpts = {
    ca: o.ca,
    env: o.env,
    connectTimeoutMs: o.connectTimeoutMs,
    allowedHosts,
    allowLoopbackHttp,
    signal: o.signal,
  };

  for (let hop = 0; ; hop++) {
    validateDownloadUrl(currentUrl, allowedHosts, allowLoopbackHttp);
    if (o.signal?.aborted) {
      throw new DownloadError('the download was aborted', { cause: o.signal.reason });
    }
    const remainingMs = deadlineAt - Date.now();
    if (remainingMs <= 0) {
      throw new DownloadError(`download timed out after ${timeoutMs} ms`);
    }
    const result = await fetchHop(currentUrl, remainingMs, maxBytes, hopOpts, createSink);
    if (result.kind === 'done') return { bytes: result.bytes, sha256: result.sha256 };
    if (hop >= MAX_REDIRECT_HOPS) {
      throw new DownloadError(`too many redirects (exceeded ${MAX_REDIRECT_HOPS} hops)`);
    }
    try {
      currentUrl = new URL(result.location, currentUrl);
    } catch {
      throw new DownloadError('redirect response contained an invalid Location URL');
    }
  }
}

/**
 * Streams a download over HTTPS (with `CONNECT` proxy and custom CA support via `openConnection`)
 * to `o.destPath`, computing its SHA-256 on the fly and deleting `o.destPath` on any failure.
 */
export async function downloadToFile(
  o: DownloadOptions,
): Promise<{ bytes: number; sha256: string }> {
  return runDownload(o, (onWriteError) => createFileSink(o.destPath, onWriteError));
}

/**
 * Downloads a resource into an in-memory `Buffer` with the same HTTPS, host-allowlist, redirect,
 * proxy, and size guarantees as `downloadToFile`.
 */
export async function downloadToBuffer(o: Omit<DownloadOptions, 'destPath'>): Promise<Buffer> {
  let activeSink: ReturnType<typeof createBufferSink> | undefined;
  await runDownload(o, () => {
    activeSink = createBufferSink();
    return activeSink;
  });
  return activeSink?.buffer() ?? Buffer.alloc(0);
}
