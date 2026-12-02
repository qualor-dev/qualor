import { X509Certificate } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import http, { type ClientRequest } from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { authServerMetadataUrl, isLoopbackHttp, serverOrigin } from './server-url';
import { trimTrailingSlashes } from './trim-slashes';

export type HttpErrorKind =
  'unreachable' | 'timeout' | 'redirect' | 'too-large' | 'ca-file' | 'foreign-origin';

/** Messages carry a host or an error code at most: never a header value or a body. */
export class HttpError extends Error {
  override name = 'HttpError';
  constructor(
    readonly kind: HttpErrorKind,
    message: string,
  ) {
    super(message);
  }
}

export interface HttpRequest {
  method: 'GET' | 'POST';
  url: string;
  headers?: Record<string, string>;
  form?: Record<string, string>;
  json?: unknown;
}

export interface HttpResponse {
  status: number;
  headers: Record<string, string | undefined>;
  body: string;
}

export type HttpFn = (req: HttpRequest) => Promise<HttpResponse>;

export interface HttpOptions {
  caFile: string | null;
  userAgent: string;
  timeoutMs?: number;
  maxBytes?: number;
}

export const HTTP_TIMEOUT_MS = 15_000;
export const HTTP_MAX_BYTES = 1024 * 1024;
const MAX_CA_FILE_BYTES = 1024 * 1024;

function failureCode(err: unknown): string | null {
  if (err instanceof Error && 'code' in err && typeof err.code === 'string') return err.code;
  return null;
}

/**
 * Reads the CA file (`qualor.caFile`): a regular file of at most 1 MiB holding a PEM certificate
 * (a FIFO or device would block). The content is never shown.
 */
export function readCaFile(file: string): string {
  let fd: number | undefined;
  try {
    fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error('not a regular file');
    if (stat.size > MAX_CA_FILE_BYTES) throw new Error('larger than 1 MiB');
    const buf = Buffer.alloc(stat.size);
    let read = 0;
    while (read < buf.length) {
      const n = readSync(fd, buf, read, buf.length - read, null);
      if (n === 0) break;
      read += n;
    }
    const pem = buf.subarray(0, read).toString('utf8');
    if (!pem.includes('-----BEGIN CERTIFICATE-----')) throw new Error('no PEM certificate in it');
    // Each certificate must parse: a bad body would otherwise fail only later, in the handshake.
    for (const block of pem.match(/-----BEGIN CERTIFICATE-----[^-]*-----END CERTIFICATE-----/g) ??
      []) {
      new X509Certificate(block);
    }
    return pem;
  } catch (err) {
    const why = failureCode(err) ?? (err instanceof Error ? err.message : 'unreadable');
    throw new HttpError('ca-file', `Cannot use the CA file: ${why}`);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function encode(req: HttpRequest): { body: string | null; headers: Record<string, string> } {
  if (req.form) {
    return {
      body: new URLSearchParams(req.form).toString(),
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    };
  }
  if (req.json !== undefined) {
    return { body: JSON.stringify(req.json), headers: { 'content-type': 'application/json' } };
  }
  return { body: null, headers: {} };
}

/** What the response handler needs of the request it answers. */
interface ResponseSink {
  url: URL;
  host: string;
  maxBytes: number;
  resolve: (response: HttpResponse) => void;
  finish: (fn: () => void) => void;
  fail: (kind: HttpErrorKind, message: string) => void;
  unreachable: (err: unknown) => string;
}

/** Answers a response: a redirect is refused, a body is read up to the limit, then resolved. */
function readResponse(res: http.IncomingMessage, sink: ResponseSink): void {
  const status = res.statusCode ?? 0;
  if (status >= 300 && status < 400) {
    let target = '';
    try {
      target = new URL(String(res.headers.location ?? ''), sink.url).host;
    } catch {
      // no usable Location
    }
    res.resume();
    sink.fail(
      'redirect',
      target === ''
        ? `${sink.host} answered with a redirect, which is not followed`
        : `${sink.host} redirected to ${target}, which is not followed`,
    );
    return;
  }
  const chunks: Buffer[] = [];
  let size = 0;
  res.on('data', (chunk: Buffer) => {
    size += chunk.length;
    if (size > sink.maxBytes) {
      sink.fail('too-large', `${sink.host} sent more than ${Math.round(sink.maxBytes / 1024)} KiB`);
      return;
    }
    chunks.push(chunk);
  });
  res.on('end', () => {
    const out: Record<string, string | undefined> = {};
    for (const [name, value] of Object.entries(res.headers)) {
      out[name] = Array.isArray(value) ? value.join(', ') : value;
    }
    sink.finish(() =>
      sink.resolve({ status, headers: out, body: Buffer.concat(chunks).toString('utf8') }),
    );
  });
  res.on('error', (err) => sink.fail('unreachable', sink.unreachable(err)));
}

/**
 * One request with `node:http(s)` (not `fetch`: the extension host patches `https.request` for the
 * proxy settings and the system certificates, so no explicit `agent` is passed). TLS is verified;
 * a CA file adds to the default store. A 3xx is never followed, so a token cannot travel to
 * another origin. `Connection: close` keeps connections from being reused; no cookies are kept.
 */
export function httpRequest(req: HttpRequest, options: HttpOptions): Promise<HttpResponse> {
  let url: URL;
  try {
    url = new URL(req.url);
  } catch {
    return Promise.reject(new HttpError('unreachable', 'The server address is not a valid URL'));
  }
  if (url.protocol !== 'https:' && !isLoopbackHttp(url)) {
    return Promise.reject(
      new HttpError(
        'unreachable',
        `${url.host} is not reachable over https (plain http is only for this computer)`,
      ),
    );
  }
  let ca: string[] | undefined;
  try {
    ca =
      options.caFile === null ? undefined : [...tls.rootCertificates, readCaFile(options.caFile)];
  } catch (err) {
    return Promise.reject(err);
  }
  const timeoutMs = options.timeoutMs ?? HTTP_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? HTTP_MAX_BYTES;
  const encoded = encode(req);
  const headers: Record<string, string> = {
    'user-agent': options.userAgent,
    accept: 'application/json',
    connection: 'close',
    ...encoded.headers,
  };
  for (const [name, value] of Object.entries(req.headers ?? {})) {
    headers[name.toLowerCase()] = value;
  }
  if (encoded.body !== null) headers['content-length'] = String(Buffer.byteLength(encoded.body));
  const host = url.host;
  const unreachable = (err: unknown) => `Cannot reach ${host} (${failureCode(err) ?? 'error'})`;

  return new Promise<HttpResponse>((resolve, reject) => {
    let done = false;
    let request: ClientRequest | undefined;
    let timer: NodeJS.Timeout | undefined;
    const finish = (fn: () => void) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fn();
    };
    const fail = (kind: HttpErrorKind, message: string) => {
      finish(() => reject(new HttpError(kind, message)));
      request?.destroy();
    };
    const lib = url.protocol === 'https:' ? https : http;
    try {
      request = lib.request(url, { method: req.method, headers, ...(ca ? { ca } : {}) }, (res) => {
        readResponse(res, { url, host, maxBytes, resolve, finish, fail, unreachable });
      });
      request.on('error', (err) => fail('unreachable', unreachable(err)));
      timer = setTimeout(() => fail('timeout', `${host} did not answer in time`), timeoutMs);
      request.end(encoded.body ?? undefined);
    } catch {
      // A malformed header or CA certificate makes Node throw before anything is sent.
      fail(
        ca ? 'ca-file' : 'unreachable',
        ca
          ? 'Cannot use the CA file: not a valid certificate'
          : `Cannot send the request to ${host}`,
      );
    }
  });
}

/**
 * Refuses (HttpError 'foreign-origin', no request) any URL outside serverUrl: another origin, or
 * a path not under the server's base path (on a segment boundary). The one exception is a GET of
 * the server's sign-in metadata, which RFC 8414 puts outside a base path
 * (`/.well-known/oauth-authorization-server/qualor` for `https://host/qualor`): that exact
 * address, without a query.
 */
export function serverHttp(serverUrl: string, options: HttpOptions): HttpFn {
  const origin = serverOrigin(serverUrl);
  const base = trimTrailingSlashes(new URL(serverUrl).pathname);
  const metadataPath = new URL(authServerMetadataUrl(serverUrl)).pathname;
  return (req) => {
    let allowed = false;
    try {
      const target = new URL(req.url);
      const metadata =
        req.method === 'GET' &&
        target.pathname === metadataPath &&
        target.search === '' &&
        target.hash === '';
      allowed =
        target.origin === origin &&
        (target.pathname === base || target.pathname.startsWith(`${base}/`) || metadata);
    } catch {
      // not a URL
    }
    if (!allowed) {
      return Promise.reject(
        new HttpError(
          'foreign-origin',
          'Refusing a request to a server other than the signed-in one',
        ),
      );
    }
    return httpRequest(req, options);
  };
}

export const bearer = (token: string): Record<string, string> => ({
  authorization: `Bearer ${token}`,
});

export const userAgent = (version: string): string => `qualor-vscode/${version}`;
