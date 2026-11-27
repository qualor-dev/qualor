import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { TEST_CA_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM } from '../../../cli/test/tls';
import { bearer, HttpError, httpRequest, readCaFile, serverHttp, userAgent } from './http';

type Handler = (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void;
const closers: Array<() => void> = [];
const dirs: string[] = [];
const OPTS = { caFile: null, userAgent: userAgent('0.0.0-test') };

async function listen(handler: Handler, tlsServer = false) {
  let count = 0;
  const onRequest: http.RequestListener = (req, res) => {
    count++;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handler(req, res, Buffer.concat(chunks).toString('utf8')));
  };
  const server = tlsServer
    ? https.createServer({ cert: TEST_SERVER_CERT_PEM, key: TEST_SERVER_KEY_PEM }, onRequest)
    : http.createServer(onRequest);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const close = () => {
    server.closeAllConnections();
    server.close();
  };
  closers.push(close);
  const port = (server.address() as AddressInfo).port;
  return {
    url: `${tlsServer ? 'https' : 'http'}://127.0.0.1:${port}`,
    count: () => count,
    close,
  };
}

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'qualor-vscode-http-'));
  dirs.push(dir);
  return dir;
}

function tempFile(content: string): string {
  const file = join(tempDir(), 'ca.pem');
  writeFileSync(file, content);
  return file;
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  for (const close of closers.splice(0)) close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('httpRequest', () => {
  it('returns status, headers and body', async () => {
    const s = await listen((_req, res) => {
      res.writeHead(201, { 'x-thing': 'a' });
      res.end('hello');
    });
    const res = await httpRequest({ method: 'GET', url: `${s.url}/x` }, OPTS);
    expect(res.status).toBe(201);
    expect(res.headers['x-thing']).toBe('a');
    expect(res.body).toBe('hello');
  });

  it('sends a form body the server decodes', async () => {
    let seen = { type: '', scope: '' };
    const s = await listen((req, res, body) => {
      seen = {
        type: String(req.headers['content-type']),
        scope: new URLSearchParams(body).get('scope') ?? '',
      };
      res.end('ok');
    });
    await httpRequest(
      { method: 'POST', url: `${s.url}/t`, form: { scope: 'api:read api:write' } },
      OPTS,
    );
    expect(seen).toEqual({
      type: 'application/x-www-form-urlencoded',
      scope: 'api:read api:write',
    });
  });

  it('sends a JSON body and the given headers', async () => {
    let seen = { type: '', auth: '', body: '' };
    const s = await listen((req, res, body) => {
      seen = {
        type: String(req.headers['content-type']),
        auth: String(req.headers.authorization),
        body,
      };
      res.end('ok');
    });
    await httpRequest(
      { method: 'POST', url: `${s.url}/j`, json: { a: 1 }, headers: bearer('tok') },
      OPTS,
    );
    expect(seen).toEqual({ type: 'application/json', auth: 'Bearer tok', body: '{"a":1}' });
  });

  it('sends the user agent and no cookies', async () => {
    let headers: http.IncomingHttpHeaders = {};
    const s = await listen((req, res) => {
      headers = req.headers;
      res.writeHead(200, { 'set-cookie': 'a=b' });
      res.end('ok');
    });
    await httpRequest({ method: 'GET', url: s.url }, OPTS);
    await httpRequest({ method: 'GET', url: s.url }, OPTS);
    expect(headers['user-agent']).toBe('qualor-vscode/0.0.0-test');
    expect(headers.cookie).toBeUndefined();
  });

  it('refuses a redirect and names only its host', async () => {
    const other = await listen((_req, res) => res.end('should not be reached'));
    const s = await listen((_req, res) => {
      res.writeHead(302, { location: 'https://elsewhere.example/secret/path?x=1' });
      res.end();
    });
    const err = await httpRequest(
      { method: 'GET', url: s.url, headers: bearer('tok-123') },
      OPTS,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HttpError);
    const e = err as HttpError;
    expect(e.kind).toBe('redirect');
    expect(e.message).toContain('elsewhere.example');
    expect(e.message).not.toContain('secret');
    expect(e.message).not.toContain('tok-123');
    expect(other.count()).toBe(0);
  });

  it('does not follow a redirect to another local server', async () => {
    const other = await listen((_req, res) => res.end('should not be reached'));
    const s = await listen((_req, res) => {
      res.writeHead(307, { location: `${other.url}/x` });
      res.end();
    });
    await expect(
      httpRequest({ method: 'GET', url: s.url, headers: bearer('t') }, OPTS),
    ).rejects.toMatchObject({ kind: 'redirect' });
    expect(other.count()).toBe(0);
  });

  it('stops reading past 1 MiB', async () => {
    const s = await listen((_req, res) => {
      res.write(Buffer.alloc(600 * 1024, 97));
      res.end(Buffer.alloc(600 * 1024, 97));
    });
    await expect(httpRequest({ method: 'GET', url: s.url }, OPTS)).rejects.toMatchObject({
      kind: 'too-large',
    });
  });

  it('times out a silent server', async () => {
    const s = await listen(() => {
      // never answers
    });
    await expect(
      httpRequest({ method: 'GET', url: s.url }, { ...OPTS, timeoutMs: 200 }),
    ).rejects.toMatchObject({ kind: 'timeout' });
  });

  it('reports a refused connection as unreachable', async () => {
    const s = await listen((_req, res) => res.end());
    s.close();
    await expect(httpRequest({ method: 'GET', url: s.url }, OPTS)).rejects.toMatchObject({
      kind: 'unreachable',
    });
  });

  it('refuses plain http to another computer', async () => {
    await expect(
      httpRequest({ method: 'GET', url: 'http://q.example.com/x' }, OPTS),
    ).rejects.toMatchObject({ kind: 'unreachable' });
  });

  it('trusts the CA file on top of the default store', async () => {
    const s = await listen((_req, res) => res.end('secure'), true);
    const withCa = await httpRequest(
      { method: 'GET', url: s.url },
      { ...OPTS, caFile: tempFile(TEST_CA_PEM) },
    );
    expect(withCa.body).toBe('secure');
    await expect(httpRequest({ method: 'GET', url: s.url }, OPTS)).rejects.toMatchObject({
      kind: 'unreachable',
    });
  });
});

describe('httpRequest failures before anything is sent', () => {
  it('maps a bad header value to an HttpError and leaves no timer armed', async () => {
    vi.useFakeTimers();
    const err = await httpRequest(
      { method: 'GET', url: 'http://127.0.0.1:9/x', headers: { 'x-a': 'a\nb' } },
      OPTS,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HttpError);
    expect((err as HttpError).kind).toBe('unreachable');
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(60_000);
  });

  it('maps a malformed CA certificate to ca-file and leaves no timer armed', async () => {
    vi.useFakeTimers();
    const file = tempFile(
      '-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----\n',
    );
    const err = await httpRequest(
      { method: 'GET', url: 'https://127.0.0.1:9/x' },
      { ...OPTS, caFile: file },
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HttpError);
    expect((err as HttpError).kind).toBe('ca-file');
    expect(vi.getTimerCount()).toBe(0);
  });

  it('passes no explicit agent (the editor proxy applies) and asks to close the connection', async () => {
    const spy = vi.spyOn(http, 'request');
    const s = await listen((_req, res) => res.end('ok'));
    await httpRequest({ method: 'GET', url: s.url }, OPTS);
    const options = spy.mock.calls[0]?.[1] as http.RequestOptions;
    expect(options).not.toHaveProperty('agent');
    expect((options.headers as Record<string, string>).connection).toBe('close');
  });
});

describe('readCaFile', () => {
  it('refuses a folder, a file over 1 MiB and a file without a certificate', () => {
    const dir = tempDir();
    const folder = join(dir, 'folder');
    mkdirSync(folder);
    const big = join(dir, 'big.pem');
    writeFileSync(big, `-----BEGIN CERTIFICATE-----${'a'.repeat(1024 * 1024)}`);
    for (const bad of [folder, big, tempFile('not a certificate'), join(dir, 'missing.pem')]) {
      let caught: unknown;
      try {
        readCaFile(bad);
      } catch (e) {
        caught = e;
      }
      expect(caught, bad).toBeInstanceOf(HttpError);
      expect((caught as HttpError).kind).toBe('ca-file');
    }
    expect(readCaFile(tempFile(TEST_CA_PEM))).toContain('BEGIN CERTIFICATE');
  });
});

describe('serverHttp', () => {
  it('keeps a server under a path prefix to that prefix', async () => {
    const s = await listen((req, res) => res.end(req.url));
    const call = serverHttp(`${s.url}/qualor/`, OPTS);
    for (const path of ['/other', '/qualorx/a', '/', '/qualor/../other', '/qualor/%2e%2e/other']) {
      await expect(
        call({ method: 'GET', url: `${s.url}${path}`, headers: bearer('t') }),
      ).rejects.toMatchObject({ kind: 'foreign-origin' });
    }
    expect(s.count()).toBe(0);
    expect((await call({ method: 'GET', url: `${s.url}/qualor` })).body).toBe('/qualor');
    expect((await call({ method: 'GET', url: `${s.url}/qualor/api/x` })).body).toBe(
      '/qualor/api/x',
    );
  });

  it('admits the sign-in metadata address of a server under a path prefix, and nothing beside it', async () => {
    const s = await listen((req, res) => res.end(req.url));
    const call = serverHttp(`${s.url}/qualor/`, OPTS);
    const meta = '/.well-known/oauth-authorization-server';
    for (const path of [
      `${meta}/other`,
      `${meta}/qualorx`,
      `${meta}/qualor/`,
      `${meta}/qualor/x`,
      `${meta}/qualor?x=1`,
      `${meta}/qualor/../other`,
      meta,
    ]) {
      await expect(
        call({ method: 'GET', url: `${s.url}${path}`, headers: bearer('t') }),
      ).rejects.toMatchObject({ kind: 'foreign-origin' });
    }
    await expect(
      call({ method: 'POST', url: `${s.url}${meta}/qualor`, json: {} }),
    ).rejects.toMatchObject({ kind: 'foreign-origin' });
    expect(s.count()).toBe(0);
    expect((await call({ method: 'GET', url: `${s.url}${meta}/qualor` })).body).toBe(
      `${meta}/qualor`,
    );
  });

  it('refuses another origin without a request', async () => {
    const s = await listen((_req, res) => res.end('x'));
    const other = await listen((_req, res) => res.end('y'));
    const call = serverHttp(s.url, OPTS);
    for (const url of [`${other.url}/a`, 'https://elsewhere.example/', 'nonsense']) {
      await expect(call({ method: 'GET', url, headers: bearer('tok') })).rejects.toMatchObject({
        kind: 'foreign-origin',
      });
    }
    expect(other.count()).toBe(0);
    expect(s.count()).toBe(0);
    expect((await call({ method: 'GET', url: `${s.url}/ok` })).body).toBe('x');
  });
});
