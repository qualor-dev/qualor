import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import * as fs from 'node:fs';
import { existsSync, readFileSync } from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import net, { type AddressInfo } from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { startConnectProxy, type ConnectProxy } from '../../test/proxy';
import { TEST_CA_PEM, TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM } from '../../test/tls';
import { useTempDirs } from '../../test/tmp';
import { openConnection, RawHttpError } from '../server/raw-http';
import {
  CONNECT_TIMEOUT_MS,
  DEFAULT_DOWNLOAD_TIMEOUT_MS,
  DownloadError,
  downloadToBuffer,
  downloadToFile,
  MAX_DOWNLOAD_BYTES,
  RELEASE_HOST_ALLOWLIST,
} from './download';

vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof fs>();
  return {
    ...actual,
    rmSync: vi.fn(actual.rmSync),
  };
});

const tempDir = useTempDirs();

function derTlv(tag: number, content: Buffer): Buffer {
  const n = content.length;
  const len =
    n < 128
      ? Buffer.from([n])
      : n < 256
        ? Buffer.from([0x81, n])
        : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, content]);
}

function derSeq(...parts: Buffer[]): Buffer {
  return derTlv(0x30, Buffer.concat(parts));
}

function pemFromDer(label: string, der: Buffer): string {
  const b64 = der.toString('base64').replace(/.{1,64}/g, '$&\n');
  return `-----BEGIN ${label}-----\n${b64}-----END ${label}-----\n`;
}

/**
 * Generates an ephemeral ECDSA P-256 self-signed certificate for GitHub Releases hostnames
 * so tests can exercise the real `RELEASE_HOST_ALLOWLIST` over a local `CONNECT` proxy.
 */
function makeSanCert(dnsNames: readonly string[]): { cert: string; key: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const key = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
  const sigAlg = derSeq(derTlv(0x06, Buffer.from('2a8648ce3d040302', 'hex')));
  const dn = derSeq(
    derTlv(
      0x31,
      derSeq(
        derTlv(0x06, Buffer.from('550403', 'hex')),
        derTlv(0x0c, Buffer.from(dnsNames[0] ?? 'localhost')),
      ),
    ),
  );
  const validity = derSeq(
    derTlv(0x17, Buffer.from('250101000000Z')),
    derTlv(0x17, Buffer.from('350101000000Z')),
  );
  const sanEntries = [
    ...dnsNames.map((name) => derTlv(0x82, Buffer.from(name, 'ascii'))),
    derTlv(0x87, Buffer.from([127, 0, 0, 1])),
  ];
  const extensions = derTlv(
    0xa3,
    derSeq(
      derSeq(
        derTlv(0x06, Buffer.from('551d13', 'hex')),
        Buffer.from([0x01, 0x01, 0xff]),
        derTlv(0x04, derSeq(Buffer.from([0x01, 0x01, 0xff]))),
      ),
      derSeq(derTlv(0x06, Buffer.from('551d11', 'hex')), derTlv(0x04, derSeq(...sanEntries))),
    ),
  );
  const tbs = derSeq(
    derTlv(0xa0, Buffer.from([0x02, 0x01, 0x02])),
    derTlv(0x02, Buffer.from([0x01])),
    sigAlg,
    dn,
    validity,
    dn,
    spki,
    extensions,
  );
  const signature = sign('sha256', tbs, privateKey);
  const certDer = derSeq(
    tbs,
    sigAlg,
    derTlv(0x03, Buffer.concat([Buffer.from([0x00]), signature])),
  );
  return { cert: pemFromDer('CERTIFICATE', certDer), key };
}

interface RunningServer {
  port: number;
  requests: { url: string; headers: IncomingMessage['headers'] }[];
  close: () => Promise<void>;
}

const cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const fn of cleanups.splice(0)) await fn();
});

async function startHttps(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
  creds: { cert: string; key: string } = { cert: TEST_SERVER_CERT_PEM, key: TEST_SERVER_KEY_PEM },
): Promise<RunningServer> {
  const requests: RunningServer['requests'] = [];
  const server = https.createServer(creds, (req, res) => {
    requests.push({ url: req.url ?? '', headers: req.headers });
    handler(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const close = () =>
    new Promise<void>((resolve) => {
      server.closeAllConnections();
      server.close(() => resolve());
    });
  cleanups.push(close);
  return { port, requests, close };
}

async function startHttp(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<RunningServer> {
  const requests: RunningServer['requests'] = [];
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url ?? '', headers: req.headers });
    handler(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const close = () =>
    new Promise<void>((resolve) => {
      server.closeAllConnections();
      server.close(() => resolve());
    });
  cleanups.push(close);
  return { port, requests, close };
}

async function startProxy(o?: Parameters<typeof startConnectProxy>[0]): Promise<ConnectProxy> {
  const p = await startConnectProxy(o);
  cleanups.push(() => p.close());
  return p;
}

const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost']);

describe('download constants', () => {
  it('exports the expected host allowlist and bounds', () => {
    expect(RELEASE_HOST_ALLOWLIST).toEqual(
      new Set([
        'github.com',
        'objects.githubusercontent.com',
        'release-assets.githubusercontent.com',
      ]),
    );
    expect(DEFAULT_DOWNLOAD_TIMEOUT_MS).toBe(120_000);
    expect(CONNECT_TIMEOUT_MS).toBe(15_000);
    expect(MAX_DOWNLOAD_BYTES).toBe(300 * 1024 * 1024);
  });
});

describe('downloadToFile and downloadToBuffer', () => {
  it('downloads directly over HTTPS with custom ca and verifies bytes and sha256', async () => {
    const payload = Buffer.from('qualor-vsix-payload-0123456789');
    const server = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': String(payload.length) });
      res.end(payload);
    });
    const destPath = path.join(tempDir(), 'nested', 'asset.vsix');

    const result = await downloadToFile({
      url: new URL(`https://127.0.0.1:${server.port}/release/asset.vsix?token=ignore`),
      destPath,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    });

    const expectedSha = createHash('sha256').update(payload).digest('hex');
    expect(result).toEqual({ bytes: payload.length, sha256: expectedSha });
    expect(readFileSync(destPath)).toEqual(payload);
    expect(server.requests[0]?.headers['authorization']).toBeUndefined();
    expect(server.requests[0]?.headers['cookie']).toBeUndefined();
  });

  it('streams chunked and close-delimited responses and supports downloadToBuffer', async () => {
    const chunks = [Buffer.from('hello '), Buffer.from('chunked '), Buffer.from('world!')];
    const full = Buffer.concat(chunks);
    const chunkedServer = await startHttps((_req, res) => {
      res.writeHead(200, { 'transfer-encoding': 'chunked' });
      res.write(chunks[0]);
      setTimeout(() => {
        res.write(chunks[1]);
        res.end(chunks[2]);
      }, 15);
    });
    const closeServer = await startHttps((_req, res) => {
      res.writeHead(200);
      res.end(full);
    });

    const destChunked = path.join(tempDir(), 'chunked.bin');
    const resChunked = await downloadToFile({
      url: new URL(`https://127.0.0.1:${chunkedServer.port}/c`),
      destPath: destChunked,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    });
    expect(resChunked.bytes).toBe(full.length);
    expect(readFileSync(destChunked)).toEqual(full);

    const buf = await downloadToBuffer({
      url: new URL(`https://127.0.0.1:${closeServer.port}/close`),
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    });
    expect(buf).toEqual(full);
  });

  it('follows 302 redirect to an allowlisted HTTPS host', async () => {
    const payload = Buffer.from('redirected-vsix-bytes');
    const target = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': String(payload.length) });
      res.end(payload);
    });
    const redirector = await startHttps((_req, res) => {
      res.writeHead(302, {
        location: `https://localhost:${target.port}/cdn/qualor.vsix`,
      });
      res.end();
    });
    const destPath = path.join(tempDir(), 'redirected.vsix');

    const result = await downloadToFile({
      url: new URL(`https://127.0.0.1:${redirector.port}/releases/download/v1.2.3/qualor.vsix`),
      destPath,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    });

    expect(result.bytes).toBe(payload.length);
    expect(readFileSync(destPath)).toEqual(payload);
  });

  it('refuses a 302 redirect to a non-allowlisted host', async () => {
    const redirector = await startHttps((_req, res) => {
      res.writeHead(302, { location: 'https://evil.example/a.vsix' });
      res.end();
    });
    const destPath = path.join(tempDir(), 'evil.vsix');

    const err = await downloadToFile({
      url: new URL(`https://127.0.0.1:${redirector.port}/a.vsix`),
      destPath,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(DownloadError);
    expect((err as Error).message).toMatch(/host|allowlist/i);
    expect((err as Error).message).toContain('evil.example');
    expect(existsSync(destPath)).toBe(false);
  });

  it('refuses a 302 redirect to plain http://', async () => {
    const plain = await startHttp((_req, res) => {
      res.writeHead(200, { 'content-length': '4' });
      res.end('evil');
    });
    const redirector = await startHttps((_req, res) => {
      res.writeHead(302, { location: `http://127.0.0.1:${plain.port}/a.vsix` });
      res.end();
    });
    const destPath = path.join(tempDir(), 'downgraded.vsix');

    const err = await downloadToFile({
      url: new URL(`https://127.0.0.1:${redirector.port}/a.vsix`),
      destPath,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(DownloadError);
    expect(plain.requests).toHaveLength(0);
    expect(existsSync(destPath)).toBe(false);
  });

  it('allows up to 5 redirect hops and rejects exceeding 5 hops', async () => {
    let port = 0;
    const server = await startHttps((req, res) => {
      const hop = Number(
        new URL(req.url ?? '/', 'https://127.0.0.1').searchParams.get('hop') ?? '0',
      );
      const maxHops = Number(
        new URL(req.url ?? '/', 'https://127.0.0.1').searchParams.get('max') ?? '5',
      );
      if (hop < maxHops) {
        res.writeHead(302, {
          location: `https://127.0.0.1:${port}/r?hop=${hop + 1}&max=${maxHops}`,
        });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-length': '2' });
      res.end('ok');
    });
    port = server.port;

    const okDest = path.join(tempDir(), 'five-hops.txt');
    const ok = await downloadToFile({
      url: new URL(`https://127.0.0.1:${port}/r?hop=0&max=5`),
      destPath: okDest,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    });
    expect(ok.bytes).toBe(2);

    const tooManyDest = path.join(tempDir(), 'six-hops.txt');
    await expect(
      downloadToFile({
        url: new URL(`https://127.0.0.1:${port}/r?hop=0&max=6`),
        destPath: tooManyDest,
        ca: [TEST_CA_PEM],
        allowedHosts: LOCAL_HOSTS,
      }),
    ).rejects.toThrow(DownloadError);
    expect(existsSync(tooManyDest)).toBe(false);
  });

  it('aborts and removes partial destPath when exceeding maxBytes', async () => {
    // 1) Streaming chunked response exceeding maxBytes
    const chunked = await startHttps((_req, res) => {
      res.writeHead(200, { 'transfer-encoding': 'chunked' });
      res.write(Buffer.alloc(60, 0x61));
      setTimeout(() => {
        if (!res.destroyed) {
          res.write(Buffer.alloc(60, 0x62));
          res.end();
        }
      }, 15);
    });
    const destChunked = path.join(tempDir(), 'over-chunked.bin');
    await expect(
      downloadToFile({
        url: new URL(`https://127.0.0.1:${chunked.port}/big`),
        destPath: destChunked,
        maxBytes: 100,
        ca: [TEST_CA_PEM],
        allowedHosts: LOCAL_HOSTS,
      }),
    ).rejects.toThrow(DownloadError);
    expect(existsSync(destChunked)).toBe(false);

    // 2) Declared Content-Length exceeding maxBytes
    const declared = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': '200' });
      res.end(Buffer.alloc(200, 0x63));
    });
    const destDeclared = path.join(tempDir(), 'over-cl.bin');
    await expect(
      downloadToFile({
        url: new URL(`https://127.0.0.1:${declared.port}/big`),
        destPath: destDeclared,
        maxBytes: 100,
        ca: [TEST_CA_PEM],
        allowedHosts: LOCAL_HOSTS,
      }),
    ).rejects.toThrow(DownloadError);
    expect(existsSync(destDeclared)).toBe(false);
  });

  it('downloads via an HTTP CONNECT proxy (HTTPS_PROXY) with custom ca and default allowlist', async () => {
    const creds = makeSanCert(['github.com', 'objects.githubusercontent.com']);
    const payload = Buffer.from('proxied-release-vsix');
    const origin = await startHttps((req, res) => {
      if (req.url === '/qualor-dev/qualor/releases/download/v1.2.3/a.vsix') {
        res.writeHead(302, {
          location: `https://objects.githubusercontent.com:${origin.port}/asset/a.vsix?X-Amz-Signature=secret`,
        });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-length': String(payload.length) });
      res.end(payload);
    }, creds);
    const proxy = await startProxy({ credentials: 'proxyuser:proxypass' });
    const destPath = path.join(tempDir(), 'proxied.vsix');

    // Uses default RELEASE_HOST_ALLOWLIST (github.com -> objects.githubusercontent.com).
    const res = await downloadToFile({
      url: new URL(
        `https://github.com:${origin.port}/qualor-dev/qualor/releases/download/v1.2.3/a.vsix`,
      ),
      destPath,
      ca: [creds.cert],
      env: { HTTPS_PROXY: proxy.url },
    });

    expect(res.bytes).toBe(payload.length);
    expect(readFileSync(destPath)).toEqual(payload);
    expect(proxy.heads).toHaveLength(2);
    expect(proxy.heads[0]?.split('\r\n')[0]).toBe(`CONNECT github.com:${origin.port} HTTP/1.1`);
    expect(proxy.heads[1]?.split('\r\n')[0]).toBe(
      `CONNECT objects.githubusercontent.com:${origin.port} HTTP/1.1`,
    );
    expect(origin.requests[1]?.headers['proxy-authorization']).toBeUndefined();
  });

  it('throws DownloadError on non-2xx status without leaving a partial file', async () => {
    const server = await startHttps((_req, res) => {
      res.writeHead(404, { 'content-length': '9' });
      res.end('not found');
    });
    const destPath = path.join(tempDir(), 'missing.vsix');

    const err = await downloadToFile({
      url: new URL(`https://127.0.0.1:${server.port}/missing.vsix`),
      destPath,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(DownloadError);
    expect((err as Error).message).toContain('404');
    expect(existsSync(destPath)).toBe(false);
  });

  it('removes partial file on mid-stream abort or truncated connection', async () => {
    const truncated = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': '1000' });
      res.write('partial');
      setTimeout(() => res.socket?.destroy(), 15);
    });
    const destTrunc = path.join(tempDir(), 'truncated.vsix');
    await expect(
      downloadToFile({
        url: new URL(`https://127.0.0.1:${truncated.port}/t`),
        destPath: destTrunc,
        ca: [TEST_CA_PEM],
        allowedHosts: LOCAL_HOSTS,
      }),
    ).rejects.toThrow(DownloadError);
    expect(existsSync(destTrunc)).toBe(false);

    const ac = new AbortController();
    const slow = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': '1000' });
      res.write('first-chunk');
      setTimeout(() => ac.abort(new Error('cancelled')), 20);
    });
    const destAbort = path.join(tempDir(), 'aborted.vsix');
    await expect(
      downloadToFile({
        url: new URL(`https://127.0.0.1:${slow.port}/slow`),
        destPath: destAbort,
        ca: [TEST_CA_PEM],
        allowedHosts: LOCAL_HOSTS,
        signal: ac.signal,
      }),
    ).rejects.toThrow(DownloadError);
    expect(existsSync(destAbort)).toBe(false);
  });

  it('enforces allowLoopbackHttp only when explicitly enabled for loopback hosts', async () => {
    const plain = await startHttp((_req, res) => {
      res.writeHead(200, { 'content-length': '2' });
      res.end('ok');
    });

    await expect(
      downloadToBuffer({
        url: new URL(`http://127.0.0.1:${plain.port}/x`),
        allowedHosts: LOCAL_HOSTS,
      }),
    ).rejects.toThrow(DownloadError);

    const buf = await downloadToBuffer({
      url: new URL(`http://127.0.0.1:${plain.port}/x`),
      allowedHosts: LOCAL_HOSTS,
      allowLoopbackHttp: true,
    });
    expect(buf).toEqual(Buffer.from('ok'));
  });

  it('times out stalled downloads promptly and cleans up partial files', async () => {
    const stalled = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': '1000' });
      res.write('partial');
      // Never finishes.
    });
    const destPath = path.join(tempDir(), 'stalled.vsix');
    const started = Date.now();
    await expect(
      downloadToFile({
        url: new URL(`https://127.0.0.1:${stalled.port}/slow`),
        destPath,
        timeoutMs: 250,
        ca: [TEST_CA_PEM],
        allowedHosts: LOCAL_HOSTS,
      }),
    ).rejects.toThrow(DownloadError);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(existsSync(destPath)).toBe(false);
  });

  it('gives up on a server that never answers the connection before the whole deadline', async () => {
    // Accepts the TCP connection and stays silent, so the TLS handshake never ends.
    const sockets: net.Socket[] = [];
    const silent = net.createServer((s) => {
      sockets.push(s);
      s.on('error', () => undefined);
    });
    await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve));
    const { port } = silent.address() as AddressInfo;
    const started = Date.now();
    try {
      await expect(
        downloadToBuffer({
          url: new URL(`https://127.0.0.1:${port}/silent`),
          connectTimeoutMs: 200,
          timeoutMs: 30_000,
          allowedHosts: LOCAL_HOSTS,
        }),
      ).rejects.toThrow(DownloadError);
      expect(Date.now() - started).toBeLessThan(5_000);
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => silent.close(resolve));
    }
  });

  it('gives a slow download the whole deadline, not the connect timeout', async () => {
    const slow = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': '2' });
      res.write('o');
      setTimeout(() => res.end('k'), 900);
    });
    const { bytes } = await downloadToFile({
      url: new URL(`https://127.0.0.1:${slow.port}/slow`),
      destPath: path.join(tempDir(), 'slow.bin'),
      connectTimeoutMs: 600,
      timeoutMs: 20_000,
      ca: [TEST_CA_PEM],
      allowedHosts: LOCAL_HOSTS,
    });
    expect(bytes).toBe(2);
  });

  it('aborts close-delimited responses exceeding maxBytes and removes partial file', async () => {
    const closeOver = await startHttps((_req, res) => {
      res.writeHead(200);
      res.write(Buffer.alloc(60, 0x78));
      setTimeout(() => {
        if (!res.destroyed) {
          res.write(Buffer.alloc(60, 0x79));
          res.end();
        }
      }, 15);
    });
    const destPath = path.join(tempDir(), 'close-over.bin');
    await expect(
      downloadToFile({
        url: new URL(`https://127.0.0.1:${closeOver.port}/big`),
        destPath,
        maxBytes: 100,
        ca: [TEST_CA_PEM],
        allowedHosts: LOCAL_HOSTS,
      }),
    ).rejects.toThrow(DownloadError);
    expect(existsSync(destPath)).toBe(false);
  });

  it('openConnection refuses non-HTTP/HTTPS protocols', async () => {
    await expect(
      openConnection({ url: new URL('ftp://example.com/file'), timeoutMs: 1_000 }),
    ).rejects.toThrow(RawHttpError);
  });

  it('swallows rmSync cleanup errors in createFileSink.abort() without emitting an unhandled rejection', async () => {
    const truncated = await startHttps((_req, res) => {
      res.writeHead(200, { 'content-length': '1000' });
      res.write('partial');
      setTimeout(() => res.socket?.destroy(), 15);
    });
    const destPath = path.join(tempDir(), 'locked-abort.vsix');

    const mockRmSync = vi.mocked(fs.rmSync);
    const originalImpl = mockRmSync.getMockImplementation();
    mockRmSync.mockImplementation(((target: fs.PathLike, ...rest: unknown[]) => {
      if (String(target) === destPath) {
        throw Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' });
      }
      return (originalImpl as (...args: unknown[]) => unknown)?.(target, ...rest);
    }) as typeof fs.rmSync);

    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);
    try {
      await expect(
        downloadToFile({
          url: new URL(`https://127.0.0.1:${truncated.port}/locked`),
          destPath,
          ca: [TEST_CA_PEM],
          allowedHosts: LOCAL_HOSTS,
        }),
      ).rejects.toThrow(DownloadError);
      await new Promise((resolve) => setTimeout(resolve, 25));
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      if (originalImpl) mockRmSync.mockImplementation(originalImpl);
      else mockRmSync.mockReset();
    }
  });
});
