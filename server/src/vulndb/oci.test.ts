import { createHash, randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, trustTestCa } from '../../test/tls';
import type { Resolver } from '../http/outbound';
import { VERSION } from '../index';
import { parseInternalHosts } from '../scm/url';
import {
  DOCKER_MANIFEST_TYPE,
  OCI_MANIFEST_TYPE,
  ociTesting,
  parseReference,
  TRIVY_LAYER_MEDIA_TYPE,
  type HttpsFileTestOptions,
  type OciProblem,
  type OciTestOptions,
} from './oci';

const { fetchHttpsFile, fetchLayerDescriptor, openBlob, openHttpsFile } = ociTesting;

const sha256 = (bytes: Buffer | string): string =>
  `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

const BLOB = randomBytes(200_000);
const LAYER_DIGEST = sha256(BLOB);
const USER = { username: 'robot', password: 's3cret' };
const BASIC = `Basic ${Buffer.from(`${USER.username}:${USER.password}`).toString('base64')}`;

function manifestOf(
  layers: unknown[] = [
    { mediaType: TRIVY_LAYER_MEDIA_TYPE, digest: LAYER_DIGEST, size: BLOB.length },
  ],
  mediaType = OCI_MANIFEST_TYPE,
): string {
  return JSON.stringify({
    schemaVersion: 2,
    mediaType,
    config: {
      mediaType: 'application/vnd.oci.empty.v1+json',
      digest: sha256('{}'),
      size: 2,
    },
    layers,
  });
}

interface Seen {
  path: string;
  authorization: string | undefined;
}

/** How the fake registry answers; reset before each test. */
interface Behaviour {
  /** The token realm demands these (HTTP Basic); null: anonymous tokens. */
  credentials: typeof USER | null;
  /** The challenge of a 401; null sends none. */
  challenge: string | null;
  /** The registry itself takes Basic credentials (a `Basic` challenge). */
  basicAtRegistry: boolean;
  /** The registry answers without any authorization (no 401 at all). */
  open: boolean;
  manifestStatus: number;
  manifest: string;
  manifestType: string;
  blobStatus: number;
  /** Where the blob redirects to; null serves it from the registry. */
  blobLocation: string | null;
  /** Sent in place of the token JSON; null sends the token. */
  tokenBody: string | null;
  /** Runs when the token service is asked, before it answers. */
  onToken: (() => void) | null;
  /** Takes over the manifest request: nothing is answered. */
  onManifest: (() => void) | null;
}

interface Host {
  host: string;
  seen: Seen[];
  /** Connections that spoke no HTTP to a plain-http server: a client's TLS handshake. */
  tlsAttempts: () => number;
  close: () => Promise<void>;
}

/**
 * A loopback server: plain http, or https with the test CA's certificate for 127.0.0.1 (which the
 * tests trust for the client while they run).
 */
async function serve(
  handle: (req: IncomingMessage, res: ServerResponse, host: string) => void,
  scheme: 'http' | 'https' = 'http',
): Promise<Host> {
  const seen: Seen[] = [];
  let host = '';
  const onRequest = (req: IncomingMessage, res: ServerResponse): void => {
    seen.push({ path: req.url ?? '', authorization: req.headers.authorization });
    handle(req, res, host);
  };
  const server =
    scheme === 'https'
      ? createHttpsServer({ key: TEST_SERVER_KEY_PEM, cert: TEST_SERVER_CERT_PEM }, onRequest)
      : createServer(onRequest);
  let tlsAttempts = 0;
  server.on('clientError', (_err, socket) => {
    tlsAttempts++;
    socket.destroy();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  host = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    host,
    seen,
    tlsAttempts: () => tlsAttempts,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

describe('parseReference', () => {
  it.each([
    [
      'ghcr.io/aquasecurity/trivy-db:2',
      { registry: 'ghcr.io', repository: 'aquasecurity/trivy-db', reference: '2' },
    ],
    [
      'registry.acme.example:5000/mirror/trivy-db:2',
      { registry: 'registry.acme.example:5000', repository: 'mirror/trivy-db', reference: '2' },
    ],
    [
      `ghcr.io/aquasecurity/trivy-db@sha256:${'ab'.repeat(32)}`,
      {
        registry: 'ghcr.io',
        repository: 'aquasecurity/trivy-db',
        reference: `sha256:${'ab'.repeat(32)}`,
      },
    ],
  ])('%s', (ref, parsed) => {
    expect(parseReference(ref)).toEqual(parsed);
  });

  it.each(['trivy-db:2', 'ghcr.io/aquasecurity/trivy-db', 'https://ghcr.io/a/b:2', 'GHCR.io/a:2'])(
    'refuses %s',
    (ref) => {
      expect(() => parseReference(ref)).toThrow(/not an OCI reference/);
    },
  );
});

describe('the OCI client', () => {
  /** The fake registry: plain http, which only the test-only `scheme: 'http'` reaches. */
  let registry: Host;
  /** The blob storage the registry redirects to, and a token realm on another origin: https. */
  let cdn: Host;
  /** Another listed origin, over plain http: nothing may ever reach it. */
  let plain: Host;
  let behaviour: Behaviour;
  let opts: OciTestOptions;
  let ref: string;
  let untrust: () => void;

  const tokenFor = (b: Behaviour): string => (b.credentials ? 'user-token' : 'anon-token');

  /** A token realm: Basic credentials checked when the behaviour demands them. */
  function answerToken(res: ServerResponse, authorization: string | undefined): void {
    behaviour.onToken?.();
    if (behaviour.credentials && authorization !== BASIC) {
      res.writeHead(401, { 'content-type': 'application/json' }).end('{"errors":[]}');
      return;
    }
    res
      .writeHead(200, { 'content-type': 'application/json' })
      .end(behaviour.tokenBody ?? JSON.stringify({ token: tokenFor(behaviour) }));
  }

  beforeAll(async () => {
    untrust = trustTestCa();
    registry = await serve((req, res, host) => {
      const url = new URL(req.url ?? '/', `http://${host}`);
      const authorization = req.headers.authorization;
      if (url.pathname === '/token') {
        answerToken(res, authorization);
        return;
      }
      const hop = /^\/hop\/(\d+)$/.exec(url.pathname);
      if (hop) {
        const n = Number(hop[1]);
        if (n === 0) res.writeHead(200).end(BLOB);
        else res.writeHead(302, { location: `/hop/${n - 1}` }).end();
        return;
      }
      const authorised =
        behaviour.open ||
        authorization === `Bearer ${tokenFor(behaviour)}` ||
        (behaviour.basicAtRegistry && authorization === BASIC);
      if (!authorised) {
        res.writeHead(
          401,
          behaviour.challenge === null ? {} : { 'www-authenticate': behaviour.challenge },
        );
        res.end('{"errors":[{"code":"UNAUTHORIZED"}]}');
        return;
      }
      if (url.pathname.startsWith('/v2/mirror/trivy-db/manifests/')) {
        if (behaviour.onManifest) {
          behaviour.onManifest();
          return;
        }
        res
          .writeHead(behaviour.manifestStatus, { 'content-type': behaviour.manifestType })
          .end(behaviour.manifestStatus === 200 ? behaviour.manifest : '{"errors":[]}');
        return;
      }
      if (url.pathname === `/v2/mirror/trivy-db/blobs/${LAYER_DIGEST}`) {
        if (behaviour.blobStatus !== 200) res.writeHead(behaviour.blobStatus).end();
        else if (behaviour.blobLocation !== null) {
          res.writeHead(307, { location: behaviour.blobLocation }).end();
        } else res.writeHead(200).end(BLOB);
        return;
      }
      res.writeHead(404).end();
    });
    cdn = await serve((req, res, host) => {
      const path = req.url ?? '';
      if (path.startsWith('/cdn/')) res.writeHead(200).end(BLOB);
      else if (path.startsWith('/cut/')) {
        res.writeHead(200, { 'content-length': String(BLOB.length) });
        res.write(BLOB.subarray(0, BLOB.length / 2), () => res.destroy());
      } else if (path.startsWith('/slow/')) {
        // The first half, then silence until the client hangs up.
        res.writeHead(200, { 'content-length': String(BLOB.length) });
        res.write(BLOB.subarray(0, BLOB.length / 2));
      } else if (path.startsWith('/token')) answerToken(res, req.headers.authorization);
      else if (path === '/deny') {
        res.writeHead(401, { 'www-authenticate': `Bearer realm="https://${host}/token"` }).end();
      } else if (path === '/to-plain') {
        res.writeHead(302, { location: `http://${plain.host}/blob` }).end();
      } else res.writeHead(404).end();
    }, 'https');
    plain = await serve((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"token":"plain"}');
    });
  });

  afterAll(async () => {
    untrust();
    await registry.close();
    await cdn.close();
    await plain.close();
  });

  beforeEach(() => {
    registry.seen.length = 0;
    cdn.seen.length = 0;
    plain.seen.length = 0;
    behaviour = {
      credentials: null,
      // The realm shares the registry's origin: plain http only under the test-only scheme.
      challenge: `Bearer realm="http://${registry.host}/token",service="fake-registry",scope="repository:mirror/trivy-db:pull"`,
      basicAtRegistry: false,
      open: false,
      manifestStatus: 200,
      manifest: manifestOf(),
      manifestType: OCI_MANIFEST_TYPE,
      blobStatus: 200,
      blobLocation: `https://${cdn.host}/cdn/blob?sig=signed`,
      tokenBody: null,
      onToken: null,
      onManifest: null,
    };
    opts = {
      internalHosts: parseInternalHosts(`${registry.host},${cdn.host},${plain.host}`),
      scheme: 'http',
    };
    ref = `${registry.host}/mirror/trivy-db:2`;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const tokenRequests = () => registry.seen.filter((s) => s.path.startsWith('/token'));

  async function bytesOf(blob: AsyncIterable<Buffer> | OciProblem): Promise<Buffer> {
    if (!(Symbol.asyncIterator in blob)) throw new Error(`a problem: ${JSON.stringify(blob)}`);
    const parts: Buffer[] = [];
    for await (const part of blob) parts.push(part);
    return Buffer.concat(parts);
  }

  describe('fetchLayerDescriptor', () => {
    it('gets an anonymous token from the realm and picks the Trivy layer', async () => {
      expect(await fetchLayerDescriptor(ref, {}, opts)).toEqual({
        digest: LAYER_DIGEST,
        size: BLOB.length,
      });
      const [token] = tokenRequests();
      expect(token?.authorization).toBeUndefined();
      const query = new URL(token?.path ?? '', 'http://x').searchParams;
      expect(query.get('service')).toBe('fake-registry');
      expect(query.get('scope')).toBe('repository:mirror/trivy-db:pull');
      const manifests = registry.seen.filter((s) => s.path.includes('/manifests/'));
      expect(manifests.map((s) => s.authorization)).toEqual([undefined, 'Bearer anon-token']);
    });

    it('reaches a registry over https only: no fallback to plain http, even for a listed one', async () => {
      const before = registry.tlsAttempts();
      const got = await fetchLayerDescriptor(ref, {}, { internalHosts: opts.internalHosts });
      expect(got).toMatchObject({ code: 'UNREACHABLE' });
      // One TLS handshake to the plain-http port, and never a plain-http request.
      expect(registry.tlsAttempts() - before).toBe(1);
      expect(registry.seen).toEqual([]);
    });

    it('sends basic credentials to an https token realm on another origin', async () => {
      behaviour.credentials = USER;
      behaviour.challenge = `Bearer realm="https://${cdn.host}/token",service="fake-registry"`;
      expect(await fetchLayerDescriptor(ref, USER, opts)).toMatchObject({ digest: LAYER_DIGEST });
      expect(cdn.seen.map((s) => s.authorization)).toEqual([BASIC]);
      const manifests = registry.seen.filter((s) => s.path.includes('/manifests/'));
      expect(manifests.map((s) => s.authorization)).toEqual([undefined, 'Bearer user-token']);
    });

    it('names a token realm on a private address the token service, not a redirect', async () => {
      const host = `localhost:${cdn.host.split(':')[1] ?? ''}`;
      behaviour.challenge = `Bearer realm="https://${host}/token",service="fake-registry"`;
      expect(await fetchLayerDescriptor(ref, {}, opts)).toEqual({
        code: 'BLOCKED',
        message: `${host} (the token service) resolves to a private, loopback or other non-public address; list it in QUALOR_VULNDB_INTERNAL_HOSTS to allow it`,
      });
      expect(cdn.seen).toEqual([]);
    });

    it('refuses a token realm over plain http before sending anything to it', async () => {
      behaviour.credentials = USER;
      behaviour.challenge = `Bearer realm="http://${plain.host}/token",service="fake-registry"`;
      const got = await fetchLayerDescriptor(ref, USER, opts);
      expect(got).toMatchObject({ code: 'BLOCKED' });
      expect((got as OciProblem).message).toMatch(/plain http/);
      expect(plain.seen).toEqual([]);
      expect(plain.tlsAttempts()).toBe(0);
    });

    it('sends basic credentials to the token realm only', async () => {
      behaviour.credentials = USER;
      expect(await fetchLayerDescriptor(ref, USER, opts)).toEqual({
        digest: LAYER_DIGEST,
        size: BLOB.length,
      });
      expect(tokenRequests().map((s) => s.authorization)).toEqual([BASIC]);
      const manifests = registry.seen.filter((s) => s.path.includes('/manifests/'));
      expect(manifests.map((s) => s.authorization)).toEqual([undefined, 'Bearer user-token']);
    });

    it('answers AUTH when the token realm refuses the credentials', async () => {
      behaviour.credentials = USER;
      const got = await fetchLayerDescriptor(ref, { ...USER, password: 'wrong' }, opts);
      expect(got).toMatchObject({ code: 'AUTH' });
      expect((got as OciProblem).message).toMatch(/401/);
    });

    it('answers AUTH when credentials are needed and none are set', async () => {
      behaviour.credentials = USER;
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'AUTH' });
    });

    it.each([
      ['no challenge', null],
      ['a Bearer challenge without a realm', 'Bearer service="fake-registry"'],
    ])('answers AUTH for a 401 with %s', async (_what, challenge) => {
      behaviour.challenge = challenge;
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'AUTH' });
      expect(tokenRequests()).toEqual([]);
    });

    it('reads only the Bearer challenge when a Basic challenge follows it', async () => {
      behaviour.challenge = `Bearer realm="http://${registry.host}/token",service="fake-registry", Basic realm="other"`;
      expect(await fetchLayerDescriptor(ref, {}, opts)).toEqual({
        digest: LAYER_DIGEST,
        size: BLOB.length,
      });
      const [token] = tokenRequests();
      expect(new URL(token?.path ?? '', 'http://x').searchParams.get('service')).toBe(
        'fake-registry',
      );
    });

    it('finds the Bearer challenge after another scheme', async () => {
      behaviour.challenge = `Negotiate, Bearer realm="http://${registry.host}/token",service="fake-registry"`;
      expect(await fetchLayerDescriptor(ref, {}, opts)).toEqual({
        digest: LAYER_DIGEST,
        size: BLOB.length,
      });
      const [token] = tokenRequests();
      expect(new URL(token?.path ?? '', 'http://x').searchParams.get('service')).toBe(
        'fake-registry',
      );
    });

    it('reads the parameters after a long word without an equals sign', async () => {
      // Under Node's header size cap; each letter of the word was once tried as a key.
      const word = 'a'.repeat(12_000);
      behaviour.challenge = `Bearer ${word}, realm="http://${registry.host}/token",service="fake-registry"`;
      const started = performance.now();
      expect(await fetchLayerDescriptor(ref, {}, opts)).toEqual({
        digest: LAYER_DIGEST,
        size: BLOB.length,
      });
      expect(performance.now() - started).toBeLessThan(5_000);
    });

    it('sends basic credentials to a registry that asks for them', async () => {
      behaviour.challenge = 'Basic realm="fake-registry"';
      behaviour.basicAtRegistry = true;
      expect(await fetchLayerDescriptor(ref, USER, opts)).toMatchObject({ digest: LAYER_DIGEST });
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'AUTH' });
    });

    it('answers NOT_FOUND for a 404 manifest', async () => {
      behaviour.manifestStatus = 404;
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'NOT_FOUND' });
    });

    it('answers BAD_ANSWER for a 500', async () => {
      behaviour.manifestStatus = 500;
      const got = await fetchLayerDescriptor(ref, {}, opts);
      expect(got).toMatchObject({ code: 'BAD_ANSWER' });
      expect((got as OciProblem).message).toMatch(/500/);
    });

    it('answers NO_LAYER for a manifest without the Trivy layer', async () => {
      behaviour.manifest = manifestOf([
        { mediaType: 'application/vnd.oci.image.layer.v1.tar+gzip', digest: LAYER_DIGEST, size: 9 },
      ]);
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'NO_LAYER' });
    });

    it('accepts a Docker v2 manifest', async () => {
      behaviour.manifest = manifestOf(undefined, DOCKER_MANIFEST_TYPE);
      behaviour.manifestType = DOCKER_MANIFEST_TYPE;
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ digest: LAYER_DIGEST });
    });

    it('answers BAD_ANSWER for an image index', async () => {
      behaviour.manifest = JSON.stringify({
        schemaVersion: 2,
        mediaType: 'application/vnd.oci.image.index.v1+json',
        manifests: [],
      });
      behaviour.manifestType = 'application/vnd.oci.image.index.v1+json';
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'BAD_ANSWER' });
    });

    it('answers BAD_ANSWER for a layer whose digest is not sha256', async () => {
      behaviour.manifest = manifestOf([
        { mediaType: TRIVY_LAYER_MEDIA_TYPE, digest: 'sha512:abc', size: 9 },
      ]);
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'BAD_ANSWER' });
    });

    it('answers TOO_LARGE for a layer over 2 GiB', async () => {
      behaviour.manifest = manifestOf([
        { mediaType: TRIVY_LAYER_MEDIA_TYPE, digest: LAYER_DIGEST, size: 2 * 1024 ** 3 + 1 },
      ]);
      expect(await fetchLayerDescriptor(ref, {}, opts)).toMatchObject({ code: 'TOO_LARGE' });
    });

    it('answers BAD_ANSWER for a manifest over 4 MiB', async () => {
      behaviour.manifestStatus = 200;
      behaviour.manifest = 'x'.repeat(4 * 1024 * 1024 + 1);
      expect(await fetchLayerDescriptor(ref, {}, opts)).toEqual({
        code: 'BAD_ANSWER',
        message: 'The registry answered more than 4 MiB for the manifest',
      });
    });

    it('answers BAD_ANSWER for a token answer over 1 MiB', async () => {
      behaviour.tokenBody = 'x'.repeat(1024 * 1024 + 1);
      expect(await fetchLayerDescriptor(ref, {}, opts)).toEqual({
        code: 'BAD_ANSWER',
        message: 'The token service answered more than 1 MiB',
      });
    });

    it('answers UNREACHABLE when the 15-minute deadline passes during the handshake', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      behaviour.onToken = () => vi.setSystemTime(Date.now() + 16 * 60_000);
      const got = await fetchLayerDescriptor(ref, {}, opts);
      expect(got).toMatchObject({ code: 'UNREACHABLE' });
      expect((got as OciProblem).message).toMatch(/15 min/);
    });

    it('answers UNREACHABLE when the caller gives up during the manifest request', async () => {
      const ac = new AbortController();
      behaviour.onManifest = () => ac.abort();
      const got = await fetchLayerDescriptor(ref, {}, { ...opts, signal: ac.signal });
      expect(got).toMatchObject({ code: 'UNREACHABLE' });
      expect((got as OciProblem).message).toMatch(/given up/);
    });

    it('sends nothing for a signal given up before the call', async () => {
      const got = await fetchLayerDescriptor(ref, {}, { ...opts, signal: AbortSignal.abort() });
      expect(got).toMatchObject({ code: 'UNREACHABLE' });
      expect(registry.seen).toEqual([]);
    });

    it('checks the manifest of a digest reference against the digest', async () => {
      const pinned = `${registry.host}/mirror/trivy-db@${sha256(behaviour.manifest)}`;
      expect(await fetchLayerDescriptor(pinned, {}, opts)).toMatchObject({
        digest: LAYER_DIGEST,
      });
      const other = `${registry.host}/mirror/trivy-db@${sha256('another manifest')}`;
      expect(await fetchLayerDescriptor(other, {}, opts)).toMatchObject({ code: 'BAD_ANSWER' });
    });

    it('answers BLOCKED for a registry on a private address that is not listed', async () => {
      const got = await fetchLayerDescriptor(ref, {}, { internalHosts: new Set(), scheme: 'http' });
      expect(got).toMatchObject({ code: 'BLOCKED' });
      expect((got as OciProblem).message).toMatch(/QUALOR_VULNDB_INTERNAL_HOSTS/);
      expect(registry.seen).toEqual([]);
    });

    it('answers UNREACHABLE when nothing listens', async () => {
      const gone = await serve(() => undefined);
      await gone.close();
      const got = await fetchLayerDescriptor(
        `${gone.host}/mirror/trivy-db:2`,
        {},
        { internalHosts: parseInternalHosts(gone.host), scheme: 'http' },
      );
      expect(got).toMatchObject({ code: 'UNREACHABLE' });
    });
  });

  describe('openBlob', () => {
    it('follows the redirect to a listed host and never sends the token there', async () => {
      const bytes = await bytesOf(await openBlob(ref, LAYER_DIGEST, {}, opts));
      expect(bytes.equals(BLOB)).toBe(true);
      expect(cdn.seen).toEqual([{ path: '/cdn/blob?sig=signed', authorization: undefined }]);
      const blobs = registry.seen.filter((s) => s.path.includes('/blobs/'));
      expect(blobs.map((s) => s.authorization)).toEqual([undefined, 'Bearer anon-token']);
    });

    it('never sends Basic credentials to the host a blob redirects to', async () => {
      behaviour.challenge = 'Basic realm="fake-registry"';
      behaviour.basicAtRegistry = true;
      const bytes = await bytesOf(await openBlob(ref, LAYER_DIGEST, USER, opts));
      expect(bytes.equals(BLOB)).toBe(true);
      const blobs = registry.seen.filter((s) => s.path.includes('/blobs/'));
      expect(blobs.map((s) => s.authorization)).toEqual([undefined, BASIC]);
      expect(cdn.seen).toEqual([{ path: '/cdn/blob?sig=signed', authorization: undefined }]);
    });

    it.each([
      ['an anonymous registry', true],
      ['a registry that gave a token', false],
    ])(
      'answers AUTH for a 401 from the redirect target of %s, without a handshake there',
      async (_what, open) => {
        behaviour.open = open;
        behaviour.credentials = USER;
        behaviour.blobLocation = `https://${cdn.host}/deny`;
        const got = await openBlob(ref, LAYER_DIGEST, USER, opts);
        expect(got).toMatchObject({ code: 'AUTH' });
        expect((got as OciProblem).message).toMatch(/401/);
        // One request to the storage, without credentials; its realm is never asked for a token.
        expect(cdn.seen).toEqual([{ path: '/deny', authorization: undefined }]);
        expect(tokenRequests().map((s) => s.authorization)).toEqual(open ? [] : [BASIC]);
      },
    );

    it.each([
      ['from the registry', () => `http://${plain.host}/blob`],
      ['from an https host', () => `https://${cdn.host}/to-plain`],
    ])('answers BLOCKED for a redirect %s to plain http on a listed host', async (_w, location) => {
      behaviour.blobLocation = location();
      const got = await openBlob(ref, LAYER_DIGEST, {}, opts);
      expect(got).toMatchObject({ code: 'BLOCKED' });
      expect((got as OciProblem).message).toMatch(/plain http/);
      expect(plain.seen).toEqual([]);
      expect(plain.tlsAttempts()).toBe(0);
    });

    it('throws from the chunks when the download is cut halfway', async () => {
      behaviour.blobLocation = `https://${cdn.host}/cut/blob`;
      const blob = await openBlob(ref, LAYER_DIGEST, {}, opts);
      await expect(bytesOf(blob)).rejects.toMatchObject({
        name: 'OutboundStreamError',
        cause: 'connection',
      });
    });

    it('cuts a blob when the caller gives up mid-stream', async () => {
      behaviour.blobLocation = `https://${cdn.host}/slow/blob`;
      const ac = new AbortController();
      const blob = await openBlob(ref, LAYER_DIGEST, {}, { ...opts, signal: ac.signal });
      if (!(Symbol.asyncIterator in blob)) throw new Error('a problem');
      const read = async (): Promise<void> => {
        for await (const part of blob) if (part.length > 0) ac.abort();
      };
      await expect(read()).rejects.toMatchObject({
        name: 'OutboundStreamError',
        cause: 'aborted',
      });
    });

    it('streams a blob the registry serves itself', async () => {
      behaviour.blobLocation = null;
      const bytes = await bytesOf(await openBlob(ref, LAYER_DIGEST, {}, opts));
      expect(bytes.equals(BLOB)).toBe(true);
    });

    it.each([
      ['https', 'https'],
      ['http', 'http'],
    ])('answers BLOCKED for a redirect over %s to a host outside the list', async (_s, scheme) => {
      const port = cdn.host.split(':')[1] ?? '';
      behaviour.blobLocation = `${scheme}://localhost:${port}/cdn/blob`;
      const got = await openBlob(ref, LAYER_DIGEST, {}, opts);
      expect(got).toMatchObject({ code: 'BLOCKED' });
      expect((got as OciProblem).message).toMatch(/localhost/);
      expect(cdn.seen).toEqual([]);
    });

    it('follows at most 5 redirects', async () => {
      behaviour.blobLocation = `http://${registry.host}/hop/4`;
      const bytes = await bytesOf(await openBlob(ref, LAYER_DIGEST, {}, opts));
      expect(bytes.equals(BLOB)).toBe(true);

      behaviour.blobLocation = `http://${registry.host}/hop/5`;
      const got = await openBlob(ref, LAYER_DIGEST, {}, opts);
      expect(got).toMatchObject({ code: 'BAD_ANSWER' });
      expect((got as OciProblem).message).toMatch(/redirect/);
    });

    it('answers NOT_FOUND for a 404 blob', async () => {
      behaviour.blobStatus = 404;
      expect(await openBlob(ref, LAYER_DIGEST, {}, opts)).toMatchObject({ code: 'NOT_FOUND' });
    });

    it('answers AUTH when the blob needs credentials that are wrong', async () => {
      behaviour.credentials = USER;
      expect(await openBlob(ref, LAYER_DIGEST, { ...USER, password: 'no' }, opts)).toMatchObject({
        code: 'AUTH',
      });
    });
  });
});

describe('fetchHttpsFile', () => {
  const FILE = Buffer.from('{"catalogVersion":"2026.10.31"}');
  const GZ = randomBytes(5_000);
  const ETAG = '"kev-2026.10.31"';
  const LAST_MODIFIED = 'Fri, 31 Oct 2026 08:00:00 GMT';
  /** The file host: plain http, which only the test-only `scheme: 'http'` reaches. */
  let files: Host;
  /** An https host on 127.0.0.1 and localhost. */
  let tls: Host;
  /** Another origin over plain http: nothing may ever reach it. */
  let elsewhere: Host;
  let requests: IncomingMessage['headers'][];
  let lookups: string[];
  let untrust: () => void;
  const resolve: Resolver = async (hostname) => {
    await Promise.resolve();
    lookups.push(hostname);
    return [{ address: '127.0.0.1', family: 4 }];
  };
  const portOf = (host: Host): string => host.host.split(':')[1] ?? '';
  /** Answers `range: bytes=0-<n>` over GZ. */
  const answerRange = (req: IncomingMessage, res: ServerResponse) => {
    const last = Number(/^bytes=0-(\d+)$/.exec(req.headers.range ?? '')?.[1]);
    const part = GZ.subarray(0, last + 1);
    const range = `bytes 0-${part.length - 1}/${GZ.length}`;
    res.writeHead(206, { etag: ETAG, 'content-range': range }).end(part);
  };
  const options = (more: Partial<HttpsFileTestOptions> = {}): HttpsFileTestOptions => ({
    internalHosts: parseInternalHosts(`${files.host},${elsewhere.host}`),
    maxBytes: 1024 * 1024,
    scheme: 'http',
    resolve,
    ...more,
  });

  beforeAll(async () => {
    untrust = trustTestCa();
    files = await serve((req, res) => {
      requests.push(req.headers);
      switch (req.url) {
        case '/kev.json':
          if (req.headers['if-none-match'] === ETAG) res.writeHead(304, { etag: ETAG }).end();
          else res.writeHead(200, { etag: ETAG, 'last-modified': LAST_MODIFIED }).end(FILE);
          return;
        case '/epss/epss_scores-current.csv.gz':
          res.writeHead(302, { location: 'epss_scores-2026-10-31.csv.gz' }).end();
          return;
        case '/epss/epss_scores-2026-10-31.csv.gz':
          if (req.headers['if-none-match'] === ETAG) res.writeHead(304, { etag: ETAG }).end();
          else res.writeHead(200).end(GZ);
          return;
        case '/to-plain':
          res.writeHead(302, { location: `http://${elsewhere.host}/file` }).end();
          return;
        case '/to-localhost':
          res.writeHead(302, { location: `https://localhost:${portOf(tls)}/file` }).end();
          return;
        case '/out-and-back':
          res.writeHead(302, { location: `https://localhost:${portOf(tls)}/back` }).end();
          return;
        case '/forbidden':
          res.writeHead(403).end();
          return;
        case '/ranged':
          answerRange(req, res);
          return;
        default:
          res.writeHead(404).end();
      }
    });
    tls = await serve((req, res) => {
      requests.push(req.headers);
      if (req.url === '/back') {
        res.writeHead(302, { location: `http://${files.host}/kev.json` }).end();
      } else res.writeHead(200).end(FILE);
    }, 'https');
    elsewhere = await serve((_req, res) => {
      res.writeHead(200).end('plain');
    });
  });

  afterAll(async () => {
    untrust();
    await files.close();
    await tls.close();
    await elsewhere.close();
  });

  beforeEach(() => {
    files.seen.length = 0;
    tls.seen.length = 0;
    elsewhere.seen.length = 0;
    requests = [];
    lookups = [];
  });

  it('answers the file of a 200 with its etag and last-modified', async () => {
    expect(await fetchHttpsFile(`http://${files.host}/kev.json`, options())).toEqual({
      kind: 'file',
      body: FILE,
      etag: ETAG,
      lastModified: LAST_MODIFIED,
    });
  });

  it('sends the stored validators, and answers not_modified for a 304', async () => {
    const got = await fetchHttpsFile(
      `http://${files.host}/kev.json`,
      options({ etag: ETAG, lastModified: LAST_MODIFIED }),
    );
    expect(got).toEqual({ kind: 'not_modified' });
    expect(requests[0]?.['if-none-match']).toBe(ETAG);
    expect(requests[0]?.['if-modified-since']).toBe(LAST_MODIFIED);
  });

  it('follows a relative redirect on the same origin', async () => {
    const got = await fetchHttpsFile(
      `http://${files.host}/epss/epss_scores-current.csv.gz`,
      options(),
    );
    expect(got).toMatchObject({ kind: 'file', etag: null, lastModified: null });
    expect((got as { body: Buffer }).body.equals(GZ)).toBe(true);
    expect(files.seen.map((s) => s.path)).toEqual([
      '/epss/epss_scores-current.csv.gz',
      '/epss/epss_scores-2026-10-31.csv.gz',
    ]);
  });

  it("sends the validators to each hop on the stored URL's origin", async () => {
    await fetchHttpsFile(
      `http://${files.host}/epss/epss_scores-current.csv.gz`,
      options({ etag: ETAG, lastModified: LAST_MODIFIED }),
    );
    expect(requests).toHaveLength(2);
    for (const headers of requests) {
      expect(headers['if-none-match']).toBe(ETAG);
      expect(headers['if-modified-since']).toBe(LAST_MODIFIED);
    }
  });

  it('sends no validators to a hop on another origin', async () => {
    const listed = parseInternalHosts(`${files.host},localhost:${portOf(tls)}`);
    const got = await fetchHttpsFile(
      `http://${files.host}/to-localhost`,
      options({ internalHosts: listed, etag: ETAG, lastModified: LAST_MODIFIED }),
    );
    expect(got).toMatchObject({ kind: 'file' });
    expect(requests).toHaveLength(2);
    expect(requests[0]?.['if-none-match']).toBe(ETAG);
    expect(requests[0]?.['if-modified-since']).toBe(LAST_MODIFIED);
    expect(requests[1]?.['if-none-match']).toBeUndefined();
    expect(requests[1]?.['if-modified-since']).toBeUndefined();
  });

  it("sends the validators again on a hop back to the stored URL's origin", async () => {
    const listed = parseInternalHosts(`${files.host},localhost:${portOf(tls)}`);
    const got = await fetchHttpsFile(
      `http://${files.host}/out-and-back`,
      options({ internalHosts: listed, etag: ETAG, lastModified: LAST_MODIFIED }),
    );
    expect(got).toEqual({ kind: 'not_modified' });
    expect(requests.map((h) => [h['if-none-match'], h['if-modified-since']])).toEqual([
      [ETAG, LAST_MODIFIED],
      [undefined, undefined],
      [ETAG, LAST_MODIFIED],
    ]);
  });

  it('answers not_modified when the redirected hop answers 304', async () => {
    const got = await fetchHttpsFile(
      `http://${files.host}/epss/epss_scores-current.csv.gz`,
      options({ etag: ETAG }),
    );
    expect(got).toEqual({ kind: 'not_modified' });
  });

  it('answers BLOCKED for a redirect to plain http on another origin', async () => {
    const got = await fetchHttpsFile(`http://${files.host}/to-plain`, options());
    expect(got).toMatchObject({ code: 'BLOCKED' });
    expect((got as OciProblem).message).toMatch(/plain http/);
    expect(elsewhere.seen).toEqual([]);
  });

  it('refuses a redirect to a host on a private address unless that host is listed', async () => {
    const got = await fetchHttpsFile(`http://${files.host}/to-localhost`, options());
    expect(got).toMatchObject({ code: 'BLOCKED' });
    expect((got as OciProblem).message).toMatch(/^The download redirected to localhost:/);
    expect((got as OciProblem).message).toMatch(/QUALOR_VULNDB_INTERNAL_HOSTS/);
    expect(lookups).toEqual(['localhost']);
    expect(tls.seen).toEqual([]);

    const listed = parseInternalHosts(`${files.host},localhost:${portOf(tls)}`);
    const allowed = await fetchHttpsFile(
      `http://${files.host}/to-localhost`,
      options({ internalHosts: listed }),
    );
    expect(allowed).toMatchObject({ kind: 'file', body: FILE });
    expect(tls.seen.map((s) => s.path)).toEqual(['/file']);
  });

  it('reaches a file over https only: no plain http without the test scheme', async () => {
    const got = await fetchHttpsFile(`http://${files.host}/kev.json`, {
      internalHosts: options().internalHosts,
      maxBytes: 1024,
    });
    expect(got).toMatchObject({ code: 'BLOCKED' });
    expect(files.seen).toEqual([]);
  });

  it('answers NOT_FOUND for a 404 and AUTH for a 403', async () => {
    const missing = await fetchHttpsFile(`http://${files.host}/missing`, options());
    expect(missing).toMatchObject({ code: 'NOT_FOUND' });
    expect((missing as OciProblem).message).toMatch(/^The file was not found \(.*404\)$/);
    expect(await fetchHttpsFile(`http://${files.host}/forbidden`, options())).toMatchObject({
      code: 'AUTH',
    });
  });

  it('answers TOO_LARGE for a body over maxBytes', async () => {
    const got = await fetchHttpsFile(
      `http://${files.host}/epss/epss_scores-current.csv.gz`,
      options({ maxBytes: 1_000 }),
    );
    expect(got).toMatchObject({ code: 'TOO_LARGE' });
  });

  it('reads the first bytes of a file, and says whether that is all of it', async () => {
    const read = (path: string, bytes: number) =>
      fetchHttpsFile(`http://${files.host}${path}`, options({ range: { bytes } }));
    expect(await read('/ranged', 100)).toEqual({
      kind: 'file',
      body: GZ.subarray(0, 100),
      etag: ETAG,
      lastModified: null,
      complete: false,
    });
    expect(requests[0]?.range).toBe('bytes=0-99');
    expect(await read('/ranged', 5_000)).toMatchObject({ body: GZ, complete: true });
    expect(await read('/ranged', 9_000)).toMatchObject({ body: GZ, complete: true });
    // A host that does not know ranges answers with the whole file.
    expect(await read('/kev.json', 5)).toMatchObject({ body: FILE, complete: true });
  });

  it('opens a file as a stream', async () => {
    const got = await openHttpsFile(
      `http://${files.host}/epss/epss_scores-current.csv.gz`,
      options(),
    );
    if ('code' in got) throw new Error(got.message);
    const chunks: Buffer[] = [];
    for await (const chunk of got) chunks.push(chunk);
    expect(Buffer.concat(chunks).equals(GZ)).toBe(true);
  });

  it('answers with the problem of a file that cannot be opened', async () => {
    const open = (path: string, more: Partial<HttpsFileTestOptions> = {}) =>
      openHttpsFile(`http://${files.host}${path}`, options(more));
    expect(await open('/missing')).toMatchObject({ code: 'NOT_FOUND' });
    expect(await open('/forbidden')).toMatchObject({ code: 'AUTH' });
    expect(await open('/to-plain')).toMatchObject({ code: 'BLOCKED' });
    const unlisted = await open('/kev.json', { internalHosts: new Set() });
    expect(unlisted).toMatchObject({ code: 'BLOCKED' });
  });

  it('cuts a stream over its cap', async () => {
    const got = await openHttpsFile(
      `http://${files.host}/epss/epss_scores-2026-10-31.csv.gz`,
      options({ maxBytes: 1_000 }),
    );
    if ('code' in got) throw new Error(got.message);
    await expect(async () => {
      for await (const chunk of got) expect(chunk.length).toBeGreaterThan(0);
    }).rejects.toMatchObject({ cause: 'too_large' });
  });

  it('identifies itself with the user agent only', async () => {
    await fetchHttpsFile(`http://${files.host}/kev.json`, options());
    expect(requests).toHaveLength(1);
    const sent = Object.entries(requests[0] ?? {}).filter(
      ([name]) => name !== 'host' && name !== 'connection',
    );
    expect(sent).toEqual([['user-agent', `Qualor/${VERSION}`]]);
    expect(files.seen[0]?.authorization).toBeUndefined();
  });
});
