import { createHash } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import {
  outboundRequest,
  outboundStream,
  type OutboundFailed,
  type Resolver,
} from '../http/outbound';
import { VERSION } from '../index';
import { isInternalHostAllowed, scmRefusedAddress } from '../scm/url';
import { VULNDB_REPOSITORY_PATTERN } from './settings';

export const TRIVY_LAYER_MEDIA_TYPE = 'application/vnd.aquasec.trivy.db.layer.v1.tar+gzip';
export const OCI_MANIFEST_TYPE = 'application/vnd.oci.image.manifest.v1+json';
export const DOCKER_MANIFEST_TYPE = 'application/vnd.docker.distribution.manifest.v2+json';
/** Redirects followed by hand, each one checked as the first request was. */
export const MAX_REDIRECTS = 5;
/** The download caps: the layer's size, the whole download, and the wait between two chunks. */
export const DOWNLOAD_MAX_BYTES = 2 * 1024 ** 3;
export const DOWNLOAD_TOTAL_MS = 15 * 60_000;
export const DOWNLOAD_IDLE_MS = 60_000;
/** A token or manifest request, and the wait for a blob's status line. */
const REQUEST_TIMEOUT_MS = 30_000;
/** The OCI distribution spec's recommended manifest limit. */
const MANIFEST_MAX_BYTES = 4 * 1024 * 1024;
const TOKEN_MAX_BYTES = 1024 * 1024;
/** A refused answer's body is read only this far (outbound reads it only to classify it). */
const ERROR_BODY_BYTES = 64 * 1024;
const INTERNAL_HOSTS_VARIABLE = 'QUALOR_VULNDB_INTERNAL_HOSTS';
const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export interface OciReference {
  /** `host` or `host:port`. */
  registry: string;
  repository: string;
  /** A tag, or a `sha256:` digest. */
  reference: string;
}

/** Credentials for a mirror: sent as HTTP Basic to the token service (or a Basic registry). */
export interface OciAuth {
  username?: string;
  password?: string;
}

export interface OciOptions {
  /** `config.vulndb.internalHosts`: only a request to one of these may reach a private address. */
  internalHosts: ReadonlySet<string>;
  /** Tests substitute DNS; the default is the system resolver. */
  resolve?: Resolver;
  /** The caller gives up: the exchange (and a blob's stream) is cut. */
  signal?: AbortSignal;
}

/**
 * The options of {@link ociTesting}. No production caller and no setting or variable sets
 * `scheme` (ruling R8: plain-http registries are not supported). Tests set `http` to run a
 * plain-http fake registry. It covers the registry origin alone: a token realm or a redirect on
 * any other origin must be https.
 */
export interface OciTestOptions extends OciOptions {
  /** The registry origin's scheme; https when left out. */
  scheme?: 'https' | 'http';
}

export type OciProblemCode =
  'AUTH' | 'NOT_FOUND' | 'NO_LAYER' | 'BLOCKED' | 'UNREACHABLE' | 'BAD_ANSWER' | 'TOO_LARGE';

/** What went wrong, with a short text for an administrator (never a URL query or a secret). */
export interface OciProblem {
  code: OciProblemCode;
  message: string;
  /** The status of an answer that is none of the other codes. */
  status?: number;
}

export interface LayerDescriptor {
  digest: string;
  size: number;
}

export function isOciProblem(value: unknown): value is OciProblem {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

const problem = (code: OciProblemCode, message: string): OciProblem => ({ code, message });

/**
 * `registry/path/name:tag` or `registry/path/name@sha256:<hex>`, as the settings store it (the
 * first segment is always the registry). Throws for anything else.
 */
export function parseReference(ref: string): OciReference {
  if (ref.length > 512 || !VULNDB_REPOSITORY_PATTERN.test(ref)) {
    throw new Error('not an OCI reference (registry/repository:tag or @sha256:<digest>)');
  }
  const at = ref.indexOf('@');
  const split = at === -1 ? ref.lastIndexOf(':') : at;
  const name = ref.slice(0, split);
  const slash = name.indexOf('/');
  return {
    registry: name.slice(0, slash),
    repository: name.slice(slash + 1),
    reference: ref.slice(split + 1),
  };
}

/** Where one call's requests may go, and until when. */
interface Reach {
  opts: OciTestOptions;
  /** The first request's origin: `https://host` (`http://` only under a test's `scheme`). */
  origin: string;
  /** When the whole call must be over (epoch ms). */
  deadline: number;
  /** How failure texts name the other side: "The registry host could not be resolved". */
  noun: string;
}

/** One registry call: the reference, the credentials, and what the registry handed out so far. */
interface Session extends Reach {
  ref: OciReference;
  auth: OciAuth;
  /** The registry's `authorization` header, once the handshake gave one. */
  authorization: string | null;
}

type Mode = 'buffer' | 'stream';

type Got =
  | { kind: 'response'; url: URL; status: number; headers: IncomingHttpHeaders; body: Buffer }
  | { kind: 'stream'; url: URL; chunks: AsyncIterable<Buffer> }
  /** No answer from `url`. */
  | { kind: 'failed'; url: URL; failed: OutboundFailed };

/** A response header as Node gives it: absent, once, or repeated. */
type HeaderValue = string | string[] | undefined;

function single(value: HeaderValue): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/** Every value of a header, in order. */
function headerValues(header: HeaderValue): string[] {
  if (Array.isArray(header)) return header;
  return header === undefined ? [] : [header];
}

function withHost(reason: string, host: string): string {
  return reason.includes(host) ? reason : `${reason} (${host})`;
}

/**
 * Whom a chain of hops started at: its origin and how texts name it. With `named`, a hop on that
 * origin names it too ("<host> (the token service) …"): the token realm, which the registry only
 * named, so it is no redirect and not the registry either.
 */
type Start = Pick<Reach, 'origin' | 'noun'> & { named?: true };

/**
 * What an exchange without an answer is. An answer over its cap is TOO_LARGE, or, with `tooLarge`
 * (the manifest and the token: no cap there is a contract), BAD_ANSWER with that text. A hop on
 * another origin than the start's names itself as a redirect.
 */
function problemOf(failed: OutboundFailed, url: URL, start: Start, tooLarge?: string): OciProblem {
  switch (failed.cause) {
    case 'not_public': {
      const own = start.named === true ? `${url.host} (the ${start.noun})` : url.host;
      const hop =
        url.origin === start.origin
          ? `${own} resolves to a private, loopback or other non-public address; list it in`
          : `The ${start.noun} redirected to ${url.host}, which resolves to a private, loopback or other non-public address; list ${url.host} in`;
      return problem('BLOCKED', `${hop} ${INTERNAL_HOSTS_VARIABLE} to allow it`);
    }
    case 'refused_address':
      return problem('BLOCKED', `${url.host} resolves to a link-local or cloud metadata address`);
    case 'too_large':
      return tooLarge === undefined
        ? problem('TOO_LARGE', failed.reason)
        : problem('BAD_ANSWER', tooLarge);
    case 'invalid_url':
    case 'request':
      return problem('BAD_ANSWER', withHost(failed.reason, url.host));
    default:
      return problem('UNREACHABLE', withHost(failed.reason, url.host));
  }
}

/** What a final answer outside 2xx is. */
function statusProblem(got: { url: URL; status: number }, missing: string): OciProblem {
  const answered = `${got.url.host} answered ${got.status}`;
  if (got.status === 401 || got.status === 403) return problem('AUTH', answered);
  if (got.status === 404) return problem('NOT_FOUND', `${missing} (${answered})`);
  return { ...problem('BAD_ANSWER', answered), status: got.status };
}

/**
 * Ruling R8: every URL is https. Plain http only for the call's own origin when a test set
 * `scheme: 'http'` (its own redirects and a token realm on that same origin); never in production.
 */
function schemeProblem(session: Reach, url: URL): OciProblem | null {
  if (url.protocol === 'https:') return null;
  if (url.protocol === 'http:' && url.origin === session.origin) return null;
  if (url.protocol === 'http:') {
    return problem('BLOCKED', `${url.host} is reached over plain http; only https is allowed`);
  }
  return problem('BLOCKED', 'The registry sent a URL that is not https');
}

/**
 * One request, with no redirect followed (http/outbound.ts), over https ({@link schemeProblem}).
 * Only a host in the internal-host list may resolve to a private address. Link-local and cloud
 * metadata addresses are never reached, and loopback only for a loopback host.
 */
async function exchange(
  session: Reach,
  url: URL,
  headers: Record<string, string>,
  mode: Mode,
  maxBytes: number,
): Promise<Got | OciProblem> {
  const refused = schemeProblem(session, url);
  if (refused !== null) return refused;
  const internal = isInternalHostAllowed(url, session.opts.internalHosts);
  const remainingMs = session.deadline - Date.now();
  if (remainingMs <= 0) {
    return problem(
      'UNREACHABLE',
      `The download was not complete within ${DOWNLOAD_TOTAL_MS / 60_000} min`,
    );
  }
  const request = { url: url.href, method: 'GET' as const, headers };
  const reach = {
    allowInternalHosts: internal,
    refuseAddress: scmRefusedAddress(url),
    names: { noun: session.noun, target: url.host },
    ...(session.opts.resolve ? { resolve: session.opts.resolve } : {}),
    ...(session.opts.signal ? { signal: session.opts.signal } : {}),
  };
  if (mode === 'buffer') {
    const got = await outboundRequest(request, {
      ...reach,
      timeoutMs: Math.min(REQUEST_TIMEOUT_MS, remainingMs),
      maxResponseBytes: maxBytes,
      overflow: 'fail',
    });
    if (got.kind === 'failed') return { kind: 'failed', url, failed: got };
    return { kind: 'response', url, status: got.status, headers: got.headers, body: got.body };
  }
  const got = await outboundStream(request, {
    ...reach,
    limits: {
      firstByteMs: Math.min(REQUEST_TIMEOUT_MS, remainingMs),
      idleMs: DOWNLOAD_IDLE_MS,
      totalMs: remainingMs,
      maxStreamBytes: maxBytes,
      maxErrorBytes: ERROR_BODY_BYTES,
    },
  });
  if (got.kind === 'failed') return { kind: 'failed', url, failed: got };
  if (got.kind === 'stream') return { kind: 'stream', url, chunks: got.chunks };
  return { kind: 'response', url, status: got.status, headers: got.headers, body: got.body };
}

/** The headers of one hop: `authorization` and `extra` only on the start URL's origin. */
function hopHeaders(
  url: URL,
  start: URL,
  authorization: string | null,
  accept: string | null,
  extra: Record<string, string>,
): Record<string, string> {
  const sameOrigin = url.origin === start.origin;
  const headers: Record<string, string> = {
    ...(sameOrigin ? extra : {}),
    'user-agent': `Qualor/${VERSION}`,
  };
  if (accept !== null) headers.accept = accept;
  if (authorization !== null && sameOrigin) headers.authorization = authorization;
  return headers;
}

/**
 * A request to `start` and the redirects it answers with, by hand, at most {@link MAX_REDIRECTS}.
 * Every hop is checked again ({@link exchange}): a redirect to http is BLOCKED. `authorization`
 * goes only to `start`'s origin (the registry, or the token realm), so credentials never reach the
 * host a blob redirects to (ruling R9). `extra` goes to the hops on the start URL's origin, never to
 * another one.
 */
async function follow(
  session: Reach,
  start: URL,
  authorization: string | null,
  accept: string | null,
  mode: Mode,
  maxBytes: number,
  extra: Record<string, string>,
): Promise<Got | OciProblem> {
  let url = start;
  for (let redirects = 0; ; redirects++) {
    const headers = hopHeaders(url, start, authorization, accept, extra);
    const got = await exchange(session, url, headers, mode, maxBytes);
    if (isOciProblem(got) || got.kind !== 'response' || !REDIRECT_STATUSES.has(got.status)) {
      return got;
    }
    if (redirects === MAX_REDIRECTS) {
      return problem('BAD_ANSWER', `${url.host} answered more than ${MAX_REDIRECTS} redirects`);
    }
    const location = single(got.headers.location);
    if (location === undefined || location === '') {
      return problem('BAD_ANSWER', `${url.host} answered a redirect without a location`);
    }
    try {
      url = new URL(location, url);
    } catch {
      return problem('BAD_ANSWER', `${url.host} answered a redirect to an invalid URL`);
    }
  }
}

/** A request to the registry origin, with the session's authorization. */
function reach(
  session: Session,
  path: string,
  accept: string | null,
  mode: Mode,
  maxBytes: number,
): Promise<Got | OciProblem> {
  const url = new URL(path, session.origin);
  return follow(session, url, session.authorization, accept, mode, maxBytes, {});
}

interface Challenge {
  scheme: 'bearer' | 'basic';
  params: Record<string, string>;
}

/** The parts of a header value between the commas that are outside quoted strings. */
function topLevelParts(value: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let quoted = false;
  let escaped = false;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (escaped) escaped = false;
    else if (quoted && c === '\\') escaped = true;
    else if (c === '"') quoted = !quoted;
    else if (c === ',' && !quoted) {
      parts.push(value.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(value.slice(start));
  return parts;
}

/**
 * The challenges of a `www-authenticate` header: a challenge starts at the start of the header or
 * after a comma, at a word that is not followed by `=` (a word followed by `=` is a parameter; a
 * token68 after a space belongs to its scheme). Each has its own parameters only.
 */
function challengesOf(value: string): { scheme: string; text: string }[] {
  const found: { scheme: string; text: string[] }[] = [];
  for (const part of topLevelParts(value)) {
    const isParameter = /^\s*[^\s=,"]+\s*=/.test(part);
    const start = isParameter ? null : /^\s*([^\s=,"]+)(?:\s+(.*))?$/s.exec(part);
    if (start) found.push({ scheme: start[1] ?? '', text: [start[2] ?? ''] });
    else found.at(-1)?.text.push(part);
  }
  return found.map((c) => ({ scheme: c.scheme, text: c.text.join(',') }));
}

/** The first Bearer or Basic challenge of a `www-authenticate` header, with its own parameters. */
function parseChallenge(header: HeaderValue): Challenge | null {
  for (const value of headerValues(header)) {
    for (const { scheme, text } of challengesOf(value)) {
      const lower = scheme.toLowerCase();
      if (lower !== 'bearer' && lower !== 'basic') continue;
      const params: Record<string, string> = {};
      // A key starts where a run of name characters starts (after any leading digits, dashes or
      // underscores), so a long run without `=` is read once, not from each of its letters.
      const pairs =
        /(?<![a-z0-9_-])[0-9_-]*([a-z][a-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]*))/gi;
      for (const [, key = '', quoted, bare = ''] of text.matchAll(pairs)) {
        params[key.toLowerCase()] = quoted === undefined ? bare : quoted.replace(/\\(.)/g, '$1');
      }
      return { scheme: lower, params };
    }
  }
  return null;
}

function basicOf(auth: OciAuth): string | null {
  const username = auth.username ?? '';
  const password = auth.password ?? '';
  if (username === '' && password === '') return null;
  const pair = `${username}:${password}`;
  return `Basic ${Buffer.from(pair).toString('base64')}`;
}

/**
 * Where to ask for a Bearer token: the challenge's realm (https, ruling R9), with its service and
 * a pull scope for the session's repository; else the problem.
 */
function tokenUrl(session: Session, challenge: Challenge | null): URL | OciProblem {
  const realm = challenge?.params.realm;
  if (realm === undefined || realm === '') {
    return problem('AUTH', 'The registry answered 401 without naming a token service');
  }
  let url: URL;
  try {
    url = new URL(realm);
  } catch {
    return problem('BAD_ANSWER', 'The registry named a token service URL that is not valid');
  }
  // Ruling R9: the realm must be https before any credentials are attached to a request to it.
  const insecure = schemeProblem(session, url);
  if (insecure !== null) return insecure;
  const service = challenge?.params.service;
  if (service !== undefined && service !== '') url.searchParams.set('service', service);
  url.searchParams.set('scope', `repository:${session.ref.repository}:pull`);
  return url;
}

/** The `token` (else `access_token`) of a token service's JSON answer; undefined without JSON. */
function tokenIn(body: Buffer): unknown {
  try {
    const json = JSON.parse(body.toString('utf8')) as {
      token?: unknown;
      access_token?: unknown;
    };
    return json.token ?? json.access_token;
  } catch {
    return undefined;
  }
}

/**
 * The handshake a 401 asks for: a Bearer token from the realm the challenge names (anonymous, or
 * with the credentials as HTTP Basic), or the credentials themselves for a Basic registry. Sets
 * the session's authorization; else the problem.
 */
async function authorize(session: Session, header: HeaderValue): Promise<OciProblem | null> {
  const challenge = parseChallenge(header);
  const basic = basicOf(session.auth);
  if (challenge?.scheme === 'basic') {
    if (basic === null) return problem('AUTH', 'The registry needs a user and password');
    session.authorization = basic;
    return null;
  }
  const url = tokenUrl(session, challenge);
  if (isOciProblem(url)) return url;
  const got = await follow(session, url, basic, 'application/json', 'buffer', TOKEN_MAX_BYTES, {});
  if (isOciProblem(got)) return got;
  if (got.kind === 'failed') {
    const realm = { origin: url.origin, noun: 'token service', named: true } as const;
    return problemOf(got.failed, got.url, realm, 'The token service answered more than 1 MiB');
  }
  if (got.kind !== 'response') {
    return problem('BAD_ANSWER', 'The token service streamed its answer');
  }
  if (got.status === 401 || got.status === 403) {
    const hint =
      basic === null ? 'the registry needs a user and password' : 'check the user and password';
    return problem('AUTH', `The token service ${got.url.host} answered ${got.status}: ${hint}`);
  }
  if (got.status < 200 || got.status > 299) {
    return problem('BAD_ANSWER', `The token service ${got.url.host} answered ${got.status}`);
  }
  const token = tokenIn(got.body);
  if (typeof token !== 'string' || !/^[\x21-\x7e]{1,65536}$/.test(token)) {
    return problem('BAD_ANSWER', `The token service ${got.url.host} answered without a token`);
  }
  session.authorization = `Bearer ${token}`;
  return null;
}

/**
 * A registry request, with the token handshake when the registry answers 401 (once). Ruling R9:
 * only a 401 from the registry origin itself starts it; a redirect target's 401 is AUTH.
 */
async function toRegistry(
  session: Session,
  path: string,
  accept: string | null,
  mode: Mode,
  maxBytes: number,
): Promise<Got | OciProblem> {
  const got = await reach(session, path, accept, mode, maxBytes);
  if (isOciProblem(got) || got.kind !== 'response' || got.status !== 401) return got;
  if (got.url.origin !== session.origin || session.authorization !== null) return got;
  const refused = await authorize(session, got.headers['www-authenticate']);
  if (refused !== null) return refused;
  return reach(session, path, accept, mode, maxBytes);
}

function sessionOf(ref: string, auth: OciAuth, opts: OciTestOptions): Session {
  const parsed = parseReference(ref);
  return {
    ref: parsed,
    auth,
    opts,
    origin: new URL(`${opts.scheme ?? 'https'}://${parsed.registry}`).origin,
    authorization: null,
    deadline: Date.now() + DOWNLOAD_TOTAL_MS,
    noun: 'registry',
  };
}

const MANIFEST_ACCEPT = `${OCI_MANIFEST_TYPE}, ${DOCKER_MANIFEST_TYPE}`;
const MANIFEST_TYPES = new Set([OCI_MANIFEST_TYPE, DOCKER_MANIFEST_TYPE]);

/** The Trivy layer of a manifest's bytes, or the problem with them. */
function layerOf(
  body: Buffer,
  headers: IncomingHttpHeaders,
  ref: OciReference,
): LayerDescriptor | OciProblem {
  if (DIGEST_PATTERN.test(ref.reference)) {
    const digest = `sha256:${createHash('sha256').update(body).digest('hex')}`;
    if (digest !== ref.reference) {
      return problem('BAD_ANSWER', 'The manifest does not match the digest of the reference');
    }
  }
  let manifest: { mediaType?: unknown; layers?: unknown } | null;
  try {
    manifest = JSON.parse(body.toString('utf8')) as typeof manifest;
  } catch {
    return problem('BAD_ANSWER', 'The manifest is not JSON');
  }
  if (typeof manifest !== 'object' || manifest === null) {
    return problem('BAD_ANSWER', 'The manifest is not a JSON object');
  }
  const contentType = single(headers['content-type'])?.split(';')[0]?.trim();
  const mediaType = typeof manifest.mediaType === 'string' ? manifest.mediaType : contentType;
  if (
    mediaType === undefined ||
    !MANIFEST_TYPES.has(mediaType) ||
    !Array.isArray(manifest.layers)
  ) {
    return problem('BAD_ANSWER', 'The reference does not name an image manifest');
  }
  const layer = (manifest.layers as unknown[]).find(
    (l): l is { digest?: unknown; size?: unknown } =>
      typeof l === 'object' &&
      l !== null &&
      (l as { mediaType?: unknown }).mediaType === TRIVY_LAYER_MEDIA_TYPE,
  );
  if (layer === undefined) {
    return problem('NO_LAYER', `The manifest has no layer of type ${TRIVY_LAYER_MEDIA_TYPE}`);
  }
  if (typeof layer.digest !== 'string' || !DIGEST_PATTERN.test(layer.digest)) {
    return problem('BAD_ANSWER', 'The Trivy layer has no sha256 digest');
  }
  if (typeof layer.size !== 'number' || !Number.isSafeInteger(layer.size) || layer.size < 0) {
    return problem('BAD_ANSWER', 'The Trivy layer has no valid size');
  }
  if (layer.size > DOWNLOAD_MAX_BYTES) {
    return problem('TOO_LARGE', `The Trivy layer is ${layer.size} bytes, over the 2 GiB limit`);
  }
  return { digest: layer.digest, size: layer.size };
}

/**
 * The digest and size of the Trivy database layer `ref` names: the manifest (OCI or Docker v2),
 * fetched after the registry's Bearer handshake (anonymous, or `auth` as HTTP Basic to the token
 * realm). Throws only for a `ref` that is not a reference.
 */
export function fetchLayerDescriptor(
  ref: string,
  auth: OciAuth,
  opts: OciOptions,
): Promise<LayerDescriptor | OciProblem> {
  return layerDescriptorOf(ref, auth, opts);
}

async function layerDescriptorOf(
  ref: string,
  auth: OciAuth,
  opts: OciTestOptions,
): Promise<LayerDescriptor | OciProblem> {
  const session = sessionOf(ref, auth, opts);
  const { repository, reference } = session.ref;
  const got = await toRegistry(
    session,
    `/v2/${repository}/manifests/${reference}`,
    MANIFEST_ACCEPT,
    'buffer',
    MANIFEST_MAX_BYTES,
  );
  if (isOciProblem(got)) return got;
  if (got.kind === 'failed') {
    const tooLarge = 'The registry answered more than 4 MiB for the manifest';
    return problemOf(got.failed, got.url, session, tooLarge);
  }
  if (got.kind !== 'response') return problem('BAD_ANSWER', 'The manifest was streamed');
  if (got.status < 200 || got.status > 299) {
    return statusProblem(got, `The registry has no ${repository}:${reference}`);
  }
  return layerOf(got.body, got.headers, session.ref);
}

/**
 * The blob `digest` of `ref`'s repository, as it arrives: the registry's handshake, then the
 * redirects to its storage (each checked again, without the token). The download is capped at
 * {@link DOWNLOAD_MAX_BYTES}, {@link DOWNLOAD_TOTAL_MS} in all and {@link DOWNLOAD_IDLE_MS}
 * between chunks; the chunks throw `OutboundStreamError` when it fails after it began. The bytes
 * are not checked against the digest here (storeDataset does that). Throws only for a `ref` that
 * is not a reference or a `digest` that is not sha256.
 */
export function openBlob(
  ref: string,
  digest: string,
  auth: OciAuth,
  opts: OciOptions,
): Promise<AsyncIterable<Buffer> | OciProblem> {
  return blobOf(ref, digest, auth, opts);
}

async function blobOf(
  ref: string,
  digest: string,
  auth: OciAuth,
  opts: OciTestOptions,
): Promise<AsyncIterable<Buffer> | OciProblem> {
  if (!DIGEST_PATTERN.test(digest)) throw new Error('not a sha256 digest');
  const session = sessionOf(ref, auth, opts);
  const got = await toRegistry(
    session,
    `/v2/${session.ref.repository}/blobs/${digest}`,
    null,
    'stream',
    DOWNLOAD_MAX_BYTES,
  );
  if (isOciProblem(got)) return got;
  if (got.kind === 'failed') return problemOf(got.failed, got.url, session);
  if (got.kind === 'stream') return got.chunks;
  return statusProblem(got, `The registry has no blob ${digest}`);
}

export interface HttpsFileOptions {
  /** `config.vulndb.internalHosts`: only a request to one of these may reach a private address. */
  internalHosts: ReadonlySet<string>;
  /** The largest body accepted; a larger one is TOO_LARGE. */
  maxBytes: number;
  /** The validators of the stored copy: sent as `if-none-match` and `if-modified-since`. */
  etag?: string | null;
  lastModified?: string | null;
  /** Only the first bytes of the file. A host that does not know ranges answers with all of it. */
  range?: { bytes: number };
  /** The caller gives up: the exchange is cut. */
  signal?: AbortSignal;
  /** Tests substitute DNS; the default is the system resolver. */
  resolve?: Resolver;
}

/** The options of {@link ociTesting}: the URL's own origin may be plain http, as in {@link OciTestOptions}. */
export interface HttpsFileTestOptions extends HttpsFileOptions {
  scheme?: 'http';
}

export type HttpsFile =
  | { kind: 'not_modified' }
  | {
      kind: 'file';
      body: Buffer;
      etag: string | null;
      lastModified: string | null;
      /** With `range`: whether `body` is the whole file. */
      complete?: boolean;
    };

/**
 * One file over https (the KEV and EPSS downloads): a conditional `GET` with the stored
 * validators, and the redirects it answers with, each checked as the first request was. It sends
 * no authorization and no header but the user agent, the validators and `range`. A 304 is
 * `not_modified`; a body over `maxBytes` is TOO_LARGE. Throws only for a `url` that is not a URL.
 */
export function fetchHttpsFile(
  url: string,
  options: HttpsFileOptions,
): Promise<HttpsFile | OciProblem> {
  return httpsFileOf(url, options);
}

/** Where a file's requests may go: its own host, and the redirects it answers with. */
function fileReach(start: URL, options: HttpsFileTestOptions): Reach {
  return {
    opts: {
      internalHosts: options.internalHosts,
      ...(options.scheme ? { scheme: options.scheme } : {}),
      ...(options.resolve ? { resolve: options.resolve } : {}),
      ...(options.signal ? { signal: options.signal } : {}),
    },
    origin: new URL(`${options.scheme ?? 'https'}://${start.host}`).origin,
    deadline: Date.now() + DOWNLOAD_TOTAL_MS,
    noun: 'download',
  };
}

/** Whether a 206 has the whole file: `content-range: bytes 0-99/100`. */
function isWholeRange(header: HeaderValue): boolean {
  const [, first, last, total] = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(single(header) ?? '') ?? [];
  return first === '0' && Number(last) + 1 === Number(total);
}

async function httpsFileOf(
  url: string,
  options: HttpsFileTestOptions,
): Promise<HttpsFile | OciProblem> {
  const start = new URL(url);
  const session = fileReach(start, options);
  const headers: Record<string, string> = {};
  if (options.etag) headers['if-none-match'] = options.etag;
  if (options.lastModified) headers['if-modified-since'] = options.lastModified;
  if (options.range) headers.range = `bytes=0-${options.range.bytes - 1}`;
  const got = await follow(session, start, null, null, 'buffer', options.maxBytes, headers);
  if (isOciProblem(got)) return got;
  if (got.kind === 'failed') return problemOf(got.failed, got.url, session);
  if (got.kind !== 'response') return problem('BAD_ANSWER', 'The file was streamed');
  if (got.status === 304) return { kind: 'not_modified' };
  if (got.status < 200 || got.status > 299) return statusProblem(got, 'The file was not found');
  return {
    kind: 'file',
    body: got.body,
    etag: single(got.headers.etag) ?? null,
    lastModified: single(got.headers['last-modified']) ?? null,
    ...(options.range
      ? { complete: got.status !== 206 || isWholeRange(got.headers['content-range']) }
      : {}),
  };
}

/**
 * A large file over https as it arrives, with the checks of {@link fetchHttpsFile} and the timers
 * of a blob. The chunks throw `OutboundStreamError` when it fails after it began, also over
 * `maxBytes`.
 */
export function openHttpsFile(
  url: string,
  options: Omit<HttpsFileOptions, 'etag' | 'lastModified' | 'range'>,
): Promise<AsyncIterable<Buffer> | OciProblem> {
  return httpsStreamOf(url, options);
}

async function httpsStreamOf(
  url: string,
  options: HttpsFileTestOptions,
): Promise<AsyncIterable<Buffer> | OciProblem> {
  const start = new URL(url);
  const session = fileReach(start, options);
  const got = await follow(session, start, null, null, 'stream', options.maxBytes, {});
  if (isOciProblem(got)) return got;
  if (got.kind === 'failed') return problemOf(got.failed, got.url, session);
  if (got.kind === 'stream') return got.chunks;
  return statusProblem(got, 'The file was not found');
}

/** The same calls with the test-only `scheme` option: a fake registry or file host over plain http. */
export const ociTesting = {
  fetchLayerDescriptor: (ref: string, auth: OciAuth, opts: OciTestOptions) =>
    layerDescriptorOf(ref, auth, opts),
  openBlob: (ref: string, digest: string, auth: OciAuth, opts: OciTestOptions) =>
    blobOf(ref, digest, auth, opts),
  fetchHttpsFile: (url: string, options: HttpsFileTestOptions) => httpsFileOf(url, options),
  openHttpsFile: (url: string, options: HttpsFileTestOptions) => httpsStreamOf(url, options),
};
