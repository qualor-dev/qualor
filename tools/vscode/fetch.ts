import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';

/** Downloads the editor build needs, each checked against a pin before anything uses it. */

export type Get = (url: string) => Promise<Buffer>;

const MAX_REDIRECTS = 5;
const MAX_BYTES = 512 * 1024 * 1024;
const TIMEOUT_MS = 10 * 60 * 1000;

/** Where a redirect (`location`, absolute or relative to `from`) leads: https only, five hops at most. */
export function redirectTarget(from: string, location: string, hop: number): string {
  if (hop > MAX_REDIRECTS) throw new Error(`more than ${MAX_REDIRECTS} redirects`);
  const to = new URL(location, from);
  if (to.protocol !== 'https:') throw new Error(`redirect to ${to.protocol} refused`);
  return to.href;
}

/** A GET over https that follows redirects by hand (https only) and reads at most 512 MiB. */
export const httpsGet: Get = async (url) => {
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  let at = url;
  for (let hop = 0; ; hop += 1) {
    const res = await fetch(at, { redirect: 'manual', signal });
    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location !== null) {
      await res.body?.cancel();
      at = redirectTarget(at, location, hop + 1);
      continue;
    }
    if (!res.ok) throw new Error(`${at}: HTTP ${res.status}`);
    const length = Number(res.headers.get('content-length') ?? 0);
    if (length > MAX_BYTES) throw new Error(`${at}: ${length} bytes, more than ${MAX_BYTES}`);
    const chunks: Buffer[] = [];
    let total = 0;
    if (res.body === null) return Buffer.alloc(0);
    for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
      total += chunk.length;
      if (total > MAX_BYTES) throw new Error(`${at}: more than ${MAX_BYTES} bytes`);
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }
};

const sha256Of = (data: Buffer): string => createHash('sha256').update(data).digest('hex');

const ATTEMPTS = 3;

/** `get(url)`, tried again after a failure (a runner's network times out now and then), 3 times in all. */
export async function getWithRetries(get: Get, url: string, delayMs: number): Promise<Buffer> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await get(url);
    } catch (e) {
      if (attempt >= ATTEMPTS) throw e;
      await new Promise((resolve) => setTimeout(resolve, delayMs * attempt));
    }
  }
}

/**
 * The bytes of `url`, whose SHA-256 must be `sha256`. They are cached as `<cacheDir>/<sha256>`; a
 * cached copy with another hash is replaced, and bytes with another hash are never cached.
 * `pinFile` names the file that holds the pin, for the error. A failed download is tried again
 * (3 times in all, `retryDelayMs` apart, then twice that); bytes with another hash are not.
 */
export async function fetchPinned(p: {
  url: string;
  sha256: string;
  pinName: string;
  cacheDir: string;
  get?: Get;
  pinFile?: string;
  retryDelayMs?: number;
}): Promise<Buffer> {
  const cached = path.join(p.cacheDir, p.sha256);
  if (existsSync(cached)) {
    const data = readFileSync(cached);
    if (sha256Of(data) === p.sha256) return data;
    rmSync(cached, { force: true });
  }
  const data = await getWithRetries(p.get ?? httpsGet, p.url, p.retryDelayMs ?? 5000);
  const got = sha256Of(data);
  if (got !== p.sha256) {
    const asset = path.posix.basename(new URL(p.url).pathname);
    throw new Error(
      `${asset}: SHA-256 ${got} is not ${p.pinName} (${p.sha256.slice(0, 8)}…) of ${p.pinFile ?? 'tools/analyzers/install.sh'}: upstream replaced the file or the pin is wrong`,
    );
  }
  mkdirSync(p.cacheDir, { recursive: true });
  const part = `${cached}.part`;
  writeFileSync(part, data);
  renameSync(part, cached);
  return data;
}
