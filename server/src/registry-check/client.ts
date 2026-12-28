import { z } from 'zod';
import { fetchHttpsFile as realFetchHttpsFile, isOciProblem } from '../vulndb/oci';
import { REGISTRIES, type RegistryType } from './registries';

/** Google's public API about the packages of the public registries. */
export const REGISTRY_API_URL = 'https://api.deps.dev';
/** Of an answer about one package; a longer one lists thousands of versions. */
const MAX_BYTES = 8 * 1024 * 1024;

/** When a package was first published that exists, but does not say since when. */
export const LONG_AGO = new Date(0);

export interface RegistryClient {
  /** `config.vulndb.internalHosts`: only these may have a private address. */
  internalHosts: ReadonlySet<string>;
  /** Tests substitute the address and the client. */
  base?: string;
  fetchHttpsFile?: typeof realFetchHttpsFile;
}

export interface AskOptions extends RegistryClient {
  timeoutMs: number;
  signal?: AbortSignal;
}

const answerShape = z.object({
  versions: z.array(z.object({ publishedAt: z.string().optional() })),
});

function parsed(body: Buffer): z.infer<typeof answerShape> | null {
  try {
    return answerShape.safeParse(JSON.parse(body.toString('utf8'))).data ?? null;
  } catch {
    return null;
  }
}

/**
 * When the first version of a package was published; `not_found` when the registry has no such
 * package; `refused` when the API does not take the name; null when there was no answer. A version
 * without a date may be the first one, so such a package is {@link LONG_AGO}: it exists, and is not
 * called new.
 */
export async function firstPublished(
  type: RegistryType,
  name: string,
  { base = REGISTRY_API_URL, fetchHttpsFile, internalHosts, timeoutMs, signal }: AskOptions,
): Promise<Date | 'not_found' | 'refused' | null> {
  const timeout = AbortSignal.timeout(timeoutMs);
  const { system } = REGISTRIES[type];
  const got = await (fetchHttpsFile ?? realFetchHttpsFile)(
    `${base}/v3/systems/${system}/packages/${encodeURIComponent(name)}`,
    {
      internalHosts,
      maxBytes: MAX_BYTES,
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    },
  );
  if (isOciProblem(got)) {
    if (got.code === 'NOT_FOUND') return 'not_found';
    if (got.status === 400) return 'refused';
    return got.code === 'TOO_LARGE' ? LONG_AGO : null;
  }
  if (got.kind === 'not_modified') return null;
  const answer = parsed(got.body);
  if (answer === null) return null;
  const times = answer.versions.map((v) => Date.parse(v.publishedAt ?? ''));
  const first = times.reduce((a, b) => Math.min(a, b), Infinity);
  return Number.isFinite(first) ? new Date(first) : LONG_AGO;
}
