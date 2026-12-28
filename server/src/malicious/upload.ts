import { mkdir, open, rm } from 'node:fs/promises';
import type { Executor } from '../db/client';
import { diskProblem, isDiskError } from '../vulndb/local';
import type { EcosystemState } from './state';
import {
  failed,
  isFailed,
  loadEcosystemFile,
  partFile,
  removeLeftovers,
  type EcosystemFile,
  type Failed,
  type MaliciousUpdateDeps,
} from './update';

interface MalwareUpload extends Pick<EcosystemFile, 'type'> {
  chunks: AsyncIterable<Buffer>;
  maxBytes: number;
  /** Runs in the transaction that stores the rows, after them. */
  onStored: (tx: Executor, state: EcosystemState, sizeBytes: number) => Promise<void>;
}

/**
 * Writes `chunks` to a new file; answers its size. The iterator is not closed on a problem: that
 * would destroy the request, and with it the connection the answer goes out on.
 */
async function writeFile(
  path: string,
  { chunks, maxBytes }: MalwareUpload,
): Promise<number | Failed> {
  const file = await open(path, 'wx');
  try {
    const iterator = chunks[Symbol.asyncIterator]();
    let size = 0;
    for (;;) {
      const step = await iterator.next().catch(() => null);
      if (step === null) return failed('STREAM_FAILED', 'The data stopped before its end');
      if (step.done === true) return size;
      size += step.value.length;
      if (size > maxBytes) {
        return failed('TOO_LARGE', `The file is larger than ${maxBytes} bytes`);
      }
      await file.writeFile(step.value);
    }
  } finally {
    await file.close();
  }
}

/**
 * Replaces the list of one ecosystem with a file an administrator sends: OSV's `all.zip`. It is
 * kept on disk while it is read; a file that cannot be used changes nothing.
 */
export async function storeMalwareUpload(
  deps: MaliciousUpdateDeps,
  upload: MalwareUpload,
): Promise<{ count: number; sizeBytes: number } | Failed> {
  const { dir } = deps.config.vulndb;
  const path = partFile(dir);
  await removeLeftovers(dir);
  try {
    await mkdir(dir, { recursive: true });
    const sizeBytes = await writeFile(path, upload);
    if (typeof sizeBytes !== 'number') return sizeBytes;
    const loaded = await loadEcosystemFile(deps, {
      type: upload.type,
      path,
      source: 'upload',
      inTransaction: (tx, state) => upload.onStored(tx, state, sizeBytes),
    });
    return isFailed(loaded) ? loaded : { count: loaded.count, sizeBytes };
  } catch (err) {
    if (isDiskError(err)) return { problem: diskProblem(dir, err, 'The uploaded file') };
    throw err;
  } finally {
    await rm(path, { force: true }).catch(() => undefined);
  }
}
