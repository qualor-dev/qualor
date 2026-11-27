import { VERSION } from '../../index';
import { releaseLine } from '../../server/version';
import { ApiError, type ConnectedApi } from './api';

export type ServerTier = 'full' | 'limited' | 'unsupported';

/** What `binding.message` and `serverVersion` call a server that has no `/system/version` route. */
export const BEFORE_0_16 = 'before 0.16';

function numbers(version: string): [number, number] | null {
  const line = releaseLine(version);
  if (line === null) return null;
  const [major, minor] = line.split('.').map(Number);
  return major === undefined || minor === undefined ? null : [major, minor];
}

/**
 * `full` from release line 0.18 on, and for a server of exactly this CLI's own version (a
 * development server before the release bump); `limited` from 0.16 to 0.17; the rest, a version
 * that is no version included, is `unsupported`.
 */
export function serverTier(version: string, own: string = VERSION): ServerTier {
  if (version === own) return 'full';
  const line = numbers(version);
  if (line === null) return 'unsupported';
  const [major, minor] = line;
  if (major > 0 || minor >= 18) return 'full';
  return minor >= 16 ? 'limited' : 'unsupported';
}

/**
 * Asks the server for its version. A 404 means a server before 0.16: `unsupported`, with the
 * version `before 0.16`. Any other failure is thrown.
 */
export async function probeServer(
  api: Pick<ConnectedApi, 'version'>,
  own: string = VERSION,
): Promise<{ version: string; tier: ServerTier }> {
  try {
    const version = await api.version();
    return { version, tier: serverTier(version, own) };
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return { version: BEFORE_0_16, tier: 'unsupported' };
    }
    throw err;
  }
}
