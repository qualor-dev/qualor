import type { Executor } from '../db/client';
import { readVulndbSettings } from '../vulndb/settings';
import { requestVulndbUpdateNow } from '../vulndb/update';
import type { MalwareType } from './ecosystems';
import { readMaliciousState, updateMaliciousState, type EcosystemState } from './state';
import { isMalwareChecked } from './status';
import { isMalwareDownloaded } from './update';

const isMissing = (state: EcosystemState): boolean =>
  state.loadedAt === null && state.requestedAt === null;

/**
 * Asks for the lists of ecosystems that an analysis, a tag scan or an SBOM is the first to have, so
 * that its malicious packages are not found hours later. Once for each: a source that cannot be reached is tried
 * again with the regular runs, not with every analysis. While an administrator uploads the files,
 * it only remembers that the list is needed, for the settings page. Takes LOCKS.maliciousState and
 * then LOCKS.vulndbSchedule until the caller's transaction ends.
 */
export async function requestMissingEcosystems(
  tx: Executor,
  types: ReadonlySet<MalwareType>,
): Promise<void> {
  if (types.size === 0) return;
  const state = await readMaliciousState(tx);
  const missing = [...types].filter((type) => isMissing(state[type]));
  const settings = await readVulndbSettings(tx);
  if (missing.length === 0 || !isMalwareChecked(settings)) return;
  const requestedAt = new Date().toISOString();
  let asked = false;
  for (const type of missing) {
    await updateMaliciousState(tx, type, (now) => {
      if (!isMissing(now)) return now;
      asked = true;
      return { ...now, requestedAt };
    });
  }
  if (asked && isMalwareDownloaded(settings)) await requestVulndbUpdateNow(tx);
}
