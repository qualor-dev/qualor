import type { VulndbSettings } from '../vulndb/settings';
import { STALE_AFTER_MS, type VulndbStatus } from '../vulndb/state';
import type { EcosystemState } from './state';

/** Whether known malicious packages are looked for at all, whoever fills the list. */
export function isMalwareChecked(settings: VulndbSettings): boolean {
  return settings.enabled && settings.maliciousPackages.enabled;
}

/**
 * What the settings page shows of the list of one ecosystem, in the order of vulndbStatus: off,
 * updating, failed or no data, failed with older data, stale. A list is as old as its last check:
 * a check that finds nothing new makes it current.
 */
export function malwareListStatus(
  state: EcosystemState,
  options: { isChecked: boolean; isRunning: boolean; now: Date },
): VulndbStatus {
  if (!options.isChecked) return 'off';
  if (options.isRunning) return 'updating';
  if (state.lastError !== null) return 'failed';
  if (state.loadedAt === null) return 'no_data';
  const checkedAt = Date.parse(state.lastCheckAt ?? state.loadedAt);
  return options.now.getTime() - checkedAt > STALE_AFTER_MS ? 'stale' : 'up_to_date';
}
