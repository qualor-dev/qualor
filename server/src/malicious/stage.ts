import {
  addPackageFindings,
  inventoryOf,
  isInventoryCut,
  serverEngineRan,
  sortedInventory,
  type FlaggedPackage,
} from '../dependencies/findings';
import type { IngestionStage } from '../ingest/process';
import { requireState } from '../ingest/state';
import { MALICIOUS_ENGINE } from '../rules/server-engines';
import { ensureServerRules, type ServerRule } from '../rules/server-rules';
import { readVulndbSettings, type VulndbSettings } from '../vulndb/settings';
import { malwareTypeOf, type MalwareType } from './ecosystems';
import { requestMissingEcosystems } from './request';
import { readMaliciousState } from './state';
import { findMalicious, packageKey } from './store';

const KNOWN: ServerRule = {
  id: 'known',
  name: 'Known malicious package',
  description:
    'A dependency is a package that the OpenSSF list of malicious packages names. It may have run its code when it was installed. Remove it, find out where it was installed, and change every password, token and key those machines could read.',
  severity: 'blocker',
  quality: 'security',
  kind: 'issue',
  cwe: [506], // embedded malicious code
};

/** Whether known malicious packages are looked for at all, whoever fills the list. */
export function isMalwareChecked(settings: VulndbSettings): boolean {
  return settings.enabled && settings.maliciousPackages.enabled;
}

/** The page about a record. */
export const malwareUrl = (id: string): string => `https://osv.dev/vulnerability/${id}`;

/**
 * Makes an issue of engine `malicious-packages` for each package of the report's inventory that is
 * on the list of malicious packages (malicious/update.ts), before tracking.
 *
 * Tracking is told that the engine ran, which closes the issues not found again, only when the
 * answer is about the whole inventory: nothing of it was cut, and the list of every ecosystem in
 * it is loaded. Otherwise, and while the list is switched off, open issues stay as they are.
 */
export const maliciousPackagesStage: IngestionStage = {
  name: 'malicious-packages',
  async run(ctx) {
    requireState(ctx.state, 'findings');
    const inventory = inventoryOf(ctx.report);
    if (inventory === null || !isMalwareChecked(await readVulndbSettings(ctx.tx))) return;
    const packages = sortedInventory(inventory).flatMap((entry) => {
      const type = malwareTypeOf(entry.ecosystem);
      return type === null ? [] : [{ type, name: entry.name, version: entry.version, entry }];
    });
    const found = await findMalicious(ctx.tx, packages);
    const rule = (await ensureServerRules(ctx.tx, MALICIOUS_ENGINE, [KNOWN])).get(KNOWN.id);
    if (rule === undefined) throw new Error('the rule of malicious packages was not created');
    const flagged = packages.flatMap((one): FlaggedPackage[] => {
      const id = found.get(packageKey(one))?.[0]?.id;
      if (id === undefined) return [];
      const what = `${one.name} ${one.version || 'unknown version'}`;
      const message = `${what} is a known malicious package (${id}). Remove it, and treat the machines that installed it as compromised. Details: ${malwareUrl(id)}`;
      return [{ entry: one.entry, rule, message }];
    });
    const findings = addPackageFindings(ctx, flagged, 'known malicious dependencies');
    const state = await readMaliciousState(ctx.tx);
    const isComplete =
      !isInventoryCut(ctx.report) && packages.every(({ type }) => state[type].loadedAt !== null);
    if (isComplete) serverEngineRan(ctx, MALICIOUS_ENGINE);
    ctx.logger.debug(
      { analysisId: ctx.analysisId, packages: packages.length, findings, isComplete },
      'looked for known malicious packages',
    );
  },
};

/**
 * Asks for the lists of ecosystems that no analysis had before (malicious/request.ts). Next to
 * last, before the re-check's request: it holds two locks until the commit.
 */
export const maliciousListsStage: IngestionStage = {
  name: 'malicious-lists',
  async run(ctx) {
    const types = new Set<MalwareType>();
    for (const { ecosystem } of inventoryOf(ctx.report) ?? []) {
      const type = malwareTypeOf(ecosystem);
      if (type !== null) types.add(type);
    }
    await requestMissingEcosystems(ctx.tx, types);
  },
};
