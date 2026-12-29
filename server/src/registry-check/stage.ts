import {
  addPackageFindings,
  entryKey,
  inventoryOf,
  isInventoryCut,
  serverEngineRan,
  sortedInventory,
  type FlaggedPackage,
} from '../dependencies/findings';
import type { IngestionContext, IngestionStage } from '../ingest/process';
import { NEW_PACKAGES_ENGINE } from '../rules/server-engines';
import { ensureServerRules, type ServerRule } from '../rules/server-rules';
import { factKey, lookedUp, type PackageFacts } from './lookup';
import { REGISTRIES } from './registries';
import { similarPopular } from './similar';

const HELP_URI = 'https://qualor.dev/docs/new-packages#new-packages';
const NOT_FOUND: ServerRule = {
  id: 'not-found',
  name: 'Package the public registry does not have',
  description:
    'A direct dependency has a name that its public registry does not know. The name may be a mistake, or made up by a coding agent: whoever registers it first decides what your next install runs. A private package is reported too, until an administrator excludes its name from the registry check.',
  severity: 'high',
  quality: 'security',
  kind: 'issue',
  cwe: [1357], // reliance on insufficiently trustworthy component
  helpUri: HELP_URI,
};
const RECENT: ServerRule = {
  id: 'recent',
  name: 'Package first published less than 30 days ago',
  description:
    'A direct dependency was first published less than 30 days ago. Malicious packages are usually found and removed within their first weeks, and names close to popular ones are registered to be installed by mistake. Check the name, the publisher and the source. The issue closes by itself when the package is 30 days old.',
  severity: 'medium',
  quality: 'security',
  kind: 'issue',
  cwe: [1357],
  helpUri: HELP_URI,
};
const RECENT_DAYS = 30;
const DAY_MS = 24 * 60 * 60_000;

/** The analysis warning for names that the API did not answer. */
export const REGISTRY_CHECK_INCOMPLETE = 'REGISTRY_CHECK_INCOMPLETE';
/** The analysis warning for names that the API does not take. */
export const REGISTRY_CHECK_REFUSED = 'REGISTRY_CHECK_REFUSED';
const NAMES_IN_WARNING = 3;

type Judged = Omit<FlaggedPackage, 'rule'> & { ruleId: 'not-found' | 'recent' };

/**
 * The packages the registries do not have, or have only had for days; one for each name and file.
 * Not the known malicious ones: a registry removes malware, so its name is often unknown, and the
 * advice for an unknown name would be wrong for it.
 */
function judged(ctx: IngestionContext, facts: Extract<PackageFacts, { enabled: true }>): Judged[] {
  const seen = new Set<string>();
  const malicious = ctx.state.maliciousEntries;
  return sortedInventory(inventoryOf(ctx.report) ?? []).flatMap((entry): Judged[] => {
    // An excluded name was not asked for, so there is no answer for it.
    const name = lookedUp(entry, () => false);
    const first = name === null ? undefined : facts.byKey.get(factKey(name.type, name.name));
    if (name === null || first === undefined || malicious?.has(entryKey(entry))) return [];
    const key = JSON.stringify([entry.path, name]);
    if (seen.has(key)) return [];
    seen.add(key);
    const one = { entry, identity: entry.name };
    const similar = similarPopular(name.type, name.name);
    const hint = similar === null ? '' : ` Did you mean ${similar}?`;
    if (first === 'not_found') {
      const message = `${entry.name} is not in ${REGISTRIES[name.type].label}. If the name is a mistake, fix it: anyone can register it. If the package is private, ask an administrator to exclude it from the registry check.${hint}`;
      return [{ ...one, ruleId: 'not-found', message }];
    }
    if (facts.at.getTime() - first.getTime() >= RECENT_DAYS * DAY_MS) return [];
    const day = first.toISOString().slice(0, 10);
    const message = `${entry.name} was first published on ${day}. Few people have looked at a package this new: check that it is the one you meant.${hint}`;
    return [{ ...one, ruleId: 'recent', message }];
  });
}

function warnMissing(ctx: IngestionContext, missing: number | null): void {
  const what = missing === null ? '' : ` for ${missing} of the direct dependencies`;
  ctx.warnings.push({
    code: REGISTRY_CHECK_INCOMPLETE,
    message: `The registry check has no answer from api.deps.dev${what}. The next analysis asks again`,
    ...(missing === null ? {} : { count: missing }),
  });
}

function warnRefused(ctx: IngestionContext, refused: readonly string[]): void {
  const count = refused.length;
  const more = count > NAMES_IN_WARNING ? ` and ${count - NAMES_IN_WARNING} more` : '';
  const names = `${count === 1 ? 'name' : 'names'} (${refused.slice(0, NAMES_IN_WARNING).join(', ')}${more})`;
  ctx.warnings.push({
    code: REGISTRY_CHECK_REFUSED,
    message: `The registry check could not check ${count} of the direct dependencies: api.deps.dev does not accept the ${names}`,
    count,
  });
}

/**
 * Makes an issue of engine `new-packages` for each direct dependency that its public registry does
 * not have, or has had for less than 30 days, from the answers of the lookup before the
 * transaction (lookup.ts).
 *
 * Tracking is told that the engine ran, which closes the issues not found again, only when every
 * name of the whole inventory has an answer; a name that the API does not take will never have one,
 * so it only makes a warning. And while the check is switched off, so that its
 * issues do not stay open for ever.
 */
export const newPackagesStage: IngestionStage = {
  name: 'new-packages',
  async run(ctx) {
    const facts = ctx.packageFacts;
    if (facts === null) return;
    if (!facts.enabled) {
      serverEngineRan(ctx, NEW_PACKAGES_ENGINE);
      return;
    }
    if (inventoryOf(ctx.report) === null) return;
    const found = judged(ctx, facts);
    if (found.length > 0) {
      const rules = await ensureServerRules(ctx.tx, NEW_PACKAGES_ENGINE, [NOT_FOUND, RECENT]);
      const flagged = found.flatMap(({ ruleId, ...one }) => {
        const rule = rules.get(ruleId);
        return rule === undefined ? [] : [{ ...one, rule }];
      });
      addPackageFindings(ctx, flagged, 'new or unknown packages');
    }
    if (facts.refused.length > 0) warnRefused(ctx, facts.refused);
    if (facts.missing !== 0) warnMissing(ctx, facts.missing);
    else if (!isInventoryCut(ctx.report)) serverEngineRan(ctx, NEW_PACKAGES_ENGINE);
  },
};
