import {
  EMPTY_LICENSE_POLICY,
  LICENSE_GROUPS,
  licenseClassifier,
  type Classification,
  type DependencyEntry,
  type LicensePolicy,
} from '@qualor/shared';
import type { Executor } from '../db/client';
import {
  addPackageFindings,
  inventoryOf,
  isInventoryCut,
  serverEngineRan,
  sortedInventory,
  type FlaggedPackage,
} from '../dependencies/findings';
import type { IngestionStage } from '../ingest/process';
import { requireState, type ResolvedRule } from '../ingest/state';
import type { DependencyRowInput } from '../measures/store';
import { LICENSE_ENGINE } from '../rules/server-engines';
import { ensureServerRules, type ServerRule } from '../rules/server-rules';
import { storedPolicyFor } from './settings';

/** The analysis warning for a stored policy that does not parse: the stage did not run. */
export const LICENSE_POLICY_INVALID = 'LICENSE_POLICY_INVALID';

/** 6M §6: the built-in rules of the licence policy, with Qualor's own descriptions. */
const FORBIDDEN: ServerRule = {
  id: 'forbidden',
  name: 'Forbidden licence',
  description: "A dependency's licence is forbidden by the organisation's licence policy.",
  severity: 'high',
  quality: 'licensing',
  kind: 'issue',
};
const UNKNOWN: ServerRule = {
  id: 'unknown',
  name: 'Unknown licence',
  description: 'A dependency has no licence Qualor could read.',
  severity: 'info',
  quality: 'licensing',
  kind: 'issue',
};

/** The two licence rules, created when they are missing, by their id. */
export function ensureLicenseRules(tx: Executor): Promise<Map<string, ResolvedRule>> {
  return ensureServerRules(tx, LICENSE_ENGINE, [FORBIDDEN, UNKNOWN]);
}

const GROUP_LABELS = new Map(LICENSE_GROUPS.map((g) => [g.id, g.label]));

/** The message of a forbidden entry, naming the licence group that forbids it, if one does. */
function forbiddenMessage(entry: DependencyRowInput, version: string, group: string | undefined) {
  const by = group ? ` (${group})` : '';
  return `${entry.name} ${version} is licensed ${entry.licenses.join(' AND ')}, which the organisation's licence policy forbids${by}.`;
}

/** The rule and message of the finding one entry's verdict asks for, or null when it asks none. */
function flagOf(
  entry: DependencyRowInput,
  verdict: Classification,
  warnUnknown: boolean,
  forbiddenRule: ResolvedRule,
  unknownRule: ResolvedRule,
): { rule: ResolvedRule; message: string } | null {
  const version = entry.version || 'unknown version';
  if (verdict.verdict === 'forbidden') {
    const group = verdict.group === null ? undefined : GROUP_LABELS.get(verdict.group);
    return { rule: forbiddenRule, message: forbiddenMessage(entry, version, group) };
  }
  if (verdict.verdict === 'unknown' && warnUnknown) {
    return {
      rule: unknownRule,
      message: `${entry.name} ${version} has no licence Qualor could read.`,
    };
  }
  return null;
}

/** The packages of the inventory that the policy flags. */
function judgeEntries(
  entries: readonly DependencyEntry[],
  policy: LicensePolicy,
  forbiddenRule: ResolvedRule,
  unknownRule: ResolvedRule,
): FlaggedPackage[] {
  const classify = licenseClassifier(policy);
  return sortedInventory(entries).flatMap((entry) => {
    const verdict = classify(entry.licenses);
    const flag = flagOf(entry, verdict, policy.warnUnknown, forbiddenRule, unknownRule);
    return flag === null ? [] : [{ entry, ...flag }];
  });
}

/**
 * 6M §6: judges the report's dependency inventory against the organisation's licence policy and
 * adds a finding of engine `license` per forbidden entry (and per unknown one when the policy
 * warns on unknown licences), before tracking, so they become ordinary issues.
 *
 * It runs only when the feature is licensed, the report carries an inventory, and the report's
 * licence pass (`trivy-licenses`), when it names one, has status ok: a partial inventory must not
 * close anything. Then it tells tracking that the `license` engine ran (`serverOkEngines`), which
 * closes the licence issues not found again: without a policy, every one of them. Otherwise it does
 * nothing, and tracking leaves every open licence issue as it is (a lapsed licence, an older CLI,
 * a failed or timed-out pass). A report's own `license` findings never get here: the rules stage
 * drops them.
 *
 * A stored policy that does not parse is not the empty policy: the stage then does nothing but
 * warn `LICENSE_POLICY_INVALID`. A truncated inventory (the report warns `DEPENDENCIES_TRUNCATED`,
 * or it is as long as the report's bound) is partial too: its findings are added, so issues open
 * and update, but tracking is not told the engine ran, so the issues of the packages past the cut
 * stay as they are.
 */
export const licensePolicyStage: IngestionStage = {
  name: 'license-policy',
  async run(ctx) {
    requireState(ctx.state, 'findings');
    const entries = inventoryOf(ctx.report);
    if (!ctx.limits.licenses.policy || entries === null) return;

    const stored = await storedPolicyFor(ctx.tx, ctx.project.organizationId);
    if (stored.state === 'invalid') {
      // Judging against the empty policy would close every licence issue (final review M4).
      ctx.logger.warn(
        { analysisId: ctx.analysisId, organizationId: ctx.project.organizationId },
        "the organisation's stored licence policy does not parse: licences not judged",
      );
      ctx.warnings.push({
        code: LICENSE_POLICY_INVALID,
        message:
          "the organisation's stored licence policy could not be read: the dependency licences were not judged, and the licence issues stay as they are",
        count: 1,
      });
      return;
    }
    const policy = stored.state === 'policy' ? stored.policy : EMPTY_LICENSE_POLICY;
    const resolved = await ensureLicenseRules(ctx.tx);
    const forbiddenRule = resolved.get(FORBIDDEN.id);
    const unknownRule = resolved.get(UNKNOWN.id);
    if (!forbiddenRule || !unknownRule) throw new Error('the licence rules were not created');

    const flagged = judgeEntries(entries, policy, forbiddenRule, unknownRule);
    const findings = addPackageFindings(ctx, flagged, 'dependencies the licence policy flags');
    const truncated = isInventoryCut(ctx.report);
    if (!truncated) serverEngineRan(ctx, LICENSE_ENGINE);
    ctx.logger.debug(
      { analysisId: ctx.analysisId, entries: entries.length, findings, truncated },
      'judged the dependency licences',
    );
  },
};
