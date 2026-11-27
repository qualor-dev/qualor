import type { ProfileLanguage, RuleScope, Severity } from '@qualor/shared';
import type { ProfileRow } from './api';

export interface ProfileView {
  unknownRules: 'activate' | 'ignore';
  rows: ReadonlyMap<string, ProfileRow>;
}

/**
 * A listed row wins (its scope too: the server drops a finding by the row's scope, or the rule's
 * own, `stage.ts`); an unlisted rule follows unknownRules, severityOverride null, scope null.
 */
export function ruleSetting(
  view: ProfileView,
  ruleKey: string,
): { active: boolean; severityOverride: Severity | null; scope: RuleScope | null } {
  const row = view.rows.get(ruleKey);
  if (row) return { active: row.active, severityOverride: row.severityOverride, scope: row.scope };
  return { active: view.unknownRules === 'activate', severityOverride: null, scope: null };
}

/** null: no profile for the language, no filtering. */
export type ProfileLookup = (language: ProfileLanguage) => ProfileView | null;
