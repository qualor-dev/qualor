import {
  governingLanguage,
  LANGUAGES,
  type ProfileLanguage,
  type RuleScope,
  type Severity,
} from '@qualor/shared';
import { applicableEngines, LOCAL_ENGINES, type LocalEngine } from '../analyze-file';
import type { ConnectedApi, ProfileRow } from './api';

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

const ALL_LOCAL: ReadonlySet<LocalEngine> = new Set(LOCAL_ENGINES);

/**
 * The editor's engines whose findings a profile of `language` governs, as the merge decides it
 * (`governingLanguage` of the engine and the file's language): Gitleaks for `*`, Qualor's rules
 * for a language they cover (the `quality` engine's findings are `qualor:` rows too, so it names
 * `qualor`), sonarjs for JavaScript and TypeScript, Ruff for Python, PMD for Java, staticcheck and
 * go vet for Go. The profile filters only local findings, so only these engines' rows are read.
 */
export function profileEngines(language: string): LocalEngine[] {
  const engines = new Set<LocalEngine>();
  for (const fileLanguage of LANGUAGES) {
    for (const local of applicableEngines(fileLanguage, ALL_LOCAL)) {
      const engine = local === 'quality' ? 'qualor' : local;
      if (governingLanguage(engine, fileLanguage) === language) engines.add(engine);
    }
  }
  return [...engines];
}

/** A profile's rows for the editor: one `q` request per engine of {@link profileEngines}, none without. */
export async function localProfileRows(
  api: Pick<ConnectedApi, 'profileRows'>,
  profileId: string,
  language: string,
  signal: AbortSignal,
): Promise<ProfileRow[]> {
  const rows = await Promise.all(
    profileEngines(language).map((engine) => api.profileRows(profileId, `${engine}:`, signal)),
  );
  return rows.flat();
}
