import { sql, type SQL } from 'drizzle-orm';
import type { Db } from '../db/client';

/** telemetry.md `adoption`: use of the features of 0.14 to 0.20, in counts only (0.21, schema 3). */
export interface AdoptionUsage {
  /** The people whose Qualor extension used its sign-in in the last 30 days, by editor. */
  editors30d: { vscode: number; visualStudio: number };
  /** Add repositories in the last 30 days: its projects and CI merge requests, each once. */
  repositorySetup30d: { projects: number; ciMergeRequests: number };
  /** Fix merge requests: the projects with them on, those open now, the packages merged in 30 days. */
  fixMergeRequests: { projects: number; open: number; merged30d: number };
  /** The organisations connected to Jira, and the Jira issues created in the last 30 days. */
  jira: { organizations: number; issues30d: number };
  /** The organisation tokens used in the last 30 days. */
  organizationTokens30d: number;
  /** The decisions on vulnerabilities made or changed in the last 30 days. */
  vulnerabilityDecisions30d: number;
}

/**
 * How each extension signs in: as `<address><install id>.json` of qualor.dev, or, where the server
 * takes no such client, registered under a fixed name (integrations/vscode, integrations/visual-studio).
 */
const EDITORS = {
  vscode: { address: 'https://qualor.dev/clients/vscode/', name: 'Qualor for VS Code' },
  visualStudio: { address: 'https://qualor.dev/clients/vs/', name: 'Qualor for Visual Studio' },
} as const;

const RECENT = sql`now() - interval '30 days'`;

const signedInWith = (editor: (typeof EDITORS)[keyof typeof EDITORS]): SQL => sql`(
  (c.source = 'cimd' AND starts_with(c.client_id, ${editor.address}))
  OR (c.source = 'dcr' AND c.name = ${editor.name}))`;

/** The numbers of the report's `adoption` block; every window is 30 days on the database's clock. */
export async function collectAdoptionUsage(db: Db): Promise<AdoptionUsage> {
  const row = async (query: SQL): Promise<(key: string) => number> => {
    const counts = (await db.execute<Record<string, string | number>>(query)).rows[0];
    return (key) => Number(counts?.[key] ?? 0);
  };
  const [editors, setup, fixes, jira, rest] = await Promise.all([
    row(sql`
      SELECT count(DISTINCT g.user_id) FILTER (WHERE ${signedInWith(EDITORS.vscode)}) AS vscode,
             count(DISTINCT g.user_id) FILTER (WHERE ${signedInWith(EDITORS.visualStudio)}) AS vs
        FROM oauth_grants g JOIN oauth_clients c ON c.id = g.client_row_id
       WHERE g.revoked_at IS NULL AND g.last_used_at > ${RECENT}`),
    row(sql`
      SELECT count(DISTINCT i.project_id)
               FILTER (WHERE i.project_outcome IN ('created', 'adopted')) AS projects,
             count(DISTINCT i.ci_url) FILTER (WHERE i.ci_outcome = 'merge_request') AS ci
        FROM repository_setup_items i JOIN repository_setup_runs r ON r.id = i.run_id
       WHERE r.created_at > ${RECENT}`),
    row(sql`
      SELECT (SELECT count(*) FROM project_fix_settings WHERE enabled) AS projects,
             count(*) FILTER (
               WHERE state = 'open'
                  OR (state IN ('preparing', 'committing') AND mr_number IS NOT NULL)
             ) AS open,
             count(*) FILTER (WHERE state = 'merged' AND updated_at > ${RECENT}) AS merged
        FROM dependency_fixes`),
    row(sql`
      SELECT (SELECT count(*) FROM jira_connections) AS organizations,
             count(*) FILTER (WHERE state = 'created' AND created_at > ${RECENT}) AS issues
        FROM jira_links`),
    row(sql`
      SELECT (SELECT count(*) FROM api_tokens
               WHERE kind = 'organization' AND last_used_at > ${RECENT}) AS tokens,
             (SELECT count(*) FROM vulnerability_decisions
               WHERE decided_at > ${RECENT}) AS decisions`),
  ]);
  return {
    editors30d: { vscode: editors('vscode'), visualStudio: editors('vs') },
    repositorySetup30d: { projects: setup('projects'), ciMergeRequests: setup('ci') },
    fixMergeRequests: {
      projects: fixes('projects'),
      open: fixes('open'),
      merged30d: fixes('merged'),
    },
    jira: { organizations: jira('organizations'), issues30d: jira('issues') },
    organizationTokens30d: rest('tokens'),
    vulnerabilityDecisions30d: rest('decisions'),
  };
}
