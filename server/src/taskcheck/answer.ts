import { compareCodeUnits } from '@qualor/shared';
import { desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import type { Executor } from '../db/client';
import { projectJiraSettings, projects, scmConnections } from '../db/schema';
import { connectionOf } from '../jira/connection';
import type { StoredLlmSettings } from '../llm/settings';
import { taskCheckJiraProjectSchema } from '../review/schema';
import {
  consentMatches,
  organizationReviewInactive,
  reviewConsentSchema,
  reviewProvider,
  type ReviewConsent,
} from '../review/settings';
import { taskCheckNotice, taskCheckOf, type TaskSourceName } from './settings';

/**
 * The consent as the organisation's answers show it: who acknowledged the notice, for which host
 * and model, and when. Not the provider's base URL (a gateway's path can hold a tenant or account
 * id) and not its list of models; `consentCurrent` says whether the consent covers them.
 */
export const consentAnswerSchema = reviewConsentSchema.omit({ providerUrl: true, models: true });
export type ConsentAnswer = z.infer<typeof consentAnswerSchema>;

/** The stored consent as answered, field by field: a field added to the record is not shown by default. */
export function consentAnswer(consent: ReviewConsent | null): ConsentAnswer | null {
  if (consent === null) return null;
  return {
    providerHost: consent.providerHost,
    model: consent.model,
    userId: consent.userId,
    at: consent.at,
  };
}

/** The sources a task can be read from, in the order the answer lists them. */
const SCM_SOURCES = [
  { provider: 'github', name: 'GitHub' },
  { provider: 'gitlab', name: 'GitLab' },
  { provider: 'azure', name: 'Azure DevOps' },
] as const;

/** The `taskCheck` block of `GET /organizations/{id}/ai/review`. */
export const taskCheckAnswerSchema = z.object({
  enabled: z.boolean(),
  active: z.boolean().meta({
    description:
      "Task check runs for the organisation: AI review can run for it (a provider is configured, the organisation may use AI, review is enabled with a current consent) and Task check is enabled with a consent that names the provider configured now. A project's own reason (not selected, not mapped) is not part of it",
  }),
  /** Who acknowledged the Task check notice, for which host and model, and when; null before any. */
  consent: consentAnswerSchema.nullable(),
  consentCurrent: z.boolean(),
  /** The data-sharing notice for the provider and sources now, word for word; null without a provider. */
  notice: z.string().nullable(),
  /** The Jira projects tasks are read from; null: never chosen, which reads as none. */
  jiraProjects: z.array(taskCheckJiraProjectSchema).nullable(),
  sources: z.array(
    z.object({
      kind: z.enum(['github', 'gitlab', 'azure', 'jira']),
      state: z.enum(['ready', 'not_connected']),
      site: z.string().nullable().meta({
        description: "The Jira connection's host; null for the other sources",
      }),
    }),
  ),
});
export type TaskCheckAnswer = z.infer<typeof taskCheckAnswerSchema>;

const SOURCE_NAMES: Record<TaskCheckAnswer['sources'][number]['kind'], TaskSourceName> = {
  github: 'GitHub',
  gitlab: 'GitLab',
  azure: 'Azure DevOps',
  jira: 'Jira',
};

/** The host of a Jira site URL; the URL itself when it does not parse. */
function siteHost(siteUrl: string): string {
  try {
    return new URL(siteUrl).host;
  } catch {
    return siteUrl;
  }
}

/** The task sources of the organisation: one entry per SCM provider it has a connection for, and Jira. */
async function sourcesOf(
  db: Executor,
  organizationId: string,
): Promise<TaskCheckAnswer['sources']> {
  const [connected, jira] = await Promise.all([
    db
      .selectDistinct({ provider: scmConnections.provider })
      .from(scmConnections)
      .where(eq(scmConnections.organizationId, organizationId)),
    connectionOf(db, organizationId),
  ]);
  const providers = new Set<string>(connected.map((row) => row.provider));
  return [
    ...SCM_SOURCES.filter((source) => providers.has(source.provider)).map((source) => ({
      kind: source.provider,
      state: 'ready' as const,
      site: null,
    })),
    jira === null
      ? { kind: 'jira' as const, state: 'not_connected' as const, site: null }
      : { kind: 'jira' as const, state: 'ready' as const, site: siteHost(jira.siteUrl) },
  ];
}

/** The `taskCheck` block of the answer: the settings, the sources and the notice (design §7.9). */
export async function taskCheckAnswer(
  db: Executor,
  settings: StoredLlmSettings,
  organization: { id: string; name: string },
): Promise<TaskCheckAnswer> {
  const taskCheck = taskCheckOf(settings, organization.id);
  const provider = reviewProvider(settings);
  const sources = await sourcesOf(db, organization.id);
  const current = consentMatches(settings, taskCheck.consent);
  return {
    enabled: taskCheck.enabled,
    active:
      organizationReviewInactive(settings, organization.id) === null &&
      taskCheck.enabled &&
      current,
    consent: consentAnswer(taskCheck.consent),
    consentCurrent: current,
    notice:
      provider === null
        ? null
        : taskCheckNotice({
            host: provider.host,
            models: provider.models,
            sources: sources.filter((s) => s.state === 'ready').map((s) => SOURCE_NAMES[s.kind]),
            organizationName: organization.name,
          }),
    jiraProjects: taskCheck.jiraProjects,
    sources,
  };
}

/**
 * The Jira projects that Qualor projects of the organisation are mapped to, once each by id, sorted
 * by key: what the Task check dialog pre-ticks while the list was never chosen (R9). Two mappings
 * of one Jira project may name it differently (saved before and after a rename in Jira): the one
 * saved last gives its key and name.
 */
export async function mappedJiraProjects(
  db: Executor,
  organizationId: string,
): Promise<{ id: string; key: string; name: string }[]> {
  const rows = await db
    .selectDistinctOn([projectJiraSettings.jiraProjectId], {
      id: projectJiraSettings.jiraProjectId,
      key: projectJiraSettings.jiraProjectKey,
      name: projectJiraSettings.jiraProjectName,
    })
    .from(projectJiraSettings)
    .innerJoin(projects, eq(projects.id, projectJiraSettings.projectId))
    .where(eq(projects.organizationId, organizationId))
    .orderBy(
      projectJiraSettings.jiraProjectId,
      desc(projectJiraSettings.updatedAt),
      projectJiraSettings.projectId,
    );
  return rows.sort((a, b) => compareCodeUnits(a.key, b.key) || compareCodeUnits(a.id, b.id));
}
