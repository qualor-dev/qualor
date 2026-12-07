import type { StoredLlmSettings } from '../llm/settings';
import { organizationSettings } from '../llm/settings';
import type { TaskCheckSettings } from '../review/schema';
import { consentMatches, reviewActive, type ReviewInactiveReason } from '../review/settings';

/** Why Task check does not run for a project: AI review's reasons, then Task check's own. */
export type TaskCheckInactiveReason =
  ReviewInactiveReason | 'task_check_off' | 'task_check_consent';

/** The task sources the notice names. */
export type TaskSourceName = 'GitHub' | 'GitLab' | 'Azure DevOps' | 'Jira';

/** The organisation's Task check settings; an organisation or a row without them reads as off. */
export function taskCheckOf(
  settings: StoredLlmSettings,
  organizationId: string,
): TaskCheckSettings {
  return organizationSettings(settings, organizationId).review.taskCheck;
}

/**
 * Whether Task check runs for a project: AI review does (its reason passes through), the
 * organisation has switched Task check on, and its consent covers the provider configured now.
 */
export function taskCheckActive(
  settings: StoredLlmSettings,
  project: { id: string; organizationId: string; scmConnectionId: string | null },
): { active: true } | { active: false; reason: TaskCheckInactiveReason } {
  const review = reviewActive(settings, project);
  if (!review.active) return review;
  const taskCheck = taskCheckOf(settings, project.organizationId);
  if (!taskCheck.enabled) return { active: false, reason: 'task_check_off' };
  if (!consentMatches(settings, taskCheck.consent)) {
    return { active: false, reason: 'task_check_consent' };
  }
  return { active: true };
}

/** "A", "A and B", "A, B and C". */
export function joinedSources(names: readonly TaskSourceName[]): string {
  if (names.length <= 1) return names.join('');
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/**
 * The data-sharing notice (design §7.9) shown to whoever switches Task check on, and repeated in
 * the API's answers. The text is fixed: the guide says the same.
 */
export function taskCheckNotice(input: {
  host: string;
  models: readonly string[];
  sources: readonly TaskSourceName[];
  organizationName: string;
}): string {
  const from = input.sources.length === 0 ? '' : ` from ${joinedSources(input.sources)}`;
  return (
    `Task check sends the title and description of the task linked to a merge request to ${input.host} (${input.models.join(', ')}), ` +
    `with the code AI review already sends. ` +
    `Qualor reads the task${from} with ${input.organizationName}'s connections. ` +
    `It does not read comments or attachments. Keys, tokens and labelled secrets in the text are masked.`
  );
}
