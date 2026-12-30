import { createHash } from 'node:crypto';
import { assertNever } from '@qualor/shared';
import { and, eq } from 'drizzle-orm';
import { projects, scmConnections } from '../db/schema';
import { JIRA_ISSUE_KEY_PATTERN } from '../patterns';
import type { ScmConnectionRow } from '../scm/connections';
import { ScmError } from '../scm/provider';
import { readAzure, type AzureRead } from './read-azure';
import { readGitHub, type GitHubRead } from './read-github';
import { readGitLab, type GitLabRead } from './read-gitlab';
import { jiraReader, readJiraIssue, type JiraReader } from './read-jira';
import {
  cutTo,
  htmlToText,
  jiraKeysFor,
  normalizeNewlines,
  TASK_BODY_CHARS,
  TASK_KEY_CHARS,
  TASK_TITLE_CHARS,
} from './text';
import {
  MAX_JIRA_KEYS,
  MAX_TASKS,
  type MergeRequestText,
  type NotReadTask,
  type ReadTask,
  type SourceProblem,
  type TaskSourceKind,
  type TaskSources,
  type TaskSourcesDeps,
  type TaskSourcesFailure,
  type TaskTarget,
} from './types';

/**
 * Ruling S14: a text is cut to its cap and this many characters more, masked, then cut to its cap.
 * The masker sees a secret that straddles the cap whole, and never a huge text.
 */
const MASK_MARGIN_CHARS = 4_096;

/** Where a GitLab issue's page names its project: `/<project path>/-/issues/<iid>`. */
const GITLAB_ISSUE_PATH = '/-/issues/';

/** A new answer each time: the caller may change what it gets. */
const maskingFailed = (): TaskSourcesFailure => ({ kind: 'failed', code: 'masking_failed' });

/** A task's body as its source keeps it: text as written, or a work item's HTML fields. */
type TaskBody =
  | { kind: 'text'; text: string }
  | {
      kind: 'html';
      description: string | null;
      acceptanceCriteria: string | null;
      reproSteps: string | null;
    };

/** A task to read, with its texts as its source gave them. */
interface RawTask {
  source: TaskSourceKind;
  key: string;
  title: string;
  url: string;
  body: TaskBody;
}

/** A provider's read once the access rules are applied. */
interface ScmTasks {
  kind: 'read';
  title: string;
  description: string;
  /** The tasks the rules allow, in the provider's order. */
  allowed: RawTask[];
  /** The tasks the rules name without reading them. */
  named: NotReadTask[];
  /** GitLab's external tracker keys, as GitLab gives them. */
  externalKeys: string[];
  problem: SourceProblem | null;
}

/** A place the cap counts: a task the provider gave, or a Jira key still to read. */
type Place = { kind: 'task'; task: RawTask } | { kind: 'jira'; key: string; reader: JiraReader };

/** What a place gave: a task to finish, or one named without its title. */
type Outcome = { kind: 'task'; task: RawTask } | { kind: 'named'; task: NotReadTask };

/**
 * The merge request's title and description and the tasks linked to it, read with the
 * organisation's connections under the access rules (design §7.2), every text cut and masked with
 * `deps.mask`. The provider's tasks come first, then the Jira keys; the first {@link MAX_TASKS} are
 * read. Any other linked task is named by its key (cut at {@link TASK_KEY_CHARS}) with the reason
 * it was not read, never with its title. The read fails as a whole (ruling R8) when the project has
 * no usable SCM connection, its merge request cannot be read, or a text cannot be masked.
 */
export async function readTaskSources(
  deps: TaskSourcesDeps,
  target: TaskTarget,
): Promise<TaskSources> {
  const scm = await readScm(deps, target);
  if (scm.kind === 'failed') return scm;
  const jira = await jiraPlaces(deps, target, scm);
  const places: Place[] = [
    ...scm.allowed.map((task): Place => ({ kind: 'task', task })),
    ...jira.places,
  ];
  const tickedIds = new Set(deps.allowedJiraProjects.map((project) => project.id));
  const outcomes = await Promise.all(
    places
      .slice(0, MAX_TASKS)
      .map((place): Outcome | Promise<Outcome> =>
        place.kind === 'task' ? place : jiraOutcome(place.reader, place.key, tickedIds),
      ),
  );
  const toRead: RawTask[] = [];
  const failed: NotReadTask[] = [];
  for (const outcome of outcomes) {
    if (outcome.kind === 'named') {
      failed.push(outcome.task);
      continue;
    }
    const { task } = outcome;
    // A key and the old key of the same moved issue: the issue is read once.
    if (!toRead.some((other) => other.source === task.source && other.key === task.key)) {
      toRead.push(task);
    }
  }
  const overLimit = places
    .slice(MAX_TASKS)
    .map((place): NotReadTask =>
      place.kind === 'task'
        ? { source: place.task.source, key: place.task.key, reason: 'over_limit' }
        : { source: 'jira', key: place.key, reason: 'over_limit' },
    );

  const mergeRequest = await maskedMergeRequest(deps.mask, scm);
  if (mergeRequest === null) return maskingFailed();
  const tasks: ReadTask[] = [];
  for (const task of toRead) {
    const finished = await finishedTask(deps.mask, task);
    if (finished === null) return maskingFailed();
    tasks.push(finished);
  }
  return {
    kind: 'read',
    mergeRequest,
    tasks,
    notRead: [...scm.named, ...jira.named, ...failed, ...overLimit].map(boundedKey),
    problems: [scm.problem, jira.problem].filter((problem) => problem !== null),
  };
}

/** Ruling S25: a key is named cut at {@link TASK_KEY_CHARS}, whatever its source gave. */
function boundedKey(task: NotReadTask): NotReadTask {
  return { ...task, key: cutTo(task.key, TASK_KEY_CHARS).text };
}

/**
 * The project's connection (as `readMergeRequestState` finds it, within the target's organisation)
 * and its provider's read, with the access rules applied. A failed read of the merge request is
 * `merge_request_unreadable`; anything but an SCM error is thrown.
 */
async function readScm(
  deps: TaskSourcesDeps,
  target: TaskTarget,
): Promise<ScmTasks | TaskSourcesFailure> {
  const [found] = await deps.db
    .select({ ref: projects.scmProjectRef, connection: scmConnections })
    .from(projects)
    .innerJoin(scmConnections, eq(scmConnections.id, projects.scmConnectionId))
    .where(
      and(eq(projects.id, target.projectId), eq(projects.organizationId, target.organizationId)),
    );
  if (!found?.ref) return { kind: 'failed', code: 'no_connection' };
  try {
    return await providerTasks(deps, found.connection, found.ref, target.mergeRequestId);
  } catch (err) {
    if (err instanceof ScmError) return { kind: 'failed', code: 'merge_request_unreadable' };
    throw err;
  }
}

async function providerTasks(
  deps: TaskSourcesDeps,
  connection: ScmConnectionRow,
  ref: string,
  mergeRequestId: string,
): Promise<ScmTasks | TaskSourcesFailure> {
  switch (connection.provider) {
    case 'github': {
      const read = await readGitHub(connection, ref, mergeRequestId, deps);
      return read.kind === 'read' ? githubTasks(read) : read;
    }
    case 'gitlab': {
      const read = await readGitLab(connection, ref, mergeRequestId, deps);
      return read.kind === 'read' ? gitlabTasks(read) : read;
    }
    case 'azure': {
      const read = await readAzure(connection, ref, mergeRequestId, deps);
      return read.kind === 'read' ? azureTasks(read) : read;
    }
    case 'forgejo':
      // Task check does not read Forgejo's issues yet.
      return { kind: 'failed', code: 'no_connection' };
    default:
      return assertNever(connection.provider, 'provider');
  }
}

/** Only an issue of the pull request's own repository; another one is `owner/name#12`. */
function githubTasks(read: GitHubRead): ScmTasks {
  const allowed: RawTask[] = [];
  const named: NotReadTask[] = [];
  for (const issue of read.issues) {
    if (read.repositoryId === null || issue.repositoryId !== read.repositoryId) {
      const key = `${issue.repository}#${issue.number}`;
      named.push({ source: 'github', key, reason: 'outside_repository' });
    } else {
      allowed.push({
        source: 'github',
        key: `#${issue.number}`,
        title: issue.title,
        url: issue.url,
        body: { kind: 'text', text: issue.body },
      });
    }
  }
  return { ...mergeRequestOf(read), allowed, named, externalKeys: [] };
}

/**
 * Only an issue of the merge request's own project that is not confidential, and only when the
 * project shows its issues to everyone who sees its merge requests.
 */
function gitlabTasks(read: GitLabRead): ScmTasks {
  const allowed: RawTask[] = [];
  const named: NotReadTask[] = [];
  const externalKeys: string[] = [];
  for (const issue of read.issues) {
    if (issue.kind === 'external') {
      externalKeys.push(issue.key);
    } else if (issue.projectId !== read.projectId) {
      const key = otherProjectKey(issue.webUrl, issue.iid);
      named.push({ source: 'gitlab', key, reason: 'outside_repository' });
    } else if (issue.confidential) {
      named.push({ source: 'gitlab', key: `#${issue.iid}`, reason: 'confidential' });
    } else if (read.issuesNarrower) {
      named.push({ source: 'gitlab', key: `#${issue.iid}`, reason: 'restricted' });
    } else {
      allowed.push({
        source: 'gitlab',
        key: `#${issue.iid}`,
        title: issue.title,
        url: issue.webUrl,
        body: { kind: 'text', text: issue.description ?? '' },
      });
    }
  }
  return { ...mergeRequestOf(read), allowed, named, externalKeys };
}

/**
 * Ruling S15: `group/project#7`, the project's path as the issue's page names it, or `#7` when
 * the page's address names none.
 */
function otherProjectKey(webUrl: string, iid: number): string {
  const path = URL.canParse(webUrl) ? new URL(webUrl).pathname : '';
  const end = path.indexOf(GITLAB_ISSUE_PATH);
  return end > 1 ? `${path.slice(1, end)}#${iid}` : `#${iid}`;
}

/** Only a work item of the repository's own project, its name compared without case (ruling R6). */
function azureTasks(read: AzureRead): ScmTasks {
  const own =
    read.projectName === null || read.projectName === '' ? null : read.projectName.toLowerCase();
  const allowed: RawTask[] = [];
  const named: NotReadTask[] = [];
  for (const item of read.items) {
    const key = `#${item.id}`;
    if (own === null || item.projectName.toLowerCase() !== own) {
      named.push({ source: 'azure', key, reason: 'outside_repository' });
    } else {
      allowed.push({
        source: 'azure',
        key,
        title: item.title,
        url: item.url,
        body: {
          kind: 'html',
          description: item.descriptionHtml,
          acceptanceCriteria: item.acceptanceCriteriaHtml,
          reproSteps: item.reproStepsHtml,
        },
      });
    }
  }
  return { ...mergeRequestOf(read), allowed, named, externalKeys: [] };
}

function mergeRequestOf(read: {
  title: string;
  description: string;
  problem: SourceProblem | null;
}): Pick<ScmTasks, 'kind' | 'title' | 'description' | 'problem'> {
  return { kind: 'read', title: read.title, description: read.description, problem: read.problem };
}

/**
 * The Jira keys to read, only with Jira projects ticked: GitLab's external keys first, then the
 * ticked projects' keys in the source branch's name, the title and the description, once each.
 * The first {@link MAX_JIRA_KEYS} are kept and the others left out without a name (ruling S25). An
 * external key of a project that is not ticked is named `jira_not_allowed`, and so is every
 * external key when none is ticked. Keys to read and no Jira connection to read them with: the
 * problem `no_jira_connection`, and GitLab's external keys are named for it.
 */
async function jiraPlaces(
  deps: TaskSourcesDeps,
  target: TaskTarget,
  scm: ScmTasks,
): Promise<{ places: Place[]; named: NotReadTask[]; problem: SourceProblem | null }> {
  const ticked = deps.allowedJiraProjects.map((project) => project.key.toUpperCase());
  const named: NotReadTask[] = [];
  const external: string[] = [];
  for (const key of scm.externalKeys) {
    const upper = key.toUpperCase();
    const prefix = upper.slice(0, upper.lastIndexOf('-'));
    if (JIRA_ISSUE_KEY_PATTERN.test(key) && ticked.includes(prefix)) external.push(upper);
    else named.push({ source: 'jira', key, reason: 'jira_not_allowed' });
  }
  if (ticked.length === 0) return { places: [], named, problem: null };
  const inText = [target.sourceBranch ?? '', scm.title, scm.description].flatMap((text) =>
    jiraKeysFor(text, ticked),
  );
  const keys = [...new Set([...external, ...inText])].slice(0, MAX_JIRA_KEYS);
  if (keys.length === 0) return { places: [], named, problem: null };
  const reader = await jiraReader(deps.db, target.organizationId, deps.jira);
  if (reader === null) {
    for (const key of new Set(external)) {
      named.push({ source: 'jira', key, reason: 'no_jira_connection' });
    }
    return { places: [], named, problem: { source: 'jira', reason: 'no_jira_connection' } };
  }
  return {
    places: keys.map((key): Place => ({ kind: 'jira', key, reader })),
    named,
    problem: null,
  };
}

/**
 * One Jira key: its issue when Jira's answer puts it in a ticked project, under the key Jira gives
 * it now; otherwise the requested key, named without the issue's title. An issue with a security
 * level is `restricted`: Jira hides it from some people, and the comment is seen by others.
 */
async function jiraOutcome(
  reader: JiraReader,
  key: string,
  tickedIds: ReadonlySet<string>,
): Promise<Outcome> {
  const reading = await readJiraIssue(reader, key);
  if (reading.kind === 'failed') {
    return { kind: 'named', task: { source: 'jira', key, reason: reading.reason } };
  }
  const { issue, url } = reading;
  if (!tickedIds.has(issue.project.id)) {
    return { kind: 'named', task: { source: 'jira', key, reason: 'jira_not_allowed' } };
  }
  if (issue.secured) return { kind: 'named', task: { source: 'jira', key, reason: 'restricted' } };
  return {
    kind: 'task',
    task: {
      source: 'jira',
      key: issue.key,
      title: issue.summary,
      url,
      body: { kind: 'text', text: issue.description ?? '' },
    },
  };
}

async function maskedMergeRequest(
  mask: TaskSourcesDeps['mask'],
  scm: ScmTasks,
): Promise<MergeRequestText | null> {
  const title = await finishedText(mask, scm.title, TASK_TITLE_CHARS);
  if (title === null) return null;
  const description = await finishedText(mask, scm.description, TASK_BODY_CHARS);
  if (description === null) return null;
  return { title: title.text, description: description.text, cut: title.cut || description.cut };
}

/** A task with its texts finished, hashed as they are returned; null when one cannot be masked. */
async function finishedTask(
  mask: TaskSourcesDeps['mask'],
  task: RawTask,
): Promise<ReadTask | null> {
  const title = await finishedText(mask, task.title, TASK_TITLE_CHARS);
  if (title === null) return null;
  const body = bodyText(task.body);
  const text = await finishedText(mask, body.text, TASK_BODY_CHARS);
  if (text === null) return null;
  return {
    source: task.source,
    key: task.key,
    title: title.text,
    url: task.url,
    text: text.text,
    cut: title.cut || body.cut || text.cut,
    sha256: createHash('sha256').update(`${title.text}\n${text.text}`, 'utf8').digest('hex'),
  };
}

/** A text and whether something of it was cut on the way. */
interface Converted {
  text: string;
  cut: boolean;
}

/**
 * Ruling R7: text as written; a work item's HTML as plain text, its acceptance criteria and repro
 * steps after the description under fixed headings. `cut` when the converter's input cap took
 * something of a field (ruling S27).
 */
function bodyText(body: TaskBody): Converted {
  if (body.kind === 'text') return { text: body.text, cut: false };
  const parts = [
    plainText(body.description),
    section('Acceptance criteria:', body.acceptanceCriteria),
    section('Repro steps:', body.reproSteps),
  ];
  return {
    text: parts
      .map((part) => part.text)
      .filter((text) => text !== '')
      .join('\n\n'),
    cut: parts.some((part) => part.cut),
  };
}

function plainText(html: string | null): Converted {
  return html === null ? { text: '', cut: false } : htmlToText(html);
}

function section(heading: string, html: string | null): Converted {
  const { text, cut } = plainText(html);
  return { text: text === '' ? '' : `${heading}\n${text}`, cut };
}

/**
 * A text with its line ends normalised, cut and masked (ruling S14); `cut` when either cut took
 * something. Null when the masker gives up on it (a time-out, its budget). The evaluation of Task
 * check reads its cases' tasks through it too (tools/taskcheck/eval.ts).
 */
export async function finishedText(
  mask: TaskSourcesDeps['mask'],
  text: string,
  max: number,
): Promise<{ text: string; cut: boolean } | null> {
  const before = cutTo(normalizeNewlines(text), max + MASK_MARGIN_CHARS);
  const masked = await mask(before.text);
  if (masked.kind !== 'masked') return null;
  const after = cutTo(masked.text, max);
  return { text: after.text, cut: before.cut || after.cut };
}
