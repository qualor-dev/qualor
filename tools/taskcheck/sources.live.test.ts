import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { encryptionKey, encryptSecret } from '../../server/src/crypto/secrets';
import {
  JIRA_TOKEN_AAD,
  jiraClientFor,
  type JiraConnectionRow,
} from '../../server/src/jira/connection';
import { azureClientFor } from '../../server/src/scm/azure/connections';
import {
  gitlabClientFor,
  SCM_TOKEN_AAD,
  type ScmConnectionRow,
  type ScmDeps,
} from '../../server/src/scm/connections';
import { parseAppPrivateKey } from '../../server/src/scm/github/app-auth';
import { githubClientFor } from '../../server/src/scm/github/connections';
import { encryptPrivateKey } from '../../server/src/scm/github/credentials';
import { parseRepoRef } from '../../server/src/scm/github/url';
import { ScmError } from '../../server/src/scm/provider';
import { parseInternalHosts } from '../../server/src/scm/url';
import type * as OutboundModule from '../../server/src/http/outbound';
import { missingKeys } from './shape-keys';

/**
 * Plan TC-6 Task 5 (R9): the opt-in live checks of the four task sources, at the API level. Each
 * block builds the client as the server does (`server/src/scm/connections.ts`,
 * `server/src/jira/connection.ts`), calls the methods Task check reads with, checks the fields its
 * access rules use, and compares the keys of the real answer with the shape file TC-3 recorded
 * (`server/test/*-shapes/`): the answer must have every recorded key. Never part of `pnpm test` or
 * CI (the unit project excludes `*.live.test.ts`; the `taskcheck-sources-live` project exists only
 * when every variable of one source is set): `pnpm taskcheck:sources:live`. A source whose
 * variables are not all set skips.
 *
 * Variables (all QUALOR_LIVE_*):
 * - GitHub: GITHUB_APP_ID, GITHUB_PRIVATE_KEY_FILE, GITHUB_REPO (`owner/name`), GITHUB_PR (a pull
 *   request number), GITHUB_ISSUE (the number of an issue it closes); optional GITHUB_URL (the API
 *   root, default https://api.github.com).
 * - GitLab: GITLAB_URL, GITLAB_TOKEN, GITLAB_PROJECT (the path), GITLAB_MR (an iid), GITLAB_ISSUE
 *   (the iid of a non-confidential issue of that project that the merge request closes).
 * - Azure DevOps: AZURE_ENV_FILES (as `pnpm azure:live`: AZURE_PROBE_SERVICES_URL with
 *   AZURE_PROBE_SERVICES_PAT), AZURE_TASK_PR (`<repository id>/<pull request id>`), AZURE_TASK_BUG
 *   (the id of a Bug linked to it, with repro steps).
 * - Jira: JIRA_SITE_URL, JIRA_TOKEN, JIRA_PROJECT (the key), JIRA_TASK_KEY (an issue of that
 *   project without a security level); JIRA_EMAIL (Cloud), JIRA_DEPLOYMENT (`data_center`).
 *
 * It prints only pass or fail, key names and the server's version: no token, key or issue text.
 */

/** What the clients' requests were answered with, kept by the wrapper of `outboundRequest` below. */
interface Answered {
  url: string;
  method: string;
  request: string;
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
}
const answered = vi.hoisted(() => ({ calls: [] as unknown[] }));
vi.mock('../../server/src/http/outbound', async (importOriginal) => {
  const original = await importOriginal<typeof OutboundModule>();
  return {
    ...original,
    outboundRequest: async (...args: Parameters<typeof original.outboundRequest>) => {
      const result = await original.outboundRequest(...args);
      if (result.kind === 'response') {
        answered.calls.push({
          url: args[0].url,
          method: args[0].method,
          request: args[0].body ?? '',
          status: result.status,
          headers: result.headers,
          body: result.body,
        } satisfies Answered);
      }
      return result;
    },
  };
});

function answers(): Answered[] {
  return answered.calls as Answered[];
}

/** The last captured answer to a request that `match` accepts. */
function callOf(label: string, match: (a: Answered) => boolean): Answered {
  const found = answers().findLast(match);
  if (found === undefined) throw new Error(`no answer was captured for ${label}`);
  return found;
}

const jsonOf = (call: Answered): unknown => JSON.parse(call.body.toString('utf8')) as unknown;

/** The JSON of the last answer to a request whose URL contains `part` (and body `bodyPart`). */
function answerOf(part: string, bodyPart = ''): unknown {
  return jsonOf(callOf(part, (a) => a.url.includes(part) && a.request.includes(bodyPart)));
}

/** The request's path without its query. */
const pathOf = (url: string): string => new URL(url).pathname;

function shapeBody(file: string, wrapped: boolean): unknown {
  const json = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
    body?: unknown;
  };
  return wrapped ? json.body : json;
}

const SHAPES = '../../server/test';

function variable(name: string): string {
  return process.env[`QUALOR_LIVE_${name}`] ?? '';
}
function required(name: string): string {
  const value = variable(name);
  if (value === '') throw new Error(`QUALOR_LIVE_${name} is not set`);
  return value;
}
/** The Azure DevOps credentials come from the env files, as `pnpm azure:live` loads them. */
const isEnvFileVariable = (name: string): boolean => name.startsWith('AZURE_PROBE_');
function valueOf(name: string): string {
  return isEnvFileVariable(name) ? (process.env[name] ?? '') : variable(name);
}
if (variable('AZURE_ENV_FILES') !== '') {
  for (const file of variable('AZURE_ENV_FILES').split(';')) {
    try {
      if (file !== '') process.loadEnvFile(file);
    } catch {
      // The block then skips for the variables the file would have set.
    }
  }
}

/**
 * Ruling V28: a block whose variable is missing skips and never throws, so every variable it reads
 * is part of its gate. The skip line names only the missing variables, never a value.
 */
function gate(source: string, ...names: string[]): boolean {
  const missing = names.filter((name) => valueOf(name) === '');
  if (missing.length > 0) {
    const shown = missing.map((n) => (isEnvFileVariable(n) ? n : `QUALOR_LIVE_${n}`));
    console.info(`taskcheck-sources-live ${source}: skipped, not set: ${shown.join(', ')}`);
  }
  return missing.length === 0;
}

/** Pass or fail and key names only. */
function report(source: string, line: string): void {
  console.info(`taskcheck-sources-live ${source}: ${line}`);
}

/** That the answer has every recorded key; the failure names the missing paths. */
function expectKeys(source: string, shape: unknown, answer: unknown, skip?: Set<string>): void {
  const missing = missingKeys(shape, answer, skip);
  if (missing.length > 0) report(source, `answer lacks recorded keys: ${missing.join(', ')}`);
  expect(missing, `${source}: recorded keys the answer lacks`).toEqual([]);
}

const SECRET_KEY = 'live-check-throwaway-secret-key-0123456789';

function depsOf(url: string): ScmDeps {
  return {
    secretKey: SECRET_KEY,
    internalHosts: parseInternalHosts(new URL(url).host),
    azureTokenOrigin: null,
    azureTestOrigin: null,
  };
}

function rowOf(
  provider: 'github' | 'gitlab' | 'azure',
  baseUrl: string,
  secret: ReturnType<typeof encryptSecret>,
  extra: Partial<ScmConnectionRow> = {},
): ScmConnectionRow {
  return {
    id: randomUUID(),
    organizationId: randomUUID(),
    provider,
    baseUrl,
    tokenEnc: secret,
    appId: null,
    webhookSecretEnc: null,
    ciSetupAllowed: false,
    fixMrsAllowed: false,
    azureAuth: null,
    azureTenantId: null,
    azureClientId: null,
    problem: null,
    createdAt: new Date(),
    ...extra,
  };
}

/** The server's version when the API gives one; never fails the check. */
async function version(source: string, fetchVersion: () => Promise<string | null>): Promise<void> {
  try {
    report(source, `server version ${(await fetchVersion()) ?? 'not given by the API'}`);
  } catch {
    report(source, 'server version not read');
  }
}

describe.skipIf(
  !gate(
    'github',
    'GITHUB_APP_ID',
    'GITHUB_PRIVATE_KEY_FILE',
    'GITHUB_REPO',
    'GITHUB_PR',
    'GITHUB_ISSUE',
  ),
)('GitHub: closing issues of a pull request', () => {
  it('grants the task-read token and lists the issue with the repository id', async () => {
    const url = variable('GITHUB_URL') || 'https://api.github.com';
    const parsed = parseAppPrivateKey(readFileSync(required('GITHUB_PRIVATE_KEY_FILE'), 'utf8'));
    if ('problem' in parsed) throw new Error(`the private key is not usable: ${parsed.problem}`);
    const row = rowOf('github', url, encryptPrivateKey(encryptionKey(SECRET_KEY), parsed.pkcs8), {
      appId: required('GITHUB_APP_ID'),
    });
    const found = githubClientFor(row, depsOf(url));
    if ('problem' in found) throw new Error('the GitHub client could not be built');
    const { client } = found;
    const repository = parseRepoRef(required('GITHUB_REPO'));
    if (repository === null) throw new Error('QUALOR_LIVE_GITHUB_REPO is not owner/name');

    let repositoryId: number;
    try {
      repositoryId = (await client.useRepository(repository, { taskRead: true })).id;
    } catch (err) {
      const reason = err instanceof ScmError ? `${err.status ?? ''} ${err.reason ?? ''}` : 'error';
      report('github', `FAIL the task-read token was refused (${reason.trim()})`);
      throw err;
    }
    report('github', 'task-read token granted');
    const closing = await client.closingIssues(required('GITHUB_PR'), 10);
    const issue = closing.issues.find((i) => i.number === Number(required('GITHUB_ISSUE')));
    expect(issue, 'the issue is listed').toBeDefined();
    expect(closing.repositoryId, 'the answer names the repository id').toBe(repositoryId);
    expect(issue?.repositoryId, "the issue's repository id is the repository's").toBe(repositoryId);
    expectKeys(
      'github',
      shapeBody(`${SHAPES}/github-shapes/graphql_closing_issues.json`, false),
      answerOf('/graphql', 'QualorClosingIssues'),
    );
    const enterprise = answers().findLast((a) => a.headers['x-github-enterprise-version']);
    await version('github', async () => {
      const header = enterprise?.headers['x-github-enterprise-version'];
      return typeof header === 'string' ? header : null;
    });
    report('github', 'pass');
  });
});

describe.skipIf(
  !gate('gitlab', 'GITLAB_URL', 'GITLAB_TOKEN', 'GITLAB_PROJECT', 'GITLAB_MR', 'GITLAB_ISSUE'),
)('GitLab: issues a merge request closes', () => {
  it('lists the issue with its project id and confidential false', async () => {
    const url = required('GITLAB_URL').replace(/\/+$/, '');
    const row = rowOf(
      'gitlab',
      url,
      encryptSecret(encryptionKey(SECRET_KEY), required('GITLAB_TOKEN'), SCM_TOKEN_AAD),
    );
    const found = gitlabClientFor(row, depsOf(url));
    if ('problem' in found) throw new Error('the GitLab client could not be built');
    const { client } = found;
    const project = required('GITLAB_PROJECT');
    const mergeRequest = await client.mergeRequest(project, required('GITLAB_MR'));
    const issues = await client.closesIssues(project, required('GITLAB_MR'));
    const issue = issues.find(
      (i) => i.kind === 'gitlab' && i.iid === Number(required('GITLAB_ISSUE')),
    );
    expect(issue, 'the issue is listed').toBeDefined();
    if (issue?.kind !== 'gitlab') throw new Error('the listed entry is not a GitLab issue');
    expect(Number.isInteger(issue.projectId), 'the issue has a project id').toBe(true);
    expect(issue.projectId, "the issue's project is the merge request's").toBe(
      mergeRequest.project_id,
    );
    expect(issue.confidential, 'the issue is not confidential').toBe(false);
    expectKeys(
      'gitlab',
      shapeBody(`${SHAPES}/gitlab-shapes/closes_issues.json`, false),
      answerOf('/closes_issues'),
    );
    await version('gitlab', async () => {
      const response = await fetch(`${url}/api/v4/version`, {
        headers: { 'private-token': required('GITLAB_TOKEN') },
      });
      if (!response.ok) return null;
      const body = (await response.json()) as { version?: unknown };
      return typeof body.version === 'string' ? body.version : null;
    });
    report('gitlab', 'pass');
  });
});

describe.skipIf(
  !gate(
    'azure',
    'AZURE_ENV_FILES',
    'AZURE_TASK_PR',
    'AZURE_TASK_BUG',
    'AZURE_PROBE_SERVICES_URL',
    'AZURE_PROBE_SERVICES_PAT',
  ),
)('Azure DevOps: work items linked to a pull request', () => {
  it('links the Bug with its project name and repro steps', async () => {
    const url = valueOf('AZURE_PROBE_SERVICES_URL').replace(/\/+$/, '');
    const row = rowOf(
      'azure',
      url,
      encryptSecret(encryptionKey(SECRET_KEY), valueOf('AZURE_PROBE_SERVICES_PAT'), SCM_TOKEN_AAD),
      { azureAuth: 'pat' },
    );
    const found = azureClientFor(row, depsOf(url));
    if ('problem' in found) throw new Error('the Azure DevOps client could not be built');
    const { client } = found;
    const [repositoryId, pullRequestId] = required('AZURE_TASK_PR').split('/');
    if (!repositoryId || !pullRequestId) {
      throw new Error('QUALOR_LIVE_AZURE_TASK_PR is not <repository id>/<pull request id>');
    }
    const pull = await client.pullRequest(repositoryId, Number(pullRequestId));
    expect(pull.projectName ?? '', "the pull request's project name").not.toBe('');
    const ids = await client.pullRequestWorkItemIds(repositoryId, Number(pullRequestId));
    const bugId = Number(required('AZURE_TASK_BUG'));
    expect(ids, 'the Bug is linked to the pull request').toContain(bugId);
    const items = await client.workItemTexts(ids);
    const bug = items.find((item) => item.id === bugId);
    expect(bug, 'the Bug is read').toBeDefined();
    expect(bug?.typeName, 'the work item is a Bug').toBe('Bug');
    expect(bug?.projectName ?? '', "the Bug's project name").not.toBe('');
    expect((bug?.reproStepsHtml ?? '').length > 0, 'the Bug has repro steps').toBe(true);
    const linked = callOf('the pull request work items', (a) =>
      /\/pullrequests\/\d+\/workitems$/.test(pathOf(a.url)),
    );
    const batched = callOf('the work item batch', (a) => pathOf(a.url).endsWith('/workitemsbatch'));
    // The two lookups must be two different answers: the batch URL also contains /workitems.
    expect(linked, 'the lookups name different answers').not.toBe(batched);
    expect(linked.url, 'the lookups name different requests').not.toBe(batched.url);
    expectKeys(
      'azure',
      shapeBody(`${SHAPES}/azure-shapes/services/32-pr-workitems.json`, true),
      jsonOf(linked),
    );
    // The recorded batch holds fields this read does not ask for: only its own are compared.
    expectKeys(
      'azure',
      shapeBody(`${SHAPES}/azure-shapes/services/30-pat-g-batch-org.json`, true),
      jsonOf(batched),
      new Set(['value[].fields']),
    );
    const batch = jsonOf(batched) as {
      value: { fields?: Record<string, unknown> }[];
    };
    const fields = Object.keys(batch.value.find((w) => w !== null)?.fields ?? {});
    for (const name of ['System.TeamProject', 'System.WorkItemType']) {
      expect(fields, `the batch answer has ${name}`).toContain(name);
    }
    await version('azure', async () => null);
    report('azure', 'pass');
  });
});

describe.skipIf(
  !gate(
    'jira',
    'JIRA_SITE_URL',
    'JIRA_TOKEN',
    'JIRA_PROJECT',
    'JIRA_TASK_KEY',
    ...(variable('JIRA_DEPLOYMENT') === 'data_center' ? [] : ['JIRA_EMAIL']),
  ),
)('Jira: the text of a task issue', () => {
  it('answers the key with its project, and the security field present and null', async () => {
    const siteUrl = required('JIRA_SITE_URL').replace(/\/+$/, '');
    const dataCenter = variable('JIRA_DEPLOYMENT') === 'data_center';
    const row: JiraConnectionRow = {
      id: randomUUID(),
      organizationId: randomUUID(),
      deployment: dataCenter ? 'data_center' : 'cloud',
      siteUrl,
      apiUrl: null,
      email: dataCenter ? null : required('JIRA_EMAIL'),
      tokenEnc: encryptSecret(encryptionKey(SECRET_KEY), required('JIRA_TOKEN'), JIRA_TOKEN_AAD),
      problem: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    const found = jiraClientFor(row, {
      secretKey: SECRET_KEY,
      internalHosts: parseInternalHosts(new URL(siteUrl).host),
    });
    if ('problem' in found) throw new Error('the Jira client could not be built');
    const key = required('JIRA_TASK_KEY');
    const issue = await found.client.issueText(key);
    expect(issue.key, 'the answer names the key').toBe(key);
    expect(issue.project.id, "the answer names the project's id").not.toBe('');
    expect(issue.project.key, "the answer's project is the project").toBe(required('JIRA_PROJECT'));
    expect(issue.secured, 'the issue is not secured').toBe(false);
    const raw = answerOf('/rest/api/2/issue/') as { fields?: Record<string, unknown> };
    // Ruling K15: an unsecured issue answers with `security` present and null.
    expect(
      raw.fields !== undefined && 'security' in raw.fields,
      'the answer has the security field',
    ).toBe(true);
    expect(raw.fields?.['security'] ?? null, 'the security field is null').toBeNull();
    expectKeys('jira', shapeBody(`${SHAPES}/jira-shapes/issue.json`, false), raw);
    await version('jira', async () => {
      const response = await fetch(`${siteUrl}/rest/api/2/serverInfo`, {
        headers: {
          authorization: dataCenter
            ? `Bearer ${required('JIRA_TOKEN')}`
            : `Basic ${Buffer.from(`${required('JIRA_EMAIL')}:${required('JIRA_TOKEN')}`).toString('base64')}`,
        },
      });
      if (!response.ok) return null;
      const body = (await response.json()) as { version?: unknown };
      return typeof body.version === 'string' ? body.version : null;
    });
    report('jira', 'pass');
  });
});
