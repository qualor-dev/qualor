import { createHash, randomUUID } from 'node:crypto';
import { REDACTED, redactLongText } from '@qualor/shared';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  azurePatConnection,
  mappedAzureProject,
  patOf,
  seedAzurePullRequest,
} from '../../test/azure';
import {
  createFakeAzureDevOps,
  type FakeAzureDevOps,
  type FakeAzureProject,
} from '../../test/fake-azure-devops';
import { createFakeGitHub, type FakeGitHub, type FakePull } from '../../test/fake-github';
import { createFakeGitLab, type FakeGitLab, type FakeMergeRequest } from '../../test/fake-gitlab';
import { createFakeJira, type FakeJira } from '../../test/fake-jira';
import { githubConnection, mappedGitHubProject } from '../../test/github';
import { createIngestHarness, type IngestHarness } from '../../test/ingest';
import { connectJira, jiraTestConfig } from '../../test/jira';
import { mappedProject, PUBLIC_URL } from '../../test/scm';
import { jiraConnections } from '../db/schema';
import { JiraClient } from '../jira/client';
import type { JiraDeps } from '../jira/connection';
import type { MaskResult } from '../review/masker';
import { AzureDevOpsClient, type AzureWorkItem } from '../scm/azure/client';
import type { ScmDeps } from '../scm/connections';
import { TASK_READ_PERMISSIONS } from '../scm/github/client';
import { createScmRuntime } from '../scm/runtime';
import { parseInternalHosts } from '../scm/url';
import { readTaskSources } from './read-tasks';
import type { ReadTask, TaskSources, TaskSourcesDeps } from './types';

const HEAD = 'a'.repeat(40);
const BASE = 'b'.repeat(40);
const GITLAB_PROJECT = 801;
const OTHER_GITLAB_PROJECT = 802;
const API_REPO = 9_801;
const OLD_APP_REPO = 9_802;
/** The ticked Jira projects of the tests: `PROJ` and `OPS`; `SEC` is never ticked. */
const PROJ = { id: '10100', key: 'PROJ' };
const OPS = { id: '10200', key: 'OPS' };
/** The AWS documentation's example key: the redaction takes it out of a text. */
const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';
/** GitHub's answer when its schema lacks `closingIssuesReferences` (an older Enterprise Server). */
const UNDEFINED_FIELD = {
  message: "Field 'closingIssuesReferences' doesn't exist on type 'PullRequest'",
  extensions: { code: 'undefinedField' },
};

const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');

/** A task as the read returns it when its texts have nothing to mask or cut. */
const readTask = (
  source: ReadTask['source'],
  key: string,
  title: string,
  url: string,
  text: string,
): ReadTask => ({ source, key, title, url, text, cut: false, sha256: sha256(`${title}\n${text}`) });

/** The job's Masker as these tests have it: the real redaction, on this thread. */
const realMask = async (text: string): Promise<MaskResult> => ({
  kind: 'masked',
  ...redactLongText(text),
});

type ReadSources = Extract<TaskSources, { kind: 'read' }>;
const readOf = (result: TaskSources): ReadSources => {
  if (result.kind !== 'read') throw new Error(`the read failed: ${result.code}`);
  return result;
};

describe('readTaskSources (Task check, TC-3 Task 8)', () => {
  let h: IngestHarness;
  let gitlab: FakeGitLab;
  let github: FakeGitHub;
  let azure: FakeAzureDevOps;
  let jira: FakeJira;
  let boards: AzureDevOpsClient;
  let payments: FakeAzureProject;
  let security: FakeAzureProject;
  let repositoryId: string;
  let gitlabProject: string;
  let githubProject: string;
  let oldAppProject: string;
  let azureProject: string;
  let unmappedProject: string;

  const scmDeps = (timeoutMs = 2_000): ScmDeps => ({
    secretKey: h.ctx.config.secretKey,
    internalHosts: h.ctx.config.scmInternalHosts,
    azureTokenOrigin: null,
    azureTestOrigin: null,
    clientOptions: { timeoutMs },
    githubClientOptions: { timeoutMs },
    azureClientOptions: { timeoutMs },
  });
  const jiraDeps = (timeoutMs = 2_000): JiraDeps => ({
    secretKey: h.ctx.config.secretKey,
    internalHosts: h.ctx.config.jiraInternalHosts,
    clientOptions: { timeoutMs },
  });
  const read = (
    projectId: string,
    mergeRequestId: string,
    over: Partial<TaskSourcesDeps> = {},
    sourceBranch: string | null = 'feature/x',
  ) =>
    readTaskSources(
      {
        db: h.ctx.db,
        scm: scmDeps(),
        scmRuntime: createScmRuntime(),
        jira: jiraDeps(),
        allowedJiraProjects: [],
        mask: realMask,
        ...over,
      },
      { organizationId: h.organizationId, projectId, mergeRequestId, sourceBranch },
    );

  const gitlabMergeRequest = (
    iid: number,
    mr: Pick<FakeMergeRequest, 'title' | 'description' | 'closesIssues'>,
  ) =>
    gitlab.addMergeRequest(GITLAB_PROJECT, {
      iid,
      state: 'opened',
      sourceBranch: 'feature/x',
      targetBranch: 'main',
      headSha: HEAD,
      baseSha: BASE,
      startSha: BASE,
      diffs: [],
      ...mr,
    });
  const gitlabIssue = (iid: number) => `${gitlab.url}/acme/payments/-/issues/${iid}`;
  const githubPull = (
    repoId: number,
    number: number,
    pull: Pick<FakePull, 'title' | 'body' | 'closingIssues'>,
  ) =>
    github.addPull(repoId, {
      number,
      state: 'open',
      headSha: HEAD,
      baseSha: BASE,
      files: [],
      ...pull,
    });
  const githubIssue = (n: number) => `${github.url.replace(/\/api\/v3$/, '')}/acme/api/issues/${n}`;
  const workItem = (
    project: FakeAzureProject,
    type: string,
    fields: Record<string, string>,
  ): Promise<AzureWorkItem> =>
    boards.createWorkItem(
      project.id,
      type,
      Object.entries(fields).map(([name, value]) => ({
        op: 'add' as const,
        path: `/fields/${name}`,
        value,
      })),
    );
  const browse = (key: string) => `${jira.url}/browse/${key}`;
  /** The issues Qualor asked the fake Jira for since its requests were cleared, sorted. */
  const issueReads = () =>
    jira.requests
      .filter((r) => r.method === 'GET' && r.path.startsWith('/rest/api/2/issue/'))
      .map((r) => r.path)
      .sort();

  beforeAll(async () => {
    gitlab = await createFakeGitLab();
    github = await createFakeGitHub();
    azure = await createFakeAzureDevOps({
      deployment: 'server',
      repositories: [{ name: 'api', projectName: 'Payments' }],
    });
    jira = await createFakeJira({ deployment: 'data_center' });
    h = await createIngestHarness({
      config: {
        publicUrl: PUBLIC_URL,
        scmInternalHosts: parseInternalHosts(
          [gitlab.url, github.url, azure.url].map((url) => new URL(url).host).join(','),
        ),
        ...jiraTestConfig(jira),
      },
    });

    gitlab.addProject({ id: GITLAB_PROJECT, path: 'acme/payments' });
    gitlab.addProject({ id: OTHER_GITLAB_PROJECT, path: 'acme/other' });
    gitlabProject = (await mappedProject(h, gitlab, 'tasks/gitlab', GITLAB_PROJECT)).id;

    github.addRepository({ id: API_REPO, owner: 'acme', name: 'api', installationId: 801 });
    // An App installed before the guide asked for Issues: read.
    github.addRepository({
      id: OLD_APP_REPO,
      owner: 'acme',
      name: 'old-app',
      installationId: 802,
      permissions: { checks: 'write', contents: 'write', metadata: 'read', pull_requests: 'write' },
    });
    const githubConnectionId = await githubConnection(h, github);
    githubProject = (
      await mappedGitHubProject(h, github, 'tasks/github', 'acme/api', {
        connectionId: githubConnectionId,
      })
    ).id;
    oldAppProject = (
      await mappedGitHubProject(h, github, 'tasks/old-app', 'acme/old-app', {
        connectionId: githubConnectionId,
      })
    ).id;

    repositoryId = azure.repositories[0]!.id;
    payments = azure.addProject({ name: 'Payments', process: 'agile' });
    security = azure.addProject({ name: 'Security', process: 'agile' });
    boards = new AzureDevOpsClient(
      { baseUrl: azure.url, credential: patOf(azure), allowInternalHosts: true },
      { timeoutMs: 2_000 },
    );
    const azureConnectionId = await azurePatConnection(h, azure);
    azureProject = (await mappedAzureProject(h, azureConnectionId, 'tasks/azure', repositoryId)).id;
    unmappedProject = (await h.project('tasks/unmapped')).id;

    jira.addProject({ id: PROJ.id, key: PROJ.key, name: 'Payments' });
    jira.addProject({ id: OPS.id, key: OPS.key, name: 'Operations' });
    jira.addProject({ id: '10300', key: 'SEC', name: 'Security' });
    const writer = new JiraClient({
      deployment: 'data_center',
      apiBase: jira.url,
      auth: { kind: 'bearer', token: jira.token },
      allowInternalHosts: true,
    });
    // Made in this order, they are PROJ-1 … PROJ-5 and OPS-1.
    for (const [projectId, summary, description] of [
      [PROJ.id, 'Export as CSV', 'The report can be downloaded as CSV.'],
      [PROJ.id, 'Daily limit', 'Refunds above 500 EUR are refused.'],
      [PROJ.id, 'Weekly limit', 'At most 2 000 EUR a week.'],
      [PROJ.id, 'Monthly limit', 'At most 5 000 EUR a month.'],
      [PROJ.id, 'Security review', 'Internal findings of the review.'],
      [OPS.id, 'Rotate the logs', 'Logs are kept for 30 days.'],
    ] as const) {
      await writer.createIssue({
        project: { id: projectId },
        issuetype: { id: '10001' },
        summary,
        description,
      });
    }
    await connectJira(h, jira);
  });
  afterAll(async () => {
    await h.close();
    await gitlab.close();
    await github.close();
    await azure.close();
    await jira.close();
  });

  it("GitHub: reads the closing issue of the pull request's own repository and names one of another repository without its title", async () => {
    githubPull(API_REPO, 1, {
      title: 'Refund limits',
      body: 'Closes #12, #13 and #14.',
      closingIssues: [
        {
          number: 31,
          title: 'Docs team plans',
          body: 'Only for the docs team.',
          repository: { id: 9_899, nameWithOwner: 'acme/docs' },
        },
        { number: 12, title: 'Daily limit', body: 'Refunds above 500 EUR are refused.' },
        { number: 13, title: 'Weekly limit', body: '' },
        { number: 14, title: 'Audit log', body: 'Each refund is logged.' },
      ],
    });
    const result = await read(githubProject, '1');
    expect(result).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Refund limits', description: 'Closes #12, #13 and #14.', cut: false },
      // The other repository's issue comes first and takes none of the three places.
      tasks: [
        readTask(
          'github',
          '#12',
          'Daily limit',
          githubIssue(12),
          'Refunds above 500 EUR are refused.',
        ),
        readTask('github', '#13', 'Weekly limit', githubIssue(13), ''),
        readTask('github', '#14', 'Audit log', githubIssue(14), 'Each refund is logged.'),
      ],
      notRead: [{ source: 'github', key: 'acme/docs#31', reason: 'outside_repository' }],
      problems: [],
    });
    expect(JSON.stringify(result)).not.toContain('Docs team');
  });

  it("GitHub: an App without Issues gives no_permission and keeps the pull request's text", async () => {
    githubPull(OLD_APP_REPO, 1, {
      title: 'Refund limits',
      body: 'Closes #3.',
      closingIssues: [{ number: 3, title: 'Daily limit', body: 'Refunds above 500 EUR.' }],
    });
    github.clearRequests();
    expect(await read(oldAppProject, '1')).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Refund limits', description: 'Closes #3.', cut: false },
      tasks: [],
      notRead: [],
      problems: [{ source: 'github', reason: 'no_permission' }],
    });
    // GitHub refuses the task token (the installation lacks Issues); the decoration's token, which
    // never asks for Issues, still works and reads the pull request. Nothing asks for its issues.
    const asked = github.requests
      .filter((r) => r.path.endsWith('/access_tokens'))
      .map((r) => (JSON.parse(r.body) as { permissions: Record<string, string> }).permissions);
    expect(asked).toHaveLength(2);
    expect(asked[0]).toEqual(TASK_READ_PERMISSIONS);
    expect(asked[1]).not.toHaveProperty('issues');
    expect(github.requests.some((r) => r.path === '/api/graphql')).toBe(false);
  });

  it('GitHub: a closing issue the token cannot see is left out and the own issue is read', async () => {
    githubPull(API_REPO, 3, {
      title: 'Refund limits',
      body: 'Closes #12 and acme/private#41.',
      closingIssues: [
        {
          number: 41,
          title: 'Private plans',
          body: 'Only for the private repository.',
          repository: { id: 9_898, nameWithOwner: 'acme/private' },
          hidden: true,
        },
        { number: 12, title: 'Daily limit', body: 'Refunds above 500 EUR are refused.' },
      ],
    });
    expect(await read(githubProject, '3')).toEqual({
      kind: 'read',
      mergeRequest: {
        title: 'Refund limits',
        description: 'Closes #12 and acme/private#41.',
        cut: false,
      },
      tasks: [
        readTask(
          'github',
          '#12',
          'Daily limit',
          githubIssue(12),
          'Refunds above 500 EUR are refused.',
        ),
      ],
      notRead: [],
      problems: [],
    });
  });

  it("GitLab: keeps an issue of the merge request's project, names a confidential one and one of another project", async () => {
    gitlabMergeRequest(1, {
      title: 'Refund limits',
      description: 'Closes #1, #4 and #5.',
      closesIssues: [
        {
          kind: 'gitlab',
          iid: 2,
          projectId: GITLAB_PROJECT,
          title: 'Incident report',
          description: 'Who was affected.',
          confidential: true,
        },
        {
          kind: 'gitlab',
          iid: 3,
          projectId: OTHER_GITLAB_PROJECT,
          title: 'Other team plans',
          description: 'Theirs only.',
        },
        {
          kind: 'gitlab',
          iid: 1,
          projectId: GITLAB_PROJECT,
          title: 'Daily limit',
          description: 'Refunds above 500 EUR are refused.',
        },
        {
          kind: 'gitlab',
          iid: 4,
          projectId: GITLAB_PROJECT,
          title: 'Weekly limit',
          description: null,
        },
        {
          kind: 'gitlab',
          iid: 5,
          projectId: GITLAB_PROJECT,
          title: 'Audit log',
          description: 'Each refund is logged.',
        },
      ],
    });
    const result = await read(gitlabProject, '1');
    expect(result).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Refund limits', description: 'Closes #1, #4 and #5.', cut: false },
      tasks: [
        readTask(
          'gitlab',
          '#1',
          'Daily limit',
          gitlabIssue(1),
          'Refunds above 500 EUR are refused.',
        ),
        readTask('gitlab', '#4', 'Weekly limit', gitlabIssue(4), ''),
        readTask('gitlab', '#5', 'Audit log', gitlabIssue(5), 'Each refund is logged.'),
      ],
      notRead: [
        { source: 'gitlab', key: '#2', reason: 'confidential' },
        { source: 'gitlab', key: 'acme/other#3', reason: 'outside_repository' },
      ],
      problems: [],
    });
    for (const hidden of ['Incident report', 'Who was affected', 'Other team plans', 'Theirs']) {
      expect(JSON.stringify(result)).not.toContain(hidden);
    }
  });

  it('GitLab with an external tracker: the key is read through Jira when ticked, once even when the description names it', async () => {
    gitlabMergeRequest(2, {
      title: 'Export',
      description: 'Closes PROJ-1.',
      closesIssues: [
        { kind: 'external', key: 'PROJ-1', title: 'PROJ-1 as the tracker names it' },
        { kind: 'external', key: 'SEC-9', title: 'Security backlog item' },
      ],
    });
    jira.clearRequests();
    const result = await read(gitlabProject, '2', { allowedJiraProjects: [PROJ] });
    expect(result).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Export', description: 'Closes PROJ-1.', cut: false },
      tasks: [
        readTask(
          'jira',
          'PROJ-1',
          'Export as CSV',
          browse('PROJ-1'),
          'The report can be downloaded as CSV.',
        ),
      ],
      notRead: [{ source: 'jira', key: 'SEC-9', reason: 'jira_not_allowed' }],
      problems: [],
    });
    expect(issueReads()).toEqual(['/rest/api/2/issue/PROJ-1']);
    expect(JSON.stringify(result)).not.toContain('Security backlog');
  });

  it("GitLab's external keys are named jira_not_allowed when no Jira project is ticked, and no text is searched", async () => {
    gitlabMergeRequest(11, {
      title: 'PROJ-2 limits',
      description: 'See PROJ-3.',
      closesIssues: [{ kind: 'external', key: 'PROJ-1', title: 'Export as CSV' }],
    });
    jira.clearRequests();
    expect(await read(gitlabProject, '11', { allowedJiraProjects: [] }, 'feature/PROJ-4')).toEqual({
      kind: 'read',
      mergeRequest: { title: 'PROJ-2 limits', description: 'See PROJ-3.', cut: false },
      tasks: [],
      notRead: [{ source: 'jira', key: 'PROJ-1', reason: 'jira_not_allowed' }],
      problems: [],
    });
    expect(jira.requests).toEqual([]);
  });

  it('Azure: reads a linked Bug with its description and repro steps as text and names a work item of another project', async () => {
    const bug = await workItem(payments, 'Bug', {
      'System.Title': 'Login fails',
      'System.Description': '<p>Users cannot <b>log in</b></p>',
      'Microsoft.VSTS.TCM.ReproSteps': '<ol><li>Open the page</li><li>Sign in</li></ol>',
    });
    const foreign = await workItem(security, 'Task', {
      'System.Title': 'Pen test findings',
      'System.Description': '<p>Internal only</p>',
    });
    seedAzurePullRequest(azure, repositoryId, {
      pullRequest: {
        id: 1,
        title: 'Fix the login',
        description: 'Fixes the login.',
        workItemIds: [foreign.id, bug.id],
      },
    });
    const result = await read(azureProject, '1');
    expect(result).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Fix the login', description: 'Fixes the login.', cut: false },
      tasks: [
        readTask(
          'azure',
          `#${bug.id}`,
          'Login fails',
          `${azure.url}/Payments/_workitems/edit/${bug.id}`,
          'Users cannot log in\n\nRepro steps:\n- Open the page\n- Sign in',
        ),
      ],
      notRead: [{ source: 'azure', key: `#${foreign.id}`, reason: 'outside_repository' }],
      problems: [],
    });
    expect(JSON.stringify(result)).not.toContain('Pen test');
  });

  it('Azure: a work item with script and iframe markup gives plain text', async () => {
    const hostile = await workItem(payments, 'Task', {
      'System.Title': 'Export the report',
      'System.Description':
        '<p>Export the report</p><script>alert("stolen")</script>' +
        '<iframe src="https://evil.example/"></iframe><p>As <i>CSV</i></p>',
    });
    seedAzurePullRequest(azure, repositoryId, {
      pullRequest: { id: 2, title: 'Export', workItemIds: [hostile.id] },
    });
    const [task] = readOf(await read(azureProject, '2')).tasks;
    expect(task?.text).toBe('Export the report\nAs CSV');
    expect(task?.text).not.toMatch(/[<>]|script|iframe|alert|evil/);
  });

  it('Azure: a description over the HTML input cap, mostly markup, gives a short text marked cut', async () => {
    const markup = await workItem(payments, 'Task', {
      'System.Title': 'Export the report',
      // 280 024 characters: the converter reads the first 262 144, so "As CSV" is lost.
      'System.Description': `<p>Export the report</p>${'<br>'.repeat(70_000)}<p>As CSV</p>`,
    });
    seedAzurePullRequest(azure, repositoryId, {
      pullRequest: { id: 4, title: 'Export', workItemIds: [markup.id] },
    });
    const [task] = readOf(await read(azureProject, '4')).tasks;
    expect(task).toMatchObject({ text: 'Export the report', cut: true });
  });

  it('Jira: keys from the branch name, the title and the description in that order, ticked projects only, the fourth named over_limit', async () => {
    gitlabMergeRequest(3, {
      title: 'OPS-1: rotate, with PROJ-2',
      description:
        'Also PROJ-3, then PROJ-2 again; not SEC-1, UTF-8 or CVE-2026-1234. Last PROJ-4.',
    });
    jira.clearRequests();
    const result = await read(
      gitlabProject,
      '3',
      { allowedJiraProjects: [PROJ, OPS] },
      'feature/proj-2-export',
    );
    expect(readOf(result).tasks).toEqual([
      readTask(
        'jira',
        'PROJ-2',
        'Daily limit',
        browse('PROJ-2'),
        'Refunds above 500 EUR are refused.',
      ),
      readTask('jira', 'OPS-1', 'Rotate the logs', browse('OPS-1'), 'Logs are kept for 30 days.'),
      readTask('jira', 'PROJ-3', 'Weekly limit', browse('PROJ-3'), 'At most 2 000 EUR a week.'),
    ]);
    expect(readOf(result).notRead).toEqual([
      { source: 'jira', key: 'PROJ-4', reason: 'over_limit' },
    ]);
    expect(readOf(result).problems).toEqual([]);
    // The fourth key is never asked for, and SEC-1 (not ticked) is no candidate at all.
    expect(issueReads()).toEqual([
      '/rest/api/2/issue/OPS-1',
      '/rest/api/2/issue/PROJ-2',
      '/rest/api/2/issue/PROJ-3',
    ]);
  });

  it('Jira: of more than 20 keys the first 20 count: 3 are read, 17 named over_limit, the rest left out', async () => {
    const keys = Array.from({ length: 25 }, (_, i) => `PROJ-${i + 1}`);
    gitlabMergeRequest(13, { title: 'Many keys', description: keys.join(' ') });
    jira.clearRequests();
    const result = readOf(await read(gitlabProject, '13', { allowedJiraProjects: [PROJ] }));
    expect(result.tasks.map((task) => task.key)).toEqual(['PROJ-1', 'PROJ-2', 'PROJ-3']);
    expect(result.notRead).toEqual(
      keys.slice(3, 20).map((key) => ({ source: 'jira', key, reason: 'over_limit' })),
    );
    expect(issueReads()).toEqual([
      '/rest/api/2/issue/PROJ-1',
      '/rest/api/2/issue/PROJ-2',
      '/rest/api/2/issue/PROJ-3',
    ]);
  });

  it("GitLab: another tracker's over-long key is named cut to 255 characters", async () => {
    const key = `#${'1'.repeat(299)}`;
    gitlabMergeRequest(14, {
      title: 'Redmine',
      description: '',
      closesIssues: [{ kind: 'external', key, title: 'A Redmine issue' }],
    });
    expect(
      readOf(await read(gitlabProject, '14', { allowedJiraProjects: [PROJ] })).notRead,
    ).toEqual([{ source: 'jira', key: key.slice(0, 255), reason: 'jira_not_allowed' }]);
  });

  it('Jira: a key whose issue moved to an unticked project is named and its title is not returned', async () => {
    jira.moveIssue('PROJ-5', 'SEC-1');
    gitlabMergeRequest(4, { title: 'Tighten the checks', description: '' });
    const result = await read(
      gitlabProject,
      '4',
      { allowedJiraProjects: [PROJ] },
      'feature/PROJ-5-checks',
    );
    expect(result).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Tighten the checks', description: '', cut: false },
      tasks: [],
      notRead: [{ source: 'jira', key: 'PROJ-5', reason: 'jira_not_allowed' }],
      problems: [],
    });
    expect(JSON.stringify(result)).not.toContain('Security review');
    expect(JSON.stringify(result)).not.toContain('Internal findings');
  });

  it('Jira: a ticked project, a key in the branch and no Jira connection give the problem no_jira_connection', async () => {
    gitlabMergeRequest(5, { title: 'Export', description: '' });
    gitlabMergeRequest(9, {
      title: 'Export',
      description: '',
      closesIssues: [{ kind: 'external', key: 'PROJ-1', title: 'Export as CSV' }],
    });
    await h.ctx.db
      .delete(jiraConnections)
      .where(eq(jiraConnections.organizationId, h.organizationId));
    jira.clearRequests();
    try {
      expect(
        await read(gitlabProject, '5', { allowedJiraProjects: [PROJ] }, 'feature/PROJ-1-export'),
      ).toEqual({
        kind: 'read',
        mergeRequest: { title: 'Export', description: '', cut: false },
        tasks: [],
        notRead: [],
        problems: [{ source: 'jira', reason: 'no_jira_connection' }],
      });
      // GitLab's external key is then named, for the same reason.
      expect(await read(gitlabProject, '9', { allowedJiraProjects: [PROJ] })).toEqual({
        kind: 'read',
        mergeRequest: { title: 'Export', description: '', cut: false },
        tasks: [],
        notRead: [{ source: 'jira', key: 'PROJ-1', reason: 'no_jira_connection' }],
        problems: [{ source: 'jira', reason: 'no_jira_connection' }],
      });
      expect(jira.requests).toEqual([]);
    } finally {
      await connectJira(h, jira);
    }
  });

  it('Jira: a key Jira refuses, does not answer in time, fails on or does not know is named no_permission, timeout, unavailable or not_found', async () => {
    gitlabMergeRequest(8, { title: 'Three keys', description: 'PROJ-90, PROJ-91 and PROJ-92' });
    const over = { allowedJiraProjects: [PROJ], jira: jiraDeps(1_000) };
    jira.inject('GET', /\/issue\/PROJ-90$/, { status: 403 });
    jira.inject('GET', /\/issue\/PROJ-91$/, { hang: true });
    jira.inject('GET', /\/issue\/PROJ-92$/, { status: 500 });
    expect(readOf(await read(gitlabProject, '8', over)).notRead).toEqual([
      { source: 'jira', key: 'PROJ-90', reason: 'no_permission' },
      { source: 'jira', key: 'PROJ-91', reason: 'timeout' },
      { source: 'jira', key: 'PROJ-92', reason: 'unavailable' },
    ]);
    // Jira has no such issues.
    expect(readOf(await read(gitlabProject, '8', over)).notRead).toEqual([
      { source: 'jira', key: 'PROJ-90', reason: 'not_found' },
      { source: 'jira', key: 'PROJ-91', reason: 'not_found' },
      { source: 'jira', key: 'PROJ-92', reason: 'not_found' },
    ]);
  });

  it("a failed linked-task call is that source's problem, and the merge request's text is kept", async () => {
    gitlabMergeRequest(10, {
      title: 'Refund limits',
      description: 'Closes #1.',
      closesIssues: [
        {
          kind: 'gitlab',
          iid: 1,
          projectId: GITLAB_PROJECT,
          title: 'Daily limit',
          description: '',
        },
      ],
    });
    gitlab.inject('GET', /\/merge_requests\/10\/closes_issues$/, { status: 403 });
    expect(await read(gitlabProject, '10')).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Refund limits', description: 'Closes #1.', cut: false },
      tasks: [],
      notRead: [],
      problems: [{ source: 'gitlab', reason: 'no_permission' }],
    });
    gitlab.inject('GET', /\/merge_requests\/10\/closes_issues$/, { status: 200, hang: true });
    expect(readOf(await read(gitlabProject, '10', { scm: scmDeps(1_000) })).problems).toEqual([
      { source: 'gitlab', reason: 'timeout' },
    ]);

    githubPull(API_REPO, 2, {
      title: 'Refund limits',
      body: 'Closes #12.',
      closingIssues: [{ number: 12, title: 'Daily limit', body: '' }],
    });
    github.inject('POST', /^\/api\/graphql$/, { status: 200, body: { errors: [UNDEFINED_FIELD] } });
    expect(readOf(await read(githubProject, '2')).problems).toEqual([
      { source: 'github', reason: 'unsupported' },
    ]);
    github.inject('POST', /^\/api\/graphql$/, {
      status: 200,
      body: { errors: [{ type: 'FORBIDDEN', message: 'Resource not accessible by integration' }] },
    });
    expect(readOf(await read(githubProject, '2')).problems).toEqual([
      { source: 'github', reason: 'no_permission' },
    ]);

    seedAzurePullRequest(azure, repositoryId, {
      pullRequest: { id: 3, title: 'Fix', description: 'Fixes it.', workItemIds: [1] },
    });
    azure.inject('GET', /\/pullrequests\/3\/workitems$/, { status: 500 });
    expect(await read(azureProject, '3')).toEqual({
      kind: 'read',
      mergeRequest: { title: 'Fix', description: 'Fixes it.', cut: false },
      tasks: [],
      notRead: [],
      problems: [{ source: 'azure', reason: 'unavailable' }],
    });
  });

  it('a secret in a task body is masked before it is hashed', async () => {
    const body = `The old key ${AWS_KEY} must go.`;
    const description = `Rotates ${AWS_KEY}.`;
    gitlabMergeRequest(6, {
      title: 'Rotate the key',
      description,
      closesIssues: [
        {
          kind: 'gitlab',
          iid: 6,
          projectId: GITLAB_PROJECT,
          title: 'Rotate the key',
          description: body,
        },
      ],
    });
    const masked = redactLongText(body).text;
    expect(masked).toContain(REDACTED);
    const result = await read(gitlabProject, '6');
    expect(result).toEqual({
      kind: 'read',
      mergeRequest: {
        title: 'Rotate the key',
        description: redactLongText(description).text,
        cut: false,
      },
      tasks: [readTask('gitlab', '#6', 'Rotate the key', gitlabIssue(6), masked)],
      notRead: [],
      problems: [],
    });
    expect(JSON.stringify(result)).not.toContain(AWS_KEY);
    // The hash is of the masked text, never of the text that holds the key.
    expect(readOf(result).tasks[0]?.sha256).not.toBe(sha256(`Rotate the key\n${body}`));
  });

  it('a masking timeout fails the read with masking_failed', async () => {
    gitlabMergeRequest(12, {
      title: 'Refund limits',
      description: 'Closes #1.',
      closesIssues: [
        {
          kind: 'gitlab',
          iid: 1,
          projectId: GITLAB_PROJECT,
          title: 'Daily limit',
          description: 'Refunds above 500 EUR are refused.',
        },
      ],
    });
    // The masker gives up on one text, the task's body: no text of the read is returned.
    for (const kind of ['timeout', 'budget'] as const) {
      const mask = async (text: string): Promise<MaskResult> =>
        text.includes('Refunds above') ? { kind } : realMask(text);
      expect(await read(gitlabProject, '12', { mask }), kind).toEqual({
        kind: 'failed',
        code: 'masking_failed',
      });
    }
  });

  it('a Jira issue with a security level is named restricted and not read', async () => {
    jira.setSecurity('PROJ-2', { id: '10500', name: 'Staff only' });
    try {
      gitlabMergeRequest(20, { title: 'Daily limit', description: '' });
      const result = await read(
        gitlabProject,
        '20',
        { allowedJiraProjects: [PROJ] },
        'feature/PROJ-2-limit',
      );
      expect(result).toEqual({
        kind: 'read',
        mergeRequest: { title: 'Daily limit', description: '', cut: false },
        tasks: [],
        notRead: [{ source: 'jira', key: 'PROJ-2', reason: 'restricted' }],
        problems: [],
      });
      expect(JSON.stringify(result)).not.toContain('Refunds above');
      // The project rule comes first: a secured issue moved to an unticked project is jira_not_allowed.
      jira.moveIssue('PROJ-2', 'SEC-9');
      gitlabMergeRequest(31, { title: 'Daily limit', description: '' });
      expect(
        readOf(
          await read(gitlabProject, '31', { allowedJiraProjects: [PROJ] }, 'feature/PROJ-2-limit'),
        ).notRead,
      ).toEqual([{ source: 'jira', key: 'PROJ-2', reason: 'jira_not_allowed' }]);
    } finally {
      if (jira.issue('SEC-9')) jira.moveIssue('SEC-9', 'PROJ-2');
      jira.setSecurity('PROJ-2', null);
    }
  });

  it('a Jira answer that leaves out the security field is named restricted and not read', async () => {
    jira.setSecurity('PROJ-3', 'absent');
    try {
      gitlabMergeRequest(32, { title: 'Weekly limit', description: '' });
      const result = await read(
        gitlabProject,
        '32',
        { allowedJiraProjects: [PROJ] },
        'feature/PROJ-3-limit',
      );
      expect(readOf(result)).toMatchObject({
        tasks: [],
        notRead: [{ source: 'jira', key: 'PROJ-3', reason: 'restricted' }],
      });
      expect(JSON.stringify(result)).not.toContain('At most 2 000');
    } finally {
      jira.setSecurity('PROJ-3', null);
    }
  });

  describe('GitLab: who may read an issue of the project (Task check, TC-4 Task 0)', () => {
    const dailyLimit = {
      kind: 'gitlab' as const,
      iid: 1,
      projectId: GITLAB_PROJECT,
      title: 'Daily limit',
      description: 'Refunds above 500 EUR are refused.',
    };
    /** Reads merge request `iid` closing the issue, with the project's access set as given. */
    const readWithAccess = async (
      iid: number,
      access: Parameters<FakeGitLab['setProjectAccess']>[1],
      issue: typeof dailyLimit & { confidential?: boolean } = dailyLimit,
    ) => {
      gitlabMergeRequest(iid, { title: 'Refund limits', description: '', closesIssues: [issue] });
      gitlab.setProjectAccess(GITLAB_PROJECT, access);
      try {
        return await read(gitlabProject, String(iid));
      } finally {
        gitlab.setProjectAccess(GITLAB_PROJECT, {
          visibility: 'private',
          issuesAccessLevel: 'enabled',
          mergeRequestsAccessLevel: 'enabled',
        });
      }
    };

    it('a GitLab issue is named restricted when its project shows issues to fewer people than merge requests', async () => {
      const result = await readWithAccess(21, {
        visibility: 'internal',
        issuesAccessLevel: 'private',
        mergeRequestsAccessLevel: 'enabled',
      });
      expect(readOf(result)).toMatchObject({
        tasks: [],
        notRead: [{ source: 'gitlab', key: '#1', reason: 'restricted' }],
        problems: [],
      });
      expect(JSON.stringify(result)).not.toContain('Daily limit');
      // A confidential issue stays confidential.
      const confidential = await readWithAccess(
        22,
        {
          visibility: 'internal',
          issuesAccessLevel: 'private',
          mergeRequestsAccessLevel: 'enabled',
        },
        { ...dailyLimit, confidential: true },
      );
      expect(readOf(confidential).notRead).toEqual([
        { source: 'gitlab', key: '#1', reason: 'confidential' },
      ]);
      // Disabled issues are narrower than merge requests too.
      const disabled = await readWithAccess(23, {
        visibility: 'public',
        issuesAccessLevel: 'disabled',
        mergeRequestsAccessLevel: 'enabled',
      });
      expect(readOf(disabled).notRead).toEqual([
        { source: 'gitlab', key: '#1', reason: 'restricted' },
      ]);
    });

    it('the members-only issues of a private GitLab project are read', async () => {
      const result = readOf(
        await readWithAccess(24, {
          visibility: 'private',
          issuesAccessLevel: 'private',
          mergeRequestsAccessLevel: 'enabled',
        }),
      );
      expect(result.tasks.map((task) => task.key)).toEqual(['#1']);
      expect(result.notRead).toEqual([]);
    });

    it('a GitLab project that leaves out its access levels has its issues named restricted', async () => {
      const result = readOf(
        await readWithAccess(25, { issuesAccessLevel: null, mergeRequestsAccessLevel: null }),
      );
      expect(result.tasks).toEqual([]);
      expect(result.notRead).toEqual([{ source: 'gitlab', key: '#1', reason: 'restricted' }]);
    });

    it("a failed read of the project is the source's problem and the issues are named restricted", async () => {
      gitlabMergeRequest(26, {
        title: 'Refund limits',
        description: '',
        closesIssues: [dailyLimit],
      });
      gitlab.inject('GET', /^\/projects\/[^/]+$/, { status: 500 });
      expect(readOf(await read(gitlabProject, '26'))).toMatchObject({
        tasks: [],
        notRead: [{ source: 'gitlab', key: '#1', reason: 'restricted' }],
        problems: [{ source: 'gitlab', reason: 'unavailable' }],
      });
    });

    it('the GitLab project is not read when no issue of its own is linked', async () => {
      gitlabMergeRequest(27, {
        title: 'Refund limits',
        description: '',
        closesIssues: [
          { ...dailyLimit, confidential: true },
          { ...dailyLimit, iid: 3, projectId: OTHER_GITLAB_PROJECT },
          { kind: 'external', key: 'PROJ-1', title: 'Export as CSV' },
        ],
      });
      gitlab.clearRequests();
      await read(gitlabProject, '27');
      expect(gitlab.requests.map((request) => request.path)).not.toContain(
        `/projects/${GITLAB_PROJECT}`,
      );
      gitlabMergeRequest(28, {
        title: 'Refund limits',
        description: '',
        closesIssues: [dailyLimit],
      });
      gitlab.clearRequests();
      await read(gitlabProject, '28');
      expect(
        gitlab.requests.filter((request) => /\/projects\/[^/]+$/.test(request.path)),
      ).toHaveLength(1);
    });
  });

  it('a merge request title that cannot be masked fails the read as masking_failed', async () => {
    gitlabMergeRequest(29, { title: 'Title the masker gives up on', description: 'Fine.' });
    const mask = async (text: string): Promise<MaskResult> =>
      text.includes('gives up') ? { kind: 'timeout' } : realMask(text);
    expect(await read(gitlabProject, '29', { mask })).toEqual({
      kind: 'failed',
      code: 'masking_failed',
    });
  });

  it('a work item whose project name differs only in case is read', async () => {
    const shouting = azure.addProject({ name: 'PAYMENTS', process: 'agile' });
    const item = await workItem(shouting, 'Task', { 'System.Title': 'Case does not matter' });
    seedAzurePullRequest(azure, repositoryId, {
      pullRequest: { id: 20, title: 'Fix', description: '', workItemIds: [item.id] },
    });
    const result = readOf(await read(azureProject, '20'));
    expect(result.tasks.map((task) => task.title)).toEqual(['Case does not matter']);
    expect(result.notRead).toEqual([]);
  });

  it('an aborted signal reaches the SCM client, and no request is sent', async () => {
    seedAzurePullRequest(azure, repositoryId, {
      pullRequest: { id: 21, title: 'Fix', description: '', workItemIds: [] },
    });
    githubPull(API_REPO, 21, { title: 'Refund limits', body: '' });
    gitlabMergeRequest(30, { title: 'Refund limits', description: '' });
    const aborted = AbortSignal.abort();
    for (const [projectId, id, fake] of [
      [gitlabProject, '30', gitlab],
      [githubProject, '21', github],
      [azureProject, '21', azure],
    ] as const) {
      fake.clearRequests();
      const outcome = await read(projectId, id, { signal: aborted }).catch((err: unknown) => err);
      // The client's abort is a failed merge request read, never a thrown error or a task.
      expect(outcome, projectId).toEqual({ kind: 'failed', code: 'merge_request_unreadable' });
      expect(
        fake.requests.map((request) => request.path),
        projectId,
      ).toEqual([]);
      // The same read without the signal reaches the fake.
      expect(readOf(await read(projectId, id)).kind, projectId).toBe('read');
      expect(fake.requests.length, projectId).toBeGreaterThan(0);
    }
  });

  it('a merge request the SCM cannot find fails the read with merge_request_unreadable', async () => {
    for (const projectId of [gitlabProject, githubProject, azureProject]) {
      expect(await read(projectId, '99'), projectId).toEqual({
        kind: 'failed',
        code: 'merge_request_unreadable',
      });
      // A branch name that is no merge request's id.
      expect(await read(projectId, 'feature/x'), projectId).toEqual({
        kind: 'failed',
        code: 'merge_request_unreadable',
      });
    }
  });

  it('a project without an SCM connection, or of another organisation, fails the read with no_connection', async () => {
    expect(await read(unmappedProject, '1')).toEqual({ kind: 'failed', code: 'no_connection' });
    const elsewhere = await readTaskSources(
      {
        db: h.ctx.db,
        scm: scmDeps(),
        scmRuntime: createScmRuntime(),
        jira: jiraDeps(),
        allowedJiraProjects: [],
        mask: realMask,
      },
      {
        organizationId: randomUUID(),
        projectId: gitlabProject,
        mergeRequestId: '1',
        sourceBranch: null,
      },
    );
    expect(elsewhere).toEqual({ kind: 'failed', code: 'no_connection' });
  });

  it('titles and bodies are cut at 255 and 12 000 characters and marked cut', async () => {
    const title = 'Long title '.repeat(30);
    const description = 'Description words. '.repeat(1_000);
    const issueTitle = 'Long issue title '.repeat(20);
    const body = 'word '.repeat(2_600);
    gitlabMergeRequest(7, {
      title,
      description,
      closesIssues: [
        { kind: 'gitlab', iid: 7, projectId: GITLAB_PROJECT, title: issueTitle, description: body },
        {
          kind: 'gitlab',
          iid: 8,
          projectId: GITLAB_PROJECT,
          title: issueTitle,
          description: 'Short body.',
        },
        {
          kind: 'gitlab',
          iid: 9,
          projectId: GITLAB_PROJECT,
          title: 'Short',
          description: 'Short.',
        },
      ],
    });
    expect(await read(gitlabProject, '7')).toEqual({
      kind: 'read',
      mergeRequest: {
        title: title.slice(0, 255),
        description: description.slice(0, 12_000),
        cut: true,
      },
      tasks: [
        {
          ...readTask(
            'gitlab',
            '#7',
            issueTitle.slice(0, 255),
            gitlabIssue(7),
            body.slice(0, 12_000),
          ),
          cut: true,
        },
        {
          ...readTask('gitlab', '#8', issueTitle.slice(0, 255), gitlabIssue(8), 'Short body.'),
          cut: true,
        },
        readTask('gitlab', '#9', 'Short', gitlabIssue(9), 'Short.'),
      ],
      notRead: [],
      problems: [],
    });
  });

  it('a secret that starts just before the body cap is masked whole, and the body is marked cut', async () => {
    // The key starts at 11 995: a cut at 12 000 before masking would leave "AKIAI" unmasked.
    const body = `${'word '.repeat(2_399)}${AWS_KEY} must go.`;
    gitlabMergeRequest(15, {
      title: 'Rotate the key',
      description: '',
      closesIssues: [
        {
          kind: 'gitlab',
          iid: 15,
          projectId: GITLAB_PROJECT,
          title: 'Rotate the key',
          description: body,
        },
      ],
    });
    const [task] = readOf(await read(gitlabProject, '15')).tasks;
    expect(task?.cut).toBe(true);
    expect(task?.text).toBe(redactLongText(body).text.slice(0, 12_000));
    expect(task?.text).not.toContain(AWS_KEY.slice(0, 4));
  });
});
