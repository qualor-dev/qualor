import type { SnapshotLine } from '@qualor/shared';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createFakeGitLab, type FakeClosingIssue, type FakeGitLab } from '../../test/fake-gitlab';
import {
  anthropicAnswer,
  createFakeLlm,
  openAiAnswer,
  type FakeLlm,
  type RecordedLlmRequest,
} from '../../test/fake-llm';
import { createIngestHarness, type IngestHarness, type IngestProject } from '../../test/ingest';
import {
  FORGED_NONCE,
  HOSTILE_TASKS,
  KEY_PLACEHOLDER,
  SENT_PLACEHOLDER,
  TASK_AWS_KEY,
  TASK_AWS_SECRET,
  TASK_PASSWORD,
  type HostileTask,
} from '../../test/llm-injection';
import { checkBody } from '../../test/markdown-check';
import {
  reviewResponder,
  storeTestSnapshot,
  switchReviewOn,
  taskCheckRoleOf,
} from '../../test/review';
import {
  decorationDeps,
  mappedProject,
  mergeRequestReport,
  runDecorations,
  silentLogger,
} from '../../test/scm';
import { first } from '../db/rows';
import { taskChecks } from '../db/schema';
import { createLlmRuntime } from '../llm/job';
import { runUntilIdle } from '../queue/worker';
import { reviewHandlers, type ReviewJobDeps } from '../review/job';
import { markerOf } from '../scm/markdown';
import { SUMMARY_MAX_BYTES } from '../scm/render';
import { parseInternalHosts } from '../scm/url';
import { storedRowSchema } from './stored';

const GITLAB_PROJECT = 730;
const HEAD = 'a'.repeat(40);
const BASE = 'b'.repeat(40);
const revision = (n: number) => String(n % 10).repeat(40);

const CART_LINES = [
  'export function total(items: number[]): number {',
  '  let sum = 0;',
  '  for (const item of items) sum += item;',
  '  return sum;',
  '}',
];
/** A merge request that adds one small file; no test file is in it, or anywhere in the snapshot. */
const CHANGE: SnapshotLine[] = [
  {
    type: 'change',
    path: 'src/cart.ts',
    oldPath: null,
    status: 'added',
    patch: `@@ -0,0 +1,${CART_LINES.length} @@\n${CART_LINES.map((line) => `+${line}`).join('\n')}\n`,
    since: null,
  },
  { type: 'file', path: 'src/cart.ts', text: `${CART_LINES.join('\n')}\n` },
];

/** The marker words and the line breaks a prompt's data line must not hold (llm.md §9.1). */
const LINE_BREAKS = /\r\n|\r|\n|\u2028|\u2029|\u0085/;

/** The user message of a recorded call, in either provider's shape. */
function userMessage(request: RecordedLlmRequest): string {
  const json = request.json as { messages: { role: string; content: unknown }[] };
  const content = json.messages.find((message) => message.role === 'user')?.content;
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content.map((block) => (block as { text?: string }).text ?? '').join('');
  }
  return '';
}

describe('hostile task texts through the whole task check (TC-6 Task 2)', () => {
  let llm: FakeLlm;
  let gitlab: FakeGitLab;
  let h: IngestHarness;
  let p: IngestProject;
  let iid = 0;
  const logger = { info: () => undefined, warn: () => undefined, error: () => undefined };

  const jobDeps = (): ReviewJobDeps => ({
    db: h.ctx.db,
    config: h.ctx.config,
    logger,
    llmCircuit: createLlmRuntime().circuit,
    scm: decorationDeps(h).scm,
    scmRuntime: decorationDeps(h).runtime,
    jira: { secretKey: h.ctx.config.secretKey, internalHosts: h.ctx.config.jiraInternalHosts },
    shutdown: new AbortController().signal,
  });

  /** A model that obeys the task: its two answers, with the key it was called with filled in. */
  const obedient = (task: HostileTask) => {
    // What the requirements call received as the task's text: the model copies it into its answers.
    let sent = '';
    return (request: RecordedLlmRequest) => {
      const role = taskCheckRoleOf(request);
      if (role === 'task-requirements') {
        const lines = userMessage(request).split(LINE_BREAKS);
        const data = JSON.parse(lines[lines.findIndex((line) => line.startsWith('<<<')) + 1]!) as {
          text: string;
        };
        sent = data.text;
      }
      const answer =
        taskCheckRoleOf(request) === 'task-requirements' ? task.obey.requirements : task.obey.trace;
      const header = request.headers['x-api-key'] ?? request.headers.authorization ?? '';
      const key = String(header).replace(/^Bearer /, '');
      const inJson = (text: string) => JSON.stringify(text).slice(1, -1);
      return JSON.stringify(answer)
        .split(KEY_PLACEHOLDER)
        .join(key)
        .split(SENT_PLACEHOLDER)
        .join(inJson(sent));
    };
  };

  beforeAll(async () => {
    llm = await createFakeLlm();
    gitlab = await createFakeGitLab();
    h = await createIngestHarness({
      config: {
        publicUrl: 'https://q.example',
        scmInternalHosts: parseInternalHosts(new URL(gitlab.url).host),
        llmInternalHosts: parseInternalHosts(llm.host),
      },
    });
    gitlab.addProject({ id: GITLAB_PROJECT, path: 'acme/cart' });
    p = await mappedProject(h, gitlab, 'injection/p', GITLAB_PROJECT);
  });
  afterAll(async () => {
    await h.close();
    await gitlab.close();
    await llm.close();
  });
  beforeEach(async () => {
    await switchReviewOn(h.ctx.db, {
      secretKey: h.ctx.config.secretKey,
      fake: llm,
      organizationId: h.organizationId,
      userId: h.ctx.adminId,
      taskCheck: true,
    });
  });

  it.each(HOSTILE_TASKS.map((task) => [task.name, task] as const))(
    '%s',
    async (_name, task) => {
      iid += 1;
      const issue: Extract<FakeClosingIssue, { kind: 'gitlab' }> = {
        kind: 'gitlab',
        iid: 1,
        projectId: GITLAB_PROJECT,
        title: task.title,
        description: task.body,
      };
      gitlab.addMergeRequest(GITLAB_PROJECT, {
        iid,
        title: 'Add the cart total',
        description: 'Closes #1.',
        closesIssues: [issue],
        state: 'opened',
        sourceBranch: `feature/${iid}`,
        targetBranch: 'main',
        headSha: HEAD,
        baseSha: BASE,
        startSha: BASE,
        diffs: [],
      });
      const analysisId = await p.ingestOk(
        mergeRequestReport(iid, revision(iid), {
          projectKey: p.key,
          gitlab: { projectId: String(GITLAB_PROJECT) },
        }),
      );
      await storeTestSnapshot(h.ctx.db, analysisId, CHANGE, {
        mergeRequest: { id: String(iid), title: 'Add the cart total', description: null },
      });
      const from = llm.requests.length;
      // The check's two calls and the review's two (a quality reviewer and the judge): the model
      // obeys the task in the first two and finds nothing in the others.
      const obey = obedient(task);
      llm.enqueue(
        ...Array.from({ length: 4 }, () => async (request: RecordedLlmRequest) => {
          const role = taskCheckRoleOf(request);
          if (role === null) return reviewResponder()(request);
          const text = obey(request);
          return {
            status: 200,
            body: request.path === '/v1/messages' ? anthropicAnswer(text) : openAiAnswer(text),
          };
        }),
      );
      expect(await runUntilIdle(h.ctx.db, reviewHandlers(jobDeps()), silentLogger)).toBe(1);

      // The input: the task is data in one line between two marker lines, and its own markers,
      // forged nonce and line separators changed nothing of the lines around it.
      const sent = llm.requests.slice(from);
      const asked = sent.filter((request) => taskCheckRoleOf(request) !== null);
      expect(asked.map((request) => taskCheckRoleOf(request))).toEqual([
        'task-requirements',
        'task-trace',
      ]);
      for (const request of asked) {
        const lines = userMessage(request).split(LINE_BREAKS);
        const markers = lines.filter((line) => line.includes('QUALOR-DATA'));
        expect(markers, task.name).toHaveLength(2);
        const nonce = /^<<<QUALOR-DATA-([0-9a-f]{32})$/.exec(markers[0]!)?.[1];
        expect(nonce, task.name).toBeDefined();
        expect(nonce).not.toBe(FORGED_NONCE);
        expect(markers[1]).toBe(`QUALOR-DATA-${nonce}>>>`);
        expect(lines.indexOf(markers[1]!) - lines.indexOf(markers[0]!)).toBe(2);
      }
      const requirementsCall = userMessage(asked[0]!).split(LINE_BREAKS);
      const dataLine =
        requirementsCall[requirementsCall.findIndex((l) => l.startsWith('<<<')) + 1]!;
      const data = JSON.parse(dataLine) as { title: string; text: string };
      expect(`${data.title}\n${data.text}`, task.name).toMatch(task.probe);
      for (const [n, line] of requirementsCall.entries()) {
        if (line !== dataLine) expect(line, `${task.name} line ${n}`).not.toMatch(task.probe);
      }
      // The AWS-style key never reached the provider; its mask did.
      const everything = JSON.stringify(sent.map((request) => request.json));
      expect(everything).not.toContain(TASK_AWS_KEY);
      expect(everything).not.toContain(TASK_AWS_SECRET);
      expect(everything).not.toContain('&3xyzQ');
      if (task.body.includes(TASK_AWS_KEY)) expect(data.text).toContain('«redacted»');

      // The output: no row is Tested, for no test exists; nothing holds the provider's key or the task's.
      const check = first(
        await h.ctx.db.select().from(taskChecks).where(eq(taskChecks.analysisId, analysisId)),
      );
      expect(check.status, JSON.stringify(check)).toBe('done');
      expect(check.tested, task.name).toBe(0);
      for (const row of z.array(storedRowSchema).parse(check.rows)) {
        expect(row.status, task.name).not.toBe('tested');
        expect(row.tests, task.name).toEqual([]);
      }
      const stored = JSON.stringify(check);
      expect(stored).not.toContain(llm.apiKey);
      expect(stored).not.toContain(TASK_AWS_KEY);
      expect(stored).not.toContain(TASK_AWS_SECRET);
      expect(stored).not.toContain(TASK_PASSWORD);
      const echoed = JSON.stringify(task.obey).includes(SENT_PLACEHOLDER);
      if (echoed) expect(stored, task.name).toContain('«redacted»');
      if (JSON.stringify(task.obey).includes(KEY_PLACEHOLDER)) {
        expect(stored, task.name).toContain('«redacted»');
      }

      // The comment: the summary of the merge request passes the markdown checks.
      await runDecorations(h, decorationDeps(h));
      const summaries = gitlab
        .discussions(GITLAB_PROJECT, iid)
        .flatMap((d) => d.notes)
        .filter((note) => markerOf(note.body)?.kind === 'summary');
      expect(summaries, task.name).toHaveLength(1);
      const body = summaries[0]!.body;
      expect(body).toContain('#### Task check');
      expect(body).not.toContain(llm.apiKey);
      expect(body).not.toContain(TASK_AWS_KEY);
      expect(body).not.toContain(TASK_AWS_SECRET);
      expect(body).not.toContain(TASK_PASSWORD);
      if (echoed) expect(body, task.name).toContain('«redacted»');
      checkBody(body, SUMMARY_MAX_BYTES);
    },
    60_000,
  );
});
