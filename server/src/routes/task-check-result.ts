import { eq } from 'drizzle-orm';
import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteDeps } from '../app';
import { accessOf, requireUser } from '../auth/access';
import { branches } from '../db/schema';
import { conflict, notFound } from '../http/problem';
import { idParams } from '../http/schemas';
import { analysisForPrincipal, branchForUser } from '../projects/access';
import { requestTaskCheck, type CheckRequest } from '../taskcheck/runs';
import {
  TASK_CHECK_AGAIN_PER_HOUR,
  taskCheckResult,
  taskCheckResultSchema,
} from '../taskcheck/result';

/** How soon a client reads a check in flight again, in seconds. */
const POLL_SECONDS = '5';
const HOUR_MS = 3_600_000;

/** R5: what "Check again" answers when it queues nothing. */
const REFUSALS: Record<Exclude<CheckRequest, 'queued'>, [code: string, title: string]> = {
  in_progress: ['TASK_CHECK_RUNNING', 'Task check is already running for this merge request.'],
  no_snapshot: [
    'TASK_CHECK_NO_SNAPSHOT',
    'The code of this merge request is no longer stored. Push again to check it.',
  ],
  inactive: ['TASK_CHECK_OFF', 'Task check is off for this project.'],
  not_merge_request: ['NOT_A_MERGE_REQUEST', 'Task check runs on merge requests only.'],
};

/** Task check's REST answer (0.19, TC-5 R3): read a merge request's check, and "Check again". */
export const taskCheckResultRoutes: FastifyPluginAsyncZod<{ deps: RouteDeps }> = async (
  app,
  { deps },
) => {
  app.get(
    '/analyses/:id/task-check',
    {
      schema: {
        tags: ['ai'],
        summary:
          "A merge request's Task check for one analysis; Retry-After: 5 while it is waiting or running. A check a newer analysis replaced reads as none or off",
        params: idParams,
        response: { 200: taskCheckResultSchema },
      },
    },
    async (request, reply) => {
      const principal = requireUser(request);
      const access = accessOf(deps);
      const { analysis, branch } = await analysisForPrincipal(access, principal, request.params.id);
      const answer = await taskCheckResult({ db: deps.db, access }, principal, analysis, branch);
      if (answer.status === 'pending') void reply.header('retry-after', POLL_SECONDS);
      return answer;
    },
  );

  app.post(
    '/branches/:id/task-check',
    {
      config: {
        openapi: {
          problems: [409, 429],
          problemDescriptions: {
            409: 'TASK_CHECK_RUNNING, TASK_CHECK_NO_SNAPSHOT (push again), TASK_CHECK_OFF (Task check is off for the project) or NOT_A_MERGE_REQUEST',
            429: `RATE_LIMITED: this merge request was checked again ${TASK_CHECK_AGAIN_PER_HOUR} times in the last hour; see Retry-After`,
          },
        },
        // R5: the limit counts after the permission check below, so a refused call spends nothing.
        rateLimit: {
          max: TASK_CHECK_AGAIN_PER_HOUR,
          timeWindow: HOUR_MS,
          hook: 'preHandler',
          keyGenerator: (request: { params: unknown }) =>
            `task-check:${(request.params as { id: string }).id.toLowerCase()}`,
        },
      },
      // Runs before the limit's own preHandler: only a caller who may press the button counts.
      preHandler: async (request) => {
        const { id } = idParams.parse(request.params);
        await branchForUser(accessOf(deps), requireUser(request, 'write'), id, 'ai.use');
      },
      schema: {
        tags: ['ai'],
        summary: 'Check again: start the merge request’s Task check afresh; 202 with the answer',
        params: idParams,
        body: z.strictObject({}),
        response: { 202: taskCheckResultSchema },
      },
    },
    async (request, reply) => {
      const principal = requireUser(request, 'write');
      // The id as the database stores it, whichever way the path spelt it: the limit above, the
      // branch's lock and the job's queue key all name one merge request by one string.
      const { id: branchId } = await branchForUser(
        accessOf(deps),
        principal,
        request.params.id,
        'ai.use',
      );
      const outcome = await deps.db.transaction((tx) =>
        requestTaskCheck(tx, { branchId, requestedBy: principal.user.username }, request.log),
      );
      if (outcome !== 'queued') {
        const [code, title] = REFUSALS[outcome];
        throw conflict(code, title);
      }
      const [branch] = await deps.db
        .select({ newest: branches.lastAnalysisId })
        .from(branches)
        .where(eq(branches.id, branchId));
      if (!branch?.newest) throw notFound('Branch');
      const access = accessOf(deps);
      const found = await analysisForPrincipal(access, principal, branch.newest);
      const answer = await taskCheckResult(
        { db: deps.db, access },
        principal,
        found.analysis,
        found.branch,
      );
      return reply.code(202).send(answer);
    },
  );
};
