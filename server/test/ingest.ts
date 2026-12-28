import { and, eq, sql } from 'drizzle-orm';
import type { Report } from '@qualor/shared';
import type { FastifyInstance } from 'fastify';
import type { Config } from '../src/config';
import { analyses, jobs } from '../src/db/schema';
import { gateHandlers } from '../src/gates/reevaluate';
import { jobHandlers } from '../src/ingest/handlers';
import { ANALYSIS_QUEUE } from '../src/ingest/service';
import type { IngestionStage, ProcessDeps } from '../src/ingest/process';
import type { Edition } from '../src/license/edition';
import { communityLimits, type Limits } from '../src/limits';
import { notifyDeps } from '../src/notifications/deps';
import { runUntilIdle } from '../src/queue/worker';
import {
  addMember,
  bearer,
  createProject,
  createProjectToken,
  createTestContext,
  createUser,
  login,
  organizationId,
  type Session,
  type TestContext,
} from './app';
import { gzipJson, uploadReport } from './reports';

export interface IngestHarness {
  ctx: TestContext;
  orgAdmin: Session;
  organizationId: string;
  /**
   * Creates a project (and its analysis token) in the default organisation, or in `owner`'s
   * organisation by `owner`'s session.
   */
  project(
    key: string,
    owner?: { organizationId: string; session: Session },
  ): Promise<IngestProject>;
  close(): Promise<void>;
}

export interface IngestProject {
  id: string;
  key: string;
  token: string;
  /** Uploads the report and runs the queue until idle. Returns the analysis id. */
  ingest(report: Report, stages?: readonly IngestionStage[]): Promise<string>;
  /** Like ingest, and fails the test unless the analysis succeeded. */
  ingestOk(report: Report, stages?: readonly IngestionStage[]): Promise<string>;
}

/** An app on a fresh database, an org admin of `default`, and a helper to ingest reports. */
export async function createIngestHarness(
  options: {
    config?: Partial<Config>;
    limits?: Limits;
    /** A run-time edition, as createTestContext takes it; takes precedence over `limits`. */
    edition?: Edition;
    beforeReady?: (app: FastifyInstance) => void;
    /** Plugins and an edition (test/rbac.ts `rbacPlugins`), as createTestContext takes them. */
    pluginsFor?: NonNullable<Parameters<typeof createTestContext>[0]>['pluginsFor'];
    /** Queue project notifications (mail E3) from ingestion and re-evaluation. */
    notify?: boolean;
    /** What the registries say about a report's packages (main.ts: registry-check/lookup.ts). */
    lookUpPackages?: ProcessDeps['lookUpPackages'];
  } = {},
): Promise<IngestHarness> {
  const { notify: withNotify, lookUpPackages, ...contextOptions } = options;
  const ctx = await createTestContext(contextOptions);
  const notify = withNotify ? notifyDeps(ctx.config) : undefined;
  const org = await organizationId(ctx, 'default');
  const user = await createUser(ctx, { username: 'ingest-admin' });
  await addMember(ctx, org, user.id, 'admin');
  const orgAdmin = await login(ctx, user.username, user.password);
  return {
    ctx,
    orgAdmin,
    organizationId: org,
    async project(key, owner = { organizationId: org, session: orgAdmin }) {
      const { id } = await createProject(ctx, owner.session, {
        organizationId: owner.organizationId,
        key,
      });
      const token = await createProjectToken(ctx, owner.session, id);
      const ingest = async (report: Report, stages?: readonly IngestionStage[]) => {
        const analysisId = await uploadReport(ctx, bearer(token), key, gzipJson(report));
        // Like main.ts's analysis worker: re-evaluations (scm.md §7) share the per-project key,
        // so a queued one must run for the analysis behind it to be claimed.
        await runUntilIdle(
          ctx.db,
          {
            ...jobHandlers({
              db: ctx.db,
              upload: ctx.config.upload,
              stages,
              logger: ctx.app.log,
              notify,
              lookUpPackages,
              // The app's limits (the auto-fix stage's licence seam), read for each analysis.
              limits: () => ctx.edition?.limits() ?? options.limits ?? communityLimits(),
            }),
            ...gateHandlers({ db: ctx.db, notify }),
          },
          ctx.app.log,
        );
        return analysisId;
      };
      return {
        id,
        key,
        token,
        ingest,
        async ingestOk(report, stages) {
          const analysisId = await ingest(report, stages);
          const [row] = await ctx.db.select().from(analyses).where(eq(analyses.id, analysisId));
          if (row?.status !== 'succeeded') {
            // Its job too: one left queued for later (a retry's backoff) or dead says why.
            const job = await ctx.db
              .select({ status: jobs.status, attempts: jobs.attempts, lastError: jobs.lastError })
              .from(jobs)
              .where(
                and(
                  eq(jobs.queue, ANALYSIS_QUEUE),
                  sql`${jobs.payload} ->> 'analysisId' = ${analysisId}`,
                ),
              );
            throw new Error(
              `analysis ${analysisId} ended ${row?.status}: ${JSON.stringify(row?.error)}; its job: ${JSON.stringify(job)}`,
            );
          }
          return analysisId;
        },
      };
    },
    close: () => ctx.close(),
  };
}
