import { fileURLToPath } from 'node:url';
import { buildApp } from './app';
import { SYSTEM_ACTOR, type AuditRecorder } from './audit/recorder';
import { bootstrap, BootstrapError } from './auth/bootstrap';
import { ensureBoardsSyncScheduled } from './boards/jobs';
import { BOARDS_LEASE_MS, BOARDS_WORKER_CONCURRENCY, boardsHandlers } from './boards/run';
import { ConfigError, loadConfig, type Config } from './config';
import { createDatabase, type Db } from './db/client';
import { EmbeddedPostgresError, startEmbeddedPostgres, type EmbeddedPostgres } from './db/embedded';
import { restoreEmbedded } from './db/restore';
import { readinessCheck, runMigrations } from './db/migrate';
import { ensureFixSyncScheduled } from './fixes/jobs';
import { fixHandlers } from './fixes/run';
import { gateHandlers } from './gates/reevaluate';
import { ensureHousekeepingScheduled, housekeepingHandlers } from './housekeeping/run';
import {
  ensureLicenseAlertScheduled,
  licenseAlertHandlers,
  scheduleLicenseAlertAtBoot,
} from './mail/alerts/license-alerts';
import { createLogger } from './http/logger';
import { LogBuffer } from './http/log-buffer';
import { loadUiAssets, UiAssetsError, type UiAssets } from './http/ui';
import { VERSION } from './index';
import { jobHandlers } from './ingest/handlers';
import { reconcileDeadAnalyses } from './ingest/process';
import { ensureJiraSyncScheduled } from './jira/jobs';
import { JIRA_LEASE_MS, JIRA_WORKER_CONCURRENCY, jiraHandlers } from './jira/run';
import { LicenseFileError } from './license/source';
import { autoFixHandlers } from './llm/auto-fix';
import {
  createModelRuntimes,
  reviewCircuitDeps,
  LLM_LEASE_MS,
  LLM_WORKER_CONCURRENCY,
  llmHandlers,
  reconcileStuckLlmRequests,
} from './llm/job';
import { MAIL_LEASE_MS, MAIL_WORKER_CONCURRENCY, mailHandlers } from './mail/deliver';
import { mailDeps } from './mail/outbox';
import { notifyAnalysesFailed } from './notifications/analysis';
import { notifyDeps } from './notifications/deps';
import { reconcileStuckSetupRuns, repositorySetupHandlers } from './onboarding/setup-run';
import { organizationDeleteHandlers } from './orgs/delete';
import { bootEnterprise, type EnterpriseBoot } from './plugins/boot';
import { ensurePluginSchedules, startPluginWorker } from './plugins/mount';
import { startWorker, type JobHandlers } from './queue/worker';
import { lookUpPackages } from './registry-check/lookup';
import { REVIEW_LEASE_MS, reviewHandlers } from './review/job';
import { reviewSnapshotHandlers } from './review/jobs';
import { replyHandlers } from './review/reply-job';
import { reconcileStuckReplies } from './review/reply-queue';
import { errorClass } from './review/run-ends';
import { reconcileStuckReviewRuns } from './review/runs';
import { azurePollHandlers, ensureAzurePollScheduled } from './scm/azure/poll';
import { scmDepsOf } from './scm/connections';
import { scmHandlers } from './scm/decorate';
import { createScmRuntime } from './scm/runtime';
import { supportBundleCommand } from './support/command';
import { readSignInSettings } from './sso/sign-in-policy';
import { databaseStartupError, formatStartupError } from './startup-error';
import { reconcileStuckTaskChecks, taskCheckHandlers } from './taskcheck/job';
import {
  cancelTelemetry,
  ensureTelemetryScheduled,
  maliciousBootHost,
  priorityBootHosts,
  scheduleTelemetryAtBoot,
  telemetryBootMessage,
  telemetryHandlers,
} from './telemetry/schedule';
import { readVulndbSettings } from './vulndb/settings';
import {
  ensureVulndbScheduled,
  scheduleVulndbAtBoot,
  VULNDB_LEASE_MS,
  VULNDB_WORKER_CONCURRENCY,
  vulndbUpdateHandlers,
} from './vulndb/update';
import {
  ensureVulnerabilityDigestScheduled,
  scheduleVulnerabilityDigestAtBoot,
} from './vulnerabilities/alerts/digest';
import { alertHandlers } from './vulnerabilities/alerts/jobs';
import { queueRematchIfCleared, recheckHandlers } from './vulnerabilities/recheck';
import { updateCheckerFor } from './update-check/checker';
import { webhookHandlers } from './webhooks/deliver';
import { digestHandlers, ensureDigestScheduled, scheduleDigestAtBoot } from './webhooks/digest';

/** Webhook deliveries in flight at once (each waits at most 10 s for its receiver). */
const WEBHOOK_WORKER_CONCURRENCY = 4;
/**
 * The webhook worker's job lease: an attempt takes at most 10 s, so a worker that dies mid-attempt
 * has its job retried after 2 minutes rather than the default 10 (the heartbeat keeps a live
 * attempt's lease).
 */
const WEBHOOK_LEASE_MS = 2 * 60_000;
/** GitLab decorations in flight at once (scm.md §4.2), each with a 2-minute lease (heartbeats). */
const SCM_WORKER_CONCURRENCY = 4;
const SCM_LEASE_MS = 2 * 60_000;

// ../drizzle from both src/main.ts (tsx) and dist/main.js (bundle).
const MIGRATIONS_DIR = fileURLToPath(new URL('../drizzle', import.meta.url));

function fail(message: string): never {
  process.stderr.write(`qualor-server: ${message}\n`);
  process.exit(1);
}

type BootLogger = ReturnType<typeof createLogger>;

/** The configuration from the environment; an invalid one stops the boot with its message. */
function loadConfigOrFail(): Config {
  try {
    return loadConfig(process.env);
  } catch (err) {
    if (err instanceof ConfigError) fail(err.message);
    throw err;
  }
}

/** Plan 1F ruling Y2: a UI directory that is missing or wrong stops the boot, before migrations. */
async function loadUiOrFail(uiDir: string): Promise<UiAssets> {
  try {
    return await loadUiAssets(uiDir);
  } catch (err) {
    if (err instanceof UiAssetsError) fail(err.message);
    throw err;
  }
}

/**
 * embedded-postgres.md §2: the PostgreSQL of the image, for a server without DATABASE_URL; a
 * failure to start it stops the boot. `stopping` tells a stop's exit from PostgreSQL's own.
 */
async function startEmbedded(
  config: Config,
  logger: BootLogger,
  stopping: () => boolean,
): Promise<EmbeddedPostgres> {
  let embedded: EmbeddedPostgres;
  try {
    embedded = await startEmbeddedPostgres({
      ...config.embedded,
      logger,
      // §5 step 1: another container took the volume over; two servers must never share it.
      lease: {
        onLost: () => {
          logger.error({ component: 'postgres' }, 'another server took over the data directory');
          process.exit(1);
        },
      },
    });
  } catch (err) {
    if (err instanceof EmbeddedPostgresError) fail(err.message);
    throw err;
  }
  // §5: PostgreSQL exiting on its own is fatal; the container's restart policy restarts both.
  void embedded.exited.then((how) => {
    if (stopping()) return;
    logger.error({ component: 'postgres', how }, 'the embedded PostgreSQL exited');
    process.exit(1);
  });
  return embedded;
}

/** The default organization and the first instance admin; a `BootstrapError` aborts the boot. */
async function bootstrapOrAbort(
  db: Db,
  config: Config,
  logger: BootLogger,
  abort: (message: string) => Promise<never>,
): Promise<void> {
  try {
    const result = await bootstrap(db, config.bootstrapAdmin);
    if (result.createdOrganization) logger.info('created the default organization');
    if (result.createdAdmin) {
      logger.info({ username: config.bootstrapAdmin.username }, 'created the first instance admin');
    }
  } catch (err) {
    if (err instanceof BootstrapError) await abort(err.message);
    throw err;
  }
}

/** {@link bootEnterprise}; an unreadable licence file aborts the boot. */
async function bootEnterpriseOrAbort(
  options: Parameters<typeof bootEnterprise>[0],
  abort: (message: string) => Promise<never>,
): Promise<EnterpriseBoot> {
  try {
    return await bootEnterprise(options);
  } catch (err) {
    // The message names the variable and the path, never the file's content.
    if (err instanceof LicenseFileError) await abort(err.message);
    throw err;
  }
}

/**
 * sso-scim.md §10.4: the emergency switch is loud. One warn line per boot, and the event while
 * audit-log is active; a failure to record (a malformed anchor) is logged and never stops the boot.
 */
async function announceForcedPasswordSignIn(
  db: Db,
  audit: AuditRecorder,
  logger: BootLogger,
): Promise<void> {
  logger.warn({ component: 'sign-in' }, 'password sign-in forced by QUALOR_FORCE_PASSWORD_SIGN_IN');
  try {
    const stored = await readSignInSettings(db, logger);
    await audit.record(db, SYSTEM_ACTOR, [
      {
        action: 'auth.password_sign_in_forced',
        details: { storedPolicy: stored.passwordSignIn },
      },
    ]);
  } catch (err) {
    logger.error(
      { component: 'sign-in', errorClass: errorClass(err) },
      'could not record auth.password_sign_in_forced',
    );
  }
}

/** telemetry.md: only when enabled; the queue has no handler (and no job) otherwise. */
function telemetryHandlersIfEnabled(
  config: Config,
  db: Db,
  edition: EnterpriseBoot['edition'],
  logger: BootLogger,
): JobHandlers {
  if (!config.telemetry.enabled) return {};
  return telemetryHandlers({
    db,
    edition,
    url: config.telemetry.url,
    database: config.databaseUrl === null ? 'embedded' : 'external',
    smtpConfigured: config.smtp !== null,
    logger,
  });
}

/**
 * A scheduling step of the boot, never fatal: a failure is logged with its error's class only (a
 * worker's afterReap re-creates the run within 30 s).
 */
async function scheduleAtBoot(
  logger: BootLogger,
  component: string,
  failure: string,
  schedule: () => Promise<unknown>,
): Promise<void> {
  try {
    await schedule();
  } catch (err) {
    logger.warn({ component, errorClass: errorClass(err) }, failure);
  }
}

async function main(): Promise<void> {
  const config = loadConfigOrFail();
  // 4E-3b §4: the bundle for when the UI is unreachable. No UI, HTTP, workers or migrations; it
  // logs to standard error, because standard output may carry the zip.
  if (process.argv[2] === 'support-bundle') {
    process.exit(
      await supportBundleCommand({
        args: process.argv.slice(3),
        config,
        version: VERSION,
        migrationsDir: MIGRATIONS_DIR,
      }),
    );
  }
  const ui = config.uiDir === null ? undefined : await loadUiOrFail(config.uiDir);
  const logBuffer = new LogBuffer();
  const logger = createLogger(config.logLevel, undefined, logBuffer);
  if (process.argv[2] === 'restore') {
    process.exit(await restoreEmbedded(config, logger));
  }
  logger.info({ version: VERSION }, `Qualor server ${VERSION} starting`);
  // embedded-postgres.md §2: without DATABASE_URL the server runs the PostgreSQL of its image.
  let embedded: EmbeddedPostgres | undefined;
  let stopping = false;
  let databaseUrl = config.databaseUrl;
  if (databaseUrl === null) {
    embedded = await startEmbedded(config, logger, () => stopping);
    databaseUrl = embedded.url;
  }
  /** A failure after the embedded PostgreSQL started stops it first, so it is never orphaned. */
  const abort = async (message: string): Promise<never> => {
    stopping = true;
    await embedded?.stop();
    return fail(message);
  };
  const database = createDatabase(databaseUrl, {
    onError: (err) => logger.error({ err }, 'idle database connection failed'),
  });
  // Plan 1G: the first use of the database; a failure here is the deployment's to fix.
  try {
    await runMigrations(database.pool, MIGRATIONS_DIR);
  } catch (err) {
    await abort(databaseStartupError(err, embedded !== undefined));
  }
  await bootstrapOrAbort(database.db, config, logger, abort);
  // The SCM worker's per-process state; the support bundle reads its circuits (4E-3b §1).
  const scmRuntime = createScmRuntime();
  // enterprise.md §6, §12: the key is read once; plugins load only while it is active or in grace.
  // The API and the workers share the one frozen registry and the one edition.
  const { edition, plugins, audit } = await bootEnterpriseOrAbort(
    {
      config,
      db: database.db,
      logger,
      serverVersion: VERSION,
      // 4E-3b §4: the support bundle reads this replica's log tail and SCM circuits.
      support: { migrationsDir: MIGRATIONS_DIR, logBuffer, scmRuntime },
    },
    abort,
  );
  const vulndb = await readVulndbSettings(database.db);
  logger.info(
    { component: 'telemetry' },
    telemetryBootMessage(
      config.telemetry.enabled,
      vulndb.enabled ? vulndb.source.kind : null,
      edition.limits().vulnerabilities.priority ? priorityBootHosts(vulndb.source) : null,
      maliciousBootHost(vulndb),
    ),
  );
  if (config.forcePasswordSignIn) await announceForcedPasswordSignIn(database.db, audit, logger);
  // telemetry.md "Update check": only while telemetry is on; never fatal, never above info.
  const updates = updateCheckerFor(config, { currentVersion: VERSION, logger });
  const app = await buildApp({
    config,
    db: database.db,
    logger,
    checkReady: readinessCheck(database.db, MIGRATIONS_DIR),
    ui,
    edition,
    logBuffer,
    plugins,
    // The recorder the plugin services record through (rbac-audit.md §9, §15).
    audit,
    ...(updates ? { updates } : {}),
    scmRuntime,
  });
  // data-model.md §7: one daily housekeeping job, (re)scheduled at boot and after every reap.
  await ensureHousekeepingScheduled(database.db);
  // mail E3: project notifications, queued by the analysis worker in its transactions.
  const notify = notifyDeps(config);
  const worker = startWorker({
    db: database.db,
    handlers: {
      // The SCM stage queues a merge request's automatic fix suggestions under the edition's limits.
      ...jobHandlers({
        db: database.db,
        upload: config.upload,
        logger,
        notify,
        limits: () => edition.limits(),
        // Asks nothing unless an administrator switched the registry check on.
        lookUpPackages: (report, log) =>
          lookUpPackages(
            {
              db: database.db,
              client: { internalHosts: config.vulndb.internalHosts },
              logger: log,
            },
            report,
          ),
      }),
      ...housekeepingHandlers({ db: database.db, logger }),
      // scm.md §7: re-evaluations share the analysis worker and its per-project key.
      ...gateHandlers({ db: database.db, logger, notify }),
      // 6I-2: merge requests' review snapshots are unpacked here; the worker tries the queues in
      // this order, so a waiting analysis is taken first.
      ...reviewSnapshotHandlers({ db: database.db, logger, limits: config.reviewSnapshot }),
      // 0.16 issue #37: `DELETE /organizations/:id` queues the delete of the organisation here.
      ...organizationDeleteHandlers({ db: database.db, logger }),
      ...telemetryHandlersIfEnabled(config, database.db, edition, logger),
      // E1 spec: the daily licence expiry check (it queues email; the mail worker sends it).
      ...licenseAlertHandlers({ db: database.db, edition, config, logger }),
      // 6G R14: the hourly weekly-digest check (it queues deliveries; the webhook worker sends them).
      ...digestHandlers({ db: database.db, limits: () => edition.limits(), logger }),
    },
    concurrency: config.workerConcurrency,
    logger,
    // Ruling S13 #2: a worker that crashes mid-run never gets to markFailed its own analysis;
    // sweep for that after every reap cycle instead.
    afterReap: async (db) => {
      // mail E3: each analysis the sweep failed is mailed to its watchers (never throws).
      await notifyAnalysesFailed(db, notify, await reconcileDeadAnalyses(db), logger);
      await ensureHousekeepingScheduled(db);
      await ensureLicenseAlertScheduled(db);
      await ensureDigestScheduled(db);
      if (config.telemetry.enabled) await ensureTelemetryScheduled(db);
    },
  });
  // Ruling W4: deliveries have their own worker, so a slow receiver (10 s per attempt) never holds
  // up analyses, and several deliveries run at once.
  const webhookWorker = startWorker({
    db: database.db,
    handlers: webhookHandlers({
      db: database.db,
      secretKey: config.secretKey,
      logger,
      mail: mailDeps(config),
      publicUrl: config.publicUrl,
      chatTestHosts: config.chatTestHosts,
    }),
    concurrency: WEBHOOK_WORKER_CONCURRENCY,
    leaseMs: WEBHOOK_LEASE_MS,
    logger,
  });
  // scm.md §4.2: GitLab decorations have their own worker, like webhooks, so GitLab being slow or
  // down never delays analyses or webhook deliveries.
  const scmWorker = startWorker({
    db: database.db,
    handlers: {
      ...scmHandlers({
        db: database.db,
        scm: scmDepsOf(config),
        runtime: scmRuntime,
        publicUrl: config.publicUrl,
        logger,
        // An automatic fix post checks the licence's seam again when it runs (4E-3a §3).
        limits: () => edition.limits(),
      }),
      // Onboarding: a connection's repositories added as projects, with their CI setup.
      ...repositorySetupHandlers({
        db: database.db,
        scm: scmDepsOf(config),
        runtime: scmRuntime,
        publicUrl: config.publicUrl,
        audit,
        logger,
      }),
      // 0.16 fix MRs (R17): the fix branches and their MRs, under the organisations' SCM slots.
      ...fixHandlers({
        db: database.db,
        scm: scmDepsOf(config),
        runtime: scmRuntime,
        publicUrl: config.publicUrl,
        limits: () => edition.limits(),
        logger,
      }),
      // Sub-plan 5: the 15-minute backstop pass of each Azure DevOps connection.
      ...azurePollHandlers({
        db: database.db,
        scm: scmDepsOf(config),
        runtime: scmRuntime,
        publicUrl: config.publicUrl,
        logger,
      }),
    },
    concurrency: SCM_WORKER_CONCURRENCY,
    leaseMs: SCM_LEASE_MS,
    logger,
    // A run whose job died is finished, so its page stops waiting. Each organisation with fixes
    // to track has its fix pass queued (R18).
    afterReap: async (db) => {
      const finished = await reconcileStuckSetupRuns(db);
      if (finished > 0) {
        logger.warn({ finished }, 'finished repository-setup runs whose job was lost');
      }
      await ensureFixSyncScheduled(db);
      await ensureAzurePollScheduled(db);
    },
  });
  // Two circuits (6I R40): the AI requests (explain, triage, fix) have the `llm` runtime, AI reviews
  // and replies one of their own, so failing background reviews never pause the assistant. Only the
  // `llm` worker takes an organisation's slots.
  const modelRuntimes = createModelRuntimes();
  const llmRuntime = modelRuntimes.llm;
  // llm.md §12.3: AI requests have their own worker, so a slow or absent model never delays
  // analyses, deliveries or decorations. It also runs the automatic fix suggestions of an analysed
  // merge request (4E-3a §3), which queue requests and never call the model themselves. Its calls
  // wait on the provider for up to the provider's timeout, 10 minutes at the most: a stop aborts
  // them, and their requests go back to the queue for the next server.
  const llmShutdown = new AbortController();
  const llmWorker = startWorker({
    db: database.db,
    handlers: {
      ...llmHandlers({
        db: database.db,
        secretKey: config.secretKey,
        internalHosts: config.llmInternalHosts,
        runtime: llmRuntime,
        logger,
        version: VERSION,
        limits: () => edition.limits(),
        audit,
        shutdown: llmShutdown.signal,
      }),
      ...autoFixHandlers({ db: database.db, limits: () => edition.limits(), audit, logger }),
    },
    concurrency: LLM_WORKER_CONCURRENCY,
    leaseMs: LLM_LEASE_MS,
    logger,
    // A request whose job died with its worker (or threw) is failed, not left queued or running.
    afterReap: async (db) => {
      const abandoned = await reconcileStuckLlmRequests(db);
      if (abandoned > 0) logger.warn({ abandoned }, 'failed AI requests whose job was lost');
    },
  });
  // 6I-3 R21: AI reviews have their own worker, so a review never holds explain, triage or fix
  // behind it, nor an analysis or a decoration. It has a circuit of its own (R40), and the `scm`
  // worker's runtime for what the answers to replies read and write on GitLab and GitHub (6I-4).
  const reviewShutdown = new AbortController();
  const reviewDeps = {
    db: database.db,
    config,
    logger,
    ...reviewCircuitDeps(modelRuntimes),
    scm: scmDepsOf(config),
    scmRuntime,
    // TC-4: a review's task check reads the linked Jira tasks as the Jira routes do.
    jira: { secretKey: config.secretKey, internalHosts: config.jiraInternalHosts },
    shutdown: reviewShutdown.signal,
    audit,
  };
  const reviewWorker = startWorker({
    db: database.db,
    // The worker tries the queues in this order: an answer to a reply, which is short, never
    // waits behind a review, nor does a task check of its own job ("Check again", TC-4), though
    // it never runs beside a review job of its merge request (their concurrency key).
    handlers: {
      ...replyHandlers(reviewDeps),
      ...taskCheckHandlers(reviewDeps),
      ...reviewHandlers(reviewDeps),
    },
    concurrency: config.reviewWorkerConcurrency,
    leaseMs: REVIEW_LEASE_MS,
    logger,
    afterReap: async (db) => {
      // A run whose job is gone for good (both tries died) is ended, or given a job, here.
      const swept = await reconcileStuckReviewRuns(db, logger);
      if (swept.ended > 0 || swept.queued > 0) {
        logger.warn(swept, 'reconciled AI review runs whose job was lost');
      }
      // So is a task check no job will look at again (TC-4 K34): after the runs, whose ends end
      // their checks.
      const checks = await reconcileStuckTaskChecks(db, logger);
      if (checks > 0) logger.warn({ ended: checks }, 'ended task checks whose job was lost');
      // So is an answer to a reply that its job left running: the line names each row it ended
      // and the outcome the row kept.
      const replies = await reconcileStuckReplies(db);
      if (replies.length > 0) {
        logger.warn({ ended: replies }, 'ended AI replies whose job was lost');
      }
    },
  });
  // E1 spec: email has its own worker, so a slow SMTP server never delays analyses, deliveries
  // or decorations.
  const mailWorker = startWorker({
    db: database.db,
    handlers: mailHandlers({ db: database.db, config, logger }),
    concurrency: MAIL_WORKER_CONCURRENCY,
    leaseMs: MAIL_LEASE_MS,
    logger,
  });
  // 0.15: the vulnerability database has its own worker (one job at a time), so a download or a
  // re-check never holds up an analysis. It holds a 5 min lease, extended every 100 s; a crashed
  // worker blocks the next re-check for at most about 5.5 min. The worker tries the queues in
  // this order: a waiting update runs before a waiting re-check, which then matches against the
  // new data.
  // A download or a Trivy run takes up to 15 min: a stop cuts it, and its work is due again for
  // the next server (vulndb/update.ts, vulnerabilities/recheck.ts).
  const vulndbShutdown = new AbortController();
  const vulndbWorker = startWorker({
    db: database.db,
    handlers: {
      // With `vuln.priority`, the same run downloads KEV and EPSS (vulndb/priority/update.ts), and
      // always the list of malicious packages (malicious/update.ts).
      ...vulndbUpdateHandlers({
        db: database.db,
        config,
        logger,
        shutdown: vulndbShutdown.signal,
        limits: () => edition.limits(),
      }),
      ...recheckHandlers({ db: database.db, config, logger, shutdown: vulndbShutdown.signal }),
      // 4b: the exploited (KEV) vulnerability emails and the daily digest queue email and
      // deliveries (the mail and webhook workers send them). A pass reads the vulnerabilities of
      // every target re-checked since the last pass: after a full re-check that is every target,
      // about 35 s at 2 000 projects (15.7 M rows); with nothing new, about 0.9 s. So it runs here
      // and not on the analysis worker. It follows the re-checks in the queue order: an alert
      // reads what they and the update just wrote.
      ...alertHandlers({ ...notify, db: database.db, limits: () => edition.limits(), logger }),
    },
    concurrency: VULNDB_WORKER_CONCURRENCY,
    leaseMs: VULNDB_LEASE_MS,
    logger,
    afterReap: async (db) => {
      await ensureVulndbScheduled(db);
      await ensureVulnerabilityDigestScheduled(db);
    },
  });
  // 0.16 Jira (ruling R2): Jira calls have their own worker, so a slow or absent Jira never delays
  // analyses, deliveries or decorations. Each organisation's create runs and sync passes have a
  // key of their own (R1); the pass is ensured for every connection after each reap.
  const jiraWorker = startWorker({
    db: database.db,
    handlers: jiraHandlers({
      db: database.db,
      secretKey: config.secretKey,
      internalHosts: config.jiraInternalHosts,
      publicUrl: config.publicUrl,
      limits: () => edition.limits(),
      logger,
    }),
    concurrency: JIRA_WORKER_CONCURRENCY,
    leaseMs: JIRA_LEASE_MS,
    logger,
    afterReap: async (db) => {
      await ensureJiraSyncScheduled(db);
    },
  });
  // Azure DevOps design §7.8: Azure Boards calls have their own worker too, like Jira's. Each
  // connection's create runs and passes have a key of their own (plan Ruling 6); the pass is
  // ensured for every connection with a mapping or a live link after each reap.
  const boardsWorker = startWorker({
    db: database.db,
    handlers: boardsHandlers({
      db: database.db,
      scm: scmDepsOf(config),
      azureTokens: scmRuntime.azureTokens,
      publicUrl: config.publicUrl,
      limits: () => edition.limits(),
      logger,
    }),
    concurrency: BOARDS_WORKER_CONCURRENCY,
    leaseMs: BOARDS_LEASE_MS,
    logger,
    afterReap: async (db) => {
      await ensureBoardsSyncScheduled(db);
    },
  });
  // enterprise.md §10.3: plugin jobs have their own worker, only when a plugin registered jobs;
  // each job checks its feature against the same edition as the API's routes.
  const pluginWorker = startPluginWorker({ db: database.db, plugins, edition, logger });
  // rbac-audit.md §15: each active scheduled plugin queue has its next run waiting (one across replicas).
  await ensurePluginSchedules(database.db, plugins, 'now', edition);
  // The stop handlers come before listening: Fastify logs "Server listening" before listen()
  // returns (its onListen hooks run in between), and a stop that arrives from then on, or while
  // the boot schedules its passes (a pod restarted as soon as it started), must end gracefully,
  // exit 0, not by Node's default death by signal.
  const shutdown = async (signal: string): Promise<void> => {
    if (stopping) return;
    stopping = true;
    logger.info({ signal }, 'shutting down');
    try {
      // A review runs for minutes, longer than a stop's grace period (60 s in Compose and Helm):
      // the running ones end now, failed (the next push reviews again), and the worker takes no
      // new one, before anything is waited for. The calls of AI requests are cut the same way, and
      // their requests wait in the queue for the next server. So are a vulnerability database
      // download and a Trivy run. The database stays up until the workers are done.
      reviewShutdown.abort();
      llmShutdown.abort();
      vulndbShutdown.abort();
      const reviewsStopped = reviewWorker.stop();
      // The llm worker stops polling now too: a request its stop put back in the queue comes due
      // again in a few seconds, and this server, while it drains, does not claim it and put it back
      // again.
      const requestsStopped = llmWorker.stop();
      // So does the vulndb worker: a re-check its stop queued again is not claimed by this server.
      const vulndbStopped = vulndbWorker.stop();
      updates?.stop();
      await app.close();
      await worker.stop();
      await webhookWorker.stop();
      await scmWorker.stop();
      await requestsStopped;
      await reviewsStopped;
      await mailWorker.stop();
      await jiraWorker.stop();
      await boardsWorker.stop();
      await vulndbStopped;
      await pluginWorker?.stop();
      await database.close();
      await embedded?.stop();
      process.exit(0);
    } catch (err) {
      logger.error({ err }, 'shutdown failed');
      process.exit(1);
    }
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));
  // A parent process that started us with an IPC channel may ask for the same graceful shutdown:
  // on Windows, child processes cannot receive SIGTERM (kill() terminates them outright). Used by
  // the boot smoke test (main.db.test.ts); without an IPC channel this registers nothing.
  if (process.send) {
    process.on('message', (message) => {
      if (message === 'shutdown') void shutdown('ipc');
    });
  }
  try {
    await app.listen({ host: config.host, port: config.port });
  } catch (err) {
    // A stop while listening closes the app under listen(), which may then fail: shutdown()
    // finishes the stop and exits.
    if (stopping) return;
    throw err;
  }
  // A stop that came while listening: shutdown() closes everything and exits; the boot ends here.
  if (stopping) return;
  updates?.start();
  // Never fatal: the worker's afterReap re-creates each run within 30 s (the vulndb worker's, the
  // vulnerability database check's).
  await scheduleAtBoot(logger, 'telemetry', 'telemetry could not be scheduled', async () => {
    if (config.telemetry.enabled) await scheduleTelemetryAtBoot(database.db);
    else await cancelTelemetry(database.db);
  });
  await scheduleAtBoot(logger, 'licence', 'the licence expiry check could not be scheduled', () =>
    scheduleLicenseAlertAtBoot(database.db),
  );
  await scheduleAtBoot(
    logger,
    'vulnerabilities',
    'the vulnerability digest could not be scheduled',
    () => scheduleVulnerabilityDigestAtBoot(database.db),
  );
  await scheduleAtBoot(
    logger,
    'vulndb',
    'the vulnerability database check could not be scheduled',
    () => scheduleVulndbAtBoot(database.db),
  );
  // A14: the first start after migration 0028 matches every package again (Trivy's vendor ids).
  await scheduleAtBoot(
    logger,
    'vulnerabilities',
    'the re-check after the upgrade could not be queued',
    () => queueRematchIfCleared(database.db, logger),
  );
  await scheduleAtBoot(logger, 'digest', 'the weekly digest could not be scheduled', () =>
    scheduleDigestAtBoot(database.db),
  );
  await scheduleAtBoot(logger, 'jira', 'the Jira passes could not be scheduled', () =>
    ensureJiraSyncScheduled(database.db),
  );
  await scheduleAtBoot(logger, 'boards', 'the Azure Boards passes could not be scheduled', () =>
    ensureBoardsSyncScheduled(database.db),
  );
  await scheduleAtBoot(logger, 'fixes', 'the fix passes could not be scheduled', () =>
    ensureFixSyncScheduled(database.db),
  );
  await scheduleAtBoot(logger, 'azure-poll', 'the Azure DevOps passes could not be scheduled', () =>
    ensureAzurePollScheduled(database.db),
  );
}

main().catch((err: unknown) => {
  // Never print `err.stack`/`err.message` here: drizzle-orm wraps driver failures in
  // DrizzleQueryError, whose message embeds the failed query and its bind params verbatim, which
  // during bootstrap can include the admin's argon2 hash (task 5 review, ruling S6).
  fail(formatStartupError(err));
});
