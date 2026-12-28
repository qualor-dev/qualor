import { Readable } from 'node:stream';
import { and, eq } from 'drizzle-orm';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteDeps } from '../app';
import type { VulndbSettingsChangedField } from '../audit/catalogue';
import { actorOf } from '../audit/recorder';
import { requireInstanceAdmin } from '../auth/access';
import { decryptSecret, encryptionKey } from '../crypto/secrets';
import type { Executor, Tx } from '../db/client';
import { jobs, vulndbDatasets } from '../db/schema';
import { sendContinue } from '../http/expect-continue';
import { closeAfterRefusal } from '../http/lingering-close';
import { ProblemError } from '../http/problem';
import { isoOrNull } from '../http/schemas';
import { clientAborted } from '../ingest/upload';
import { MALWARE_ECOSYSTEMS } from '../malicious/ecosystems';
import { MALWARE_TYPES, readMaliciousState } from '../malicious/state';
import { isMalwareChecked, malwareListStatus } from '../malicious/status';
import { isMalwareDownloaded } from '../malicious/update';
import { PRIORITY_FEATURE, priorityNotLicensed } from '../vulndb/priority/feature';
import { PRIORITY_FILE_MAX_BYTES } from '../vulndb/priority/parse';
import { readPriorityState, priorityStatus } from '../vulndb/priority/state';
import { storePriorityFile } from '../vulndb/priority/update';
import { enqueueRecheck } from '../vulndb/recheck-queue';
import {
  MAX_EXCLUDED_NAME_LENGTH,
  MAX_EXCLUDED_NAMES,
  OFFICIAL_EPSS_URL,
  OFFICIAL_KEV_URL,
  OFFICIAL_MALICIOUS_URL,
  OFFICIAL_REPOSITORY,
  readVulndbSettings,
  VULNDB_INTERVAL_HOURS,
  VULNDB_PASSWORD_AAD,
  VULNDB_SCANNER_POLICIES,
  VULNDB_REPOSITORY_PATTERN,
  writeVulndbSettings,
  type PriorityDataset,
  type VulndbSettings,
} from '../vulndb/settings';
import { readVulndbState, VULNDB_UPDATE_QUEUE, vulndbStatus } from '../vulndb/state';
import { currentDataset, makeDatasetCurrent, pruneDatasets, storeDataset } from '../vulndb/store';
import { requestVulndbUpdateNow, rescheduleVulndbUpdate } from '../vulndb/update';

const UPLOAD_TYPES = ['application/gzip', 'application/octet-stream'] as const;

const intervalHours = z
  .union([z.literal(1), z.literal(3), z.literal(6), z.literal(12), z.literal(24)])
  .meta({
    description: `Hours between checks for a new database: ${VULNDB_INTERVAL_HOURS.join(', ')}`,
  });

const repository = z
  .string()
  .max(512)
  .regex(VULNDB_REPOSITORY_PATTERN, 'A registry repository with a tag or a sha256 digest')
  .meta({ description: 'host[:port]/path:tag or host[:port]/path@sha256:digest' });

const mirrorUrl = z
  .string()
  .max(2048)
  .refine((value) => {
    try {
      const u = new URL(value);
      return u.protocol === 'https:' && u.username === '' && u.password === '' && u.hash === '';
    } catch {
      return false;
    }
  }, 'An https URL without credentials or a fragment')
  .nullable()
  .optional();

const sourceBody = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('official') }),
  z.strictObject({
    kind: z.literal('mirror'),
    repository,
    username: z.string().min(1).max(256).nullable().optional(),
    password: z.string().min(1).max(1_024).nullable().optional().meta({
      description: 'Write-only. A string sets the password, null removes it, absent keeps it',
    }),
    kevUrl: mirrorUrl.meta({
      description: 'Where to download the CISA KEV catalog. Null: the official source',
    }),
    epssUrl: mirrorUrl.meta({
      description: 'Where to download the FIRST EPSS scores. Null: the official source',
    }),
    maliciousUrl: mirrorUrl
      // The paths of its files are appended to it.
      .refine((value) => typeof value !== 'string' || !value.includes('?'), 'A URL without a query')
      .meta({
        description:
          'The address that has <ecosystem>/all.zip and <ecosystem>/modified_id.csv of the OSV data. Null: the official source',
      }),
  }),
  z.strictObject({ kind: z.literal('upload') }),
]);

const scannerPolicy = z.enum(VULNDB_SCANNER_POLICIES).meta({
  description: 'daily: scanners refresh their copy once a day; every: before every scan',
});

const excludedName = z
  .string()
  .min(1)
  .max(MAX_EXCLUDED_NAME_LENGTH)
  .regex(/^[^\s\p{Cc}]+$/u, 'A package name without spaces; * stands for any text');

const settingsBody = z.strictObject({
  enabled: z.boolean().optional(),
  intervalHours: intervalHours.optional(),
  source: sourceBody.optional(),
  scanners: z
    .strictObject({ enabled: z.boolean().optional(), policy: scannerPolicy.optional() })
    .optional()
    .meta({ description: 'Whether scanners take the database from this server, and how often' }),
  maliciousPackages: z
    .strictObject({ enabled: z.boolean().optional() })
    .optional()
    .meta({ description: 'Whether packages are looked up in the list of malicious packages' }),
  registryCheck: z
    .strictObject({
      enabled: z.boolean().optional(),
      exclude: z.array(excludedName).max(MAX_EXCLUDED_NAMES).optional().meta({
        description: 'Package names that are never sent; * stands for any text',
      }),
    })
    .optional()
    .meta({
      description:
        'Whether the names of direct dependencies are looked up at api.deps.dev (off by default)',
    }),
});

const priorityDatasetDto = z.object({
  status: z.enum(['off', 'no_data', 'updating', 'up_to_date', 'stale', 'failed']),
  officialUrl: z.string(),
  source: z.enum(['official', 'mirror', 'upload']).nullable(),
  dataDate: z.string().nullable(),
  storedAt: z.string().nullable(),
  lastCheckAt: z.string().nullable(),
  sizeBytes: z.number().int().nullable(),
  count: z.number().int().nullable(),
  lastError: z.object({ code: z.string(), message: z.string() }).nullable(),
});

const ecosystemDto = z.object({
  type: z.enum(MALWARE_TYPES),
  name: z.string().meta({ description: "The ecosystem's name in the OSV data" }),
  status: z.enum(['off', 'no_data', 'updating', 'up_to_date', 'stale', 'failed']),
  needed: z.boolean().meta({ description: 'An analysed project has packages of this ecosystem' }),
  source: z.enum(['official', 'mirror', 'upload']).nullable(),
  count: z.number().int().nullable().meta({ description: 'Malicious packages in the list' }),
  newestChangeAt: z.string().nullable(),
  loadedAt: z.string().nullable(),
  lastCheckAt: z.string().nullable(),
  lastError: z.object({ code: z.string(), message: z.string() }).nullable(),
});

export const settingsDto = z.object({
  enabled: z.boolean(),
  source: z.object({
    kind: z.enum(['official', 'mirror', 'upload']),
    repository: z.string().optional(),
    username: z.string().nullable().optional(),
    /** A password is stored (never the password itself). */
    passwordSet: z.boolean().optional(),
    /** False when the stored password no longer decrypts (QUALOR_SECRET_KEY changed). */
    passwordReadable: z.boolean().optional(),
    kevUrl: z.string().nullable().optional(),
    epssUrl: z.string().nullable().optional(),
    maliciousUrl: z.string().nullable().optional(),
  }),
  intervalHours,
  scanners: z.object({ enabled: z.boolean(), policy: scannerPolicy }),
  officialRepository: z.string(),
  status: z.enum(['off', 'no_data', 'updating', 'up_to_date', 'stale', 'failed']),
  current: z
    .object({
      builtAt: z.string().nullable(),
      storedAt: z.string().meta({ description: 'When the server stored this dataset' }),
      sizeBytes: z.number().int(),
      source: z.enum(['official', 'mirror', 'upload']),
      digest: z.string(),
    })
    .nullable(),
  uploadMaxBytes: z.number().int().meta({
    description:
      'The largest Trivy database file the server accepts (QUALOR_VULNDB_UPLOAD_MAX_BYTES)',
  }),
  lastCheckAt: z.string().nullable(),
  nextCheckAt: z.string().nullable(),
  lastError: z
    .object({ code: z.string(), message: z.string() })
    .nullable()
    .meta({ description: "The update's last problem: a download, a store or the source" }),
  lastRecheckError: z
    .object({ code: z.string(), message: z.string() })
    .nullable()
    .meta({ description: "The re-check's last problem: DISK or RECHECK_FAILED" }),
  priority: z
    .object({ kev: priorityDatasetDto, epss: priorityDatasetDto })
    .nullable()
    .meta({ description: 'CISA KEV and FIRST EPSS; null without the vuln.priority feature' }),
  maliciousPackages: z.object({
    enabled: z.boolean(),
    officialUrl: z.string(),
    ecosystems: z.array(ecosystemDto),
  }),
  registryCheck: z.object({ enabled: z.boolean(), exclude: z.array(z.string()) }),
  lastRecheck: z
    .object({
      at: z.string(),
      projects: z.number().int(),
      packages: z.number().int(),
      unchecked: z.number().int(),
      givenUp: z
        .object({
          invalid: z.number().int().meta({
            description:
              'Packages whose stored values failed validation, or would give a key over 2 000 bytes, and never reached Trivy',
          }),
          trivyFailed: z
            .number()
            .int()
            .meta({ description: 'Single packages Trivy failed on, or answered too much for' }),
          overBudget: z.number().int().meta({
            description:
              'Packages of organisations past their failure budget for the run, not bisected',
          }),
          unsupported: z.array(z.string()).meta({
            description:
              'Distributions (`<family> <version>`, at most 20) whose release Trivy cannot scan',
          }),
        })
        .optional()
        .meta({ description: 'Of `unchecked`, the packages the re-check gave up, by reason' }),
      durationMs: z.number().int(),
    })
    .nullable(),
});
type SettingsDto = z.infer<typeof settingsDto>;

type MirrorSource = Extract<VulndbSettings['source'], { kind: 'mirror' }>;

/** The mirror's fields a write to a mirror source changed; `was` is the mirror before, if any. */
function mirrorFieldsChanged(
  was: MirrorSource | null,
  now: MirrorSource,
  passwordSent: boolean,
): VulndbSettingsChangedField[] {
  const fields: VulndbSettingsChangedField[] = [];
  if (was?.repository !== now.repository) fields.push('source.repository');
  if ((was?.username ?? null) !== now.username) fields.push('source.username');
  if ((was?.kevUrl ?? null) !== now.kevUrl) fields.push('source.kevUrl');
  if ((was?.epssUrl ?? null) !== now.epssUrl) fields.push('source.epssUrl');
  if ((was?.maliciousUrl ?? null) !== now.maliciousUrl) fields.push('source.maliciousUrl');
  // A password sent (a string) always counts as a change, the same one again too: the stored one
  // is encrypted with a random IV and cannot be compared. Removing one (null, or a move to another
  // host) is a change only when there was one.
  const hadPassword = (was?.passwordEnc ?? null) !== null;
  const dropped = !passwordSent && hadPassword && now.passwordEnc === null;
  if (dropped || (passwordSent && (now.passwordEnc !== null || hadPassword))) {
    fields.push('source.password');
  }
  return fields;
}

/** The `vulndb.file_uploaded` details of a KEV or EPSS upload. */
interface UploadDetails {
  dataset: PriorityDataset;
  sizeBytes: number;
  builtAt: string | null;
}

const errorClass = (err: unknown): string =>
  err instanceof Error ? err.constructor.name : typeof err;

/** 413 TOO_LARGE for a body over `maxBytes`. */
export function tooLargeProblem(maxBytes: number): ProblemError {
  return new ProblemError(413, 'TOO_LARGE', 'The file is too large', {
    detail: `The file is larger than ${maxBytes} bytes`,
  });
}

/** The names of the fields a write changed (never a value), for the audit event and the log. */
function changedFields(
  before: VulndbSettings,
  after: VulndbSettings,
  passwordSent: boolean,
): VulndbSettingsChangedField[] {
  const fields: VulndbSettingsChangedField[] = [];
  if (before.enabled !== after.enabled) fields.push('enabled');
  if (before.intervalHours !== after.intervalHours) fields.push('intervalHours');
  if (before.source.kind !== after.source.kind) fields.push('source.kind');
  if (after.source.kind === 'mirror') {
    const was = before.source.kind === 'mirror' ? before.source : null;
    fields.push(...mirrorFieldsChanged(was, after.source, passwordSent));
  } else if (before.source.kind === 'mirror' && before.source.passwordEnc !== null) {
    // Official or upload keeps no mirror: its stored password is gone.
    fields.push('source.password');
  }
  if (before.scanners.enabled !== after.scanners.enabled) fields.push('scanners.enabled');
  if (before.scanners.policy !== after.scanners.policy) fields.push('scanners.policy');
  if (before.maliciousPackages.enabled !== after.maliciousPackages.enabled) {
    fields.push('maliciousPackages.enabled');
  }
  if (before.registryCheck.enabled !== after.registryCheck.enabled) {
    fields.push('registryCheck.enabled');
  }
  const names = (settings: VulndbSettings) => JSON.stringify(settings.registryCheck.exclude);
  if (names(before) !== names(after)) fields.push('registryCheck.exclude');
  return fields;
}

/** R5: monitoring switched on, or a download source (official or mirror) newly chosen or changed. */
function wantsUpdateNow(
  before: VulndbSettings,
  after: VulndbSettings,
  passwordSent: boolean,
): boolean {
  if (!after.enabled) return false;
  if (!before.enabled) return true;
  // The list of malicious packages switched on, and there is a source to ask for it.
  if (!before.maliciousPackages.enabled && isMalwareDownloaded(after)) return true;
  if (after.source.kind === 'official') return before.source.kind !== 'official';
  if (after.source.kind !== 'mirror') return false;
  if (before.source.kind !== 'mirror') return true;
  // A corrected repository, user or password retries at once instead of after the interval.
  return (
    before.source.repository !== after.source.repository ||
    before.source.username !== after.source.username ||
    before.source.kevUrl !== after.source.kevUrl ||
    before.source.epssUrl !== after.source.epssUrl ||
    before.source.maliciousUrl !== after.source.maliciousUrl ||
    passwordSent
  );
}

const PRIORITY_FILES = {
  kev: 'known_exploited_vulnerabilities.json',
  epss: 'epss_scores-current.csv.gz',
} as const satisfies Record<PriorityDataset, string>;

/** Whether the answers about packages change with the settings alone, so all are re-checked. */
const wantsRecheck = (before: VulndbSettings, after: VulndbSettings): boolean =>
  after.enabled &&
  (!before.enabled || before.maliciousPackages.enabled !== after.maliciousPackages.enabled);

async function maliciousDto(
  db: Executor,
  settings: VulndbSettings,
  isRunning: boolean,
): Promise<SettingsDto['maliciousPackages']> {
  const states = await readMaliciousState(db);
  const isChecked = isMalwareChecked(settings);
  const now = new Date();
  return {
    enabled: settings.maliciousPackages.enabled,
    officialUrl: OFFICIAL_MALICIOUS_URL,
    ecosystems: MALWARE_TYPES.map((type) => {
      const state = states[type];
      // A run checks only the lists that some project needs.
      const needed = state.requestedAt !== null || state.loadedAt !== null;
      return {
        type,
        name: MALWARE_ECOSYSTEMS[type].osv,
        status: malwareListStatus(state, { isChecked, isRunning: isRunning && needed, now }),
        needed,
        source: state.source,
        count: state.count,
        newestChangeAt: state.cursor,
        loadedAt: state.loadedAt,
        lastCheckAt: state.lastCheckAt,
        lastError: state.lastError,
      };
    }),
  };
}

/** The settings and the status, as every route of these plugins answers them. */
export function vulndbDto(deps: RouteDeps): () => Promise<SettingsDto> {
  return async () => {
    const settings = await readVulndbSettings(deps.db);
    const state = await readVulndbState(deps.db);
    const current = await currentDataset(deps.db, state);
    const [running] = await deps.db
      .select({ id: jobs.id })
      .from(jobs)
      .where(and(eq(jobs.queue, VULNDB_UPDATE_QUEUE), eq(jobs.status, 'running')))
      .limit(1);
    let source: SettingsDto['source'] = { kind: settings.source.kind };
    if (settings.source.kind === 'mirror') {
      const { passwordEnc, username } = settings.source;
      source = {
        kind: 'mirror',
        repository: settings.source.repository,
        username,
        passwordSet: passwordEnc !== null,
        passwordReadable:
          passwordEnc === null ||
          decryptSecret(encryptionKey(deps.config.secretKey), passwordEnc, VULNDB_PASSWORD_AAD) !==
            null,
        kevUrl: settings.source.kevUrl,
        epssUrl: settings.source.epssUrl,
        maliciousUrl: settings.source.maliciousUrl,
      };
    }
    let priority: SettingsDto['priority'] = null;
    if (deps.edition.limits().vulnerabilities.priority) {
      const states = await readPriorityState(deps.db);
      const now = new Date();
      const one = (dataset: PriorityDataset) => {
        const s = states[dataset];
        return {
          status: priorityStatus(dataset, s, {
            enabled: settings.enabled,
            running: running !== undefined,
            now,
          }),
          officialUrl: dataset === 'kev' ? OFFICIAL_KEV_URL : OFFICIAL_EPSS_URL,
          source: s.source,
          dataDate: s.dataDate,
          storedAt: s.storedAt,
          lastCheckAt: s.lastCheckAt,
          sizeBytes: s.sizeBytes,
          count: s.count,
          lastError: s.lastError,
        };
      };
      priority = { kev: one('kev'), epss: one('epss') };
    }
    return {
      enabled: settings.enabled,
      source,
      intervalHours: settings.intervalHours,
      scanners: settings.scanners,
      officialRepository: OFFICIAL_REPOSITORY,
      status: vulndbStatus(settings, state, current, running !== undefined),
      current:
        current === null
          ? null
          : {
              builtAt: isoOrNull(current.builtAt),
              storedAt: current.createdAt.toISOString(),
              sizeBytes: current.sizeBytes,
              source: current.source,
              digest: current.digest,
            },
      uploadMaxBytes: deps.config.vulndb.uploadMaxBytes,
      lastCheckAt: state.lastCheckAt,
      nextCheckAt: state.nextCheckAt,
      lastError: state.lastError,
      lastRecheckError: state.lastRecheckError,
      priority,
      maliciousPackages: await maliciousDto(deps.db, settings, running !== undefined),
      registryCheck: {
        enabled: settings.registryCheck.enabled,
        exclude: [...settings.registryCheck.exclude],
      },
      lastRecheck: state.lastRecheck,
    };
  };
}

export const vulndbRoutes: FastifyPluginAsyncZod<{ deps: RouteDeps }> = async (app, { deps }) => {
  const readDto = vulndbDto(deps);

  app.get(
    '/system/vulnerability-db',
    {
      schema: {
        tags: ['system'],
        summary:
          'The vulnerability database settings and status (instance admins); never the mirror password',
        response: { 200: settingsDto },
      },
    },
    async (request) => {
      requireInstanceAdmin(request);
      return readDto();
    },
  );

  app.put(
    '/system/vulnerability-db',
    {
      schema: {
        tags: ['system'],
        summary:
          'Change the vulnerability database settings (instance admins); the mirror password is write-only: a string sets it, null removes it, absent keeps it; a password sent always counts as a change: the stored one cannot be compared',
        body: settingsBody,
        response: { 200: settingsDto },
      },
    },
    async (request) => {
      const principal = requireInstanceAdmin(request);
      const body = request.body;
      const passwordSent = body.source?.kind === 'mirror' && body.source.password !== undefined;
      const {
        fields: changed,
        before,
        after,
      } = await deps.db.transaction(async (tx) => {
        const { before, after } = await writeVulndbSettings(
          tx,
          {
            ...(body.enabled === undefined ? {} : { enabled: body.enabled }),
            ...(body.intervalHours === undefined ? {} : { intervalHours: body.intervalHours }),
            ...(body.source === undefined ? {} : { source: body.source }),
            ...(body.scanners === undefined ? {} : { scanners: body.scanners }),
            ...(body.maliciousPackages === undefined
              ? {}
              : { maliciousPackages: body.maliciousPackages }),
            ...(body.registryCheck === undefined ? {} : { registryCheck: body.registryCheck }),
          },
          deps.config.secretKey,
        );
        const fields = changedFields(before, after, passwordSent);
        await deps.audit.record(tx, actorOf(request), [
          {
            action: 'vulndb.settings_updated',
            target: { type: 'vulndb_settings', id: 'vulndb' },
            details: { changed: fields },
          },
        ]);
        // R5: switched on, every tracked target is re-checked against the data there is; so it is
        // when the list of malicious packages is switched on or off. Last in the transaction:
        // enqueueRecheck holds a global lock until the commit.
        if (wantsRecheck(before, after)) await enqueueRecheck(tx, { all: true });
        return { fields, before, after };
      });
      request.log.info({ userId: principal.user.id, fields: changed }, 'vulndb settings changed');
      // After the commit, so never a 500: the settings are stored, and the reaper's
      // ensureVulndbScheduled puts back a run that is missing.
      try {
        // R5: switching monitoring on, or pointing it at another source, fetches data now rather
        // than at the next scheduled check.
        if (wantsUpdateNow(before, after, passwordSent)) await requestVulndbUpdateNow(deps.db);
        // M4: a new interval counts from the last check, not from the run already waiting.
        else if (before.intervalHours !== after.intervalHours) {
          await rescheduleVulndbUpdate(deps.db);
        }
      } catch (err) {
        request.log.warn({ errorClass: errorClass(err) }, 'vulndb update not scheduled');
      }
      return readDto();
    },
  );
  app.post(
    '/system/vulnerability-db/update',
    {
      schema: {
        tags: ['system'],
        summary:
          'Check for a new vulnerability database now (instance admins); the check runs in the background; pressed during a check, it queues one more check after it. After a failed re-check, every tracked target is re-checked too',
        response: { 202: settingsDto },
      },
    },
    async (request, reply) => {
      const principal = requireInstanceAdmin(request);
      // One transaction, so a failed audit queues nothing: LOCKS.vulndbSchedule, then
      // LOCKS.vulnerabilityRecheck (enqueueRecheck, last).
      const queued = await deps.db.transaction(async (tx) => {
        const moved = await requestVulndbUpdateNow(tx);
        // R19: a failed re-check is tried again too, whatever the source: an unchanged download
        // queues none, and an uploaded file is never downloaded.
        const retry = (await readVulndbState(tx)).lastRecheckError !== null;
        await deps.audit.record(tx, actorOf(request), [
          {
            action: 'vulndb.update_requested',
            target: { type: 'vulndb_settings', id: 'vulndb' },
            details: {},
          },
        ]);
        if (retry) await enqueueRecheck(tx, { all: true });
        return moved;
      });
      request.log.info({ userId: principal.user.id, queued }, 'vulndb update requested');
      return reply.code(202).send(await readDto());
    },
  );
};

/**
 * The three file uploads, in a plugin of their own (routes/index.ts registers it): the raw-stream
 * parsers stay in its encapsulation context, so the settings PUT keeps the default 415 for them.
 */
export const vulndbUploadRoutes: FastifyPluginAsyncZod<{ deps: RouteDeps }> = async (
  app,
  { deps },
) => {
  const readDto = vulndbDto(deps);

  // The upload is handed to the handler as the raw request stream; storeDataset enforces the
  // limit. Scoped to this plugin: no other route sees these content types.
  for (const type of UPLOAD_TYPES) {
    app.addContentTypeParser(type, (_request, payload, done) => {
      done(null, payload);
    });
  }

  app.put(
    '/system/vulnerability-db/file',
    {
      // Fastify's own body limit would answer 413 BODY_TOO_LARGE before the route's own
      // TOO_LARGE; the route enforces config.vulndb.uploadMaxBytes itself.
      bodyLimit: Number.MAX_SAFE_INTEGER,
      config: {
        deferContinue: true,
        openapi: {
          problems: [403, 413, 415, 422],
          problemDescriptions: {
            403: 'instance admins only',
            413: 'TOO_LARGE: the file is over QUALOR_VULNDB_UPLOAD_MAX_BYTES (default 1 GiB)',
            422: 'INVALID_DATABASE: the file is not a usable Trivy database, or the upload expired; `detail` says why',
          },
          requestBody: {
            required: true,
            description:
              'The Trivy database archive (db.tar.gz) as downloaded, at most QUALOR_VULNDB_UPLOAD_MAX_BYTES (default 1 GiB).',
            content: Object.fromEntries(
              UPLOAD_TYPES.map((type) => [type, { schema: { type: 'string', format: 'binary' } }]),
            ),
          },
        },
      },
      schema: {
        tags: ['system'],
        summary:
          'Upload a vulnerability database file, db.tar.gz (instance admins); it becomes the current database',
        response: { 200: settingsDto },
      },
      // Before any body is read (and without a 100 Continue): only an instance admin sending one
      // of the two raw-stream types gets as far as the parser. Any other type has a buffering
      // parser, which the route-wide bodyLimit would not stop.
      preParsing: async (request, reply, payload) => {
        requireInstanceAdmin(request);
        const mime = request.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
        if (!UPLOAD_TYPES.some((type) => type === mime)) {
          throw new ProblemError(
            415,
            'UNSUPPORTED_MEDIA_TYPE',
            'Send the database file as application/gzip or application/octet-stream',
          );
        }
        return payload;
      },
      onSend: async (request, reply, payload) => {
        closeAfterRefusal(request, reply, deps.config.vulndb.uploadMaxBytes);
        return payload;
      },
    },
    async (request, reply) => {
      const principal = requireInstanceAdmin(request);
      const maxBytes = deps.config.vulndb.uploadMaxBytes;
      if (!(request.body instanceof Readable)) {
        throw new ProblemError(
          415,
          'UNSUPPORTED_MEDIA_TYPE',
          'Send the database file as application/gzip or application/octet-stream',
        );
      }
      const declared = Number(request.headers['content-length']);
      if (Number.isFinite(declared) && declared > maxBytes) throw tooLargeProblem(maxBytes);
      sendContinue(request, reply);
      const stored = await storeDataset(deps.db, {
        kind: 'trivy',
        source: 'upload',
        chunks: request.body as AsyncIterable<Buffer>,
        maxBytes,
        logger: request.log,
      });
      if ('problem' in stored) {
        if (stored.problem.code === 'TOO_LARGE') throw tooLargeProblem(maxBytes);
        // The client hung up mid-upload: routine, and no file to judge. Only the response tells:
        // a request is destroyed after a read to its end, or when the store stops reading early.
        if (stored.problem.code === 'STREAM_FAILED' && reply.raw.destroyed) {
          request.log.debug({ userId: principal.user.id }, 'vulndb upload aborted by the client');
          throw clientAborted();
        }
        throw new ProblemError(422, 'INVALID_DATABASE', 'The file is not a usable database', {
          detail: stored.problem.message,
        });
      }
      const { dataset } = stored;
      // One transaction, so a failed audit leaves the dataset not current and queues no re-check:
      // LOCKS.vulndbState, then LOCKS.vulnerabilityRecheck (enqueueRecheck, last).
      try {
        await deps.db.transaction(async (tx) => {
          if (!(await makeDatasetCurrent(tx, dataset.id))) {
            throw new ProblemError(422, 'INVALID_DATABASE', 'The file is not a usable database', {
              detail:
                'The upload expired before it was stored, because it took too long. Upload the file again',
            });
          }
          await deps.audit.record(tx, actorOf(request), [
            {
              action: 'vulndb.file_uploaded',
              target: { type: 'vulndb_settings', id: 'vulndb' },
              details: { sizeBytes: dataset.sizeBytes, builtAt: isoOrNull(dataset.builtAt) },
            },
          ]);
          await enqueueRecheck(tx, { all: true });
        });
      } catch (err) {
        // Not made current, so it goes now, as storeDataset's own cleanup does: left `ready`, a
        // prune would keep it as the newest fallback and scanners would be offered it.
        await deps.db
          .delete(vulndbDatasets)
          .where(eq(vulndbDatasets.id, dataset.id))
          .catch((deleteErr: unknown) => {
            request.log.warn(
              { component: 'vulndb', errorClass: errorClass(deleteErr) },
              'a vulnerability dataset that was not kept could not be deleted',
            );
          });
        throw err;
      }
      // After the re-check is queued, and never a 500: an old dataset left now goes with the next.
      try {
        await pruneDatasets(deps.db);
      } catch (err) {
        request.log.warn(
          { errorClass: errorClass(err) },
          'old vulnerability datasets were not pruned',
        );
      }
      request.log.info(
        { userId: principal.user.id, sizeBytes: dataset.sizeBytes },
        'vulndb file uploaded',
      );
      return readDto();
    },
  );

  const priorityTypeMessage = 'Send the file as application/gzip or application/octet-stream';
  // One factory for both routes. The routes themselves are written out below, so that the route
  // sweep (test/route-source.ts) finds each with its rule.
  const priorityUpload = (dataset: PriorityDataset) => {
    const maxBytes = PRIORITY_FILE_MAX_BYTES;
    const label = dataset === 'kev' ? 'CISA KEV catalog' : 'FIRST EPSS scores';
    const options = {
      bodyLimit: Number.MAX_SAFE_INTEGER,
      config: {
        deferContinue: true,
        openapi: {
          problems: [403, 413, 415, 422],
          problemDescriptions: {
            403: `FEATURE_NOT_LICENSED: the enterprise feature ${PRIORITY_FEATURE} is not active`,
            413: `TOO_LARGE: the body is over ${maxBytes} bytes, or the unpacked file is over its cap or has too many entries; \`detail\` says which`,
            422: 'INVALID_DATA: the file is not a usable catalog or score file; `detail` says why',
          },
          requestBody: {
            required: true,
            description: `The ${label} (${PRIORITY_FILES[dataset]}) as downloaded, gzipped or plain, at most 32 MiB. Needs the ${PRIORITY_FEATURE} feature.`,
            content: Object.fromEntries(
              UPLOAD_TYPES.map((type) => [type, { schema: { type: 'string', format: 'binary' } }]),
            ),
          },
        },
      },
      schema: {
        tags: ['system'],
        summary: `Upload the ${label}, ${PRIORITY_FILES[dataset]} (instance admins); needs vuln.priority`,
        response: { 200: settingsDto },
      },
      // Admin, then the feature, then the type: all before any body is read.
      preParsing: async (request: FastifyRequest, _reply: FastifyReply, payload: Readable) => {
        requireInstanceAdmin(request);
        if (!deps.edition.limits().vulnerabilities.priority) throw priorityNotLicensed();
        const mime = request.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
        if (!UPLOAD_TYPES.some((type) => type === mime)) {
          throw new ProblemError(415, 'UNSUPPORTED_MEDIA_TYPE', priorityTypeMessage);
        }
        return payload;
      },
      onSend: async (request: FastifyRequest, reply: FastifyReply, payload: unknown) => {
        closeAfterRefusal(request, reply, maxBytes);
        return payload;
      },
    };
    /** Reads and stores the file; `onStored` (the audit) runs last in the store's transaction. */
    const handle = async (
      request: FastifyRequest,
      reply: FastifyReply,
      userId: string,
      onStored: (tx: Tx, details: UploadDetails) => Promise<void>,
    ): Promise<void> => {
      if (!deps.edition.limits().vulnerabilities.priority) throw priorityNotLicensed();
      if (!(request.body instanceof Readable)) {
        throw new ProblemError(415, 'UNSUPPORTED_MEDIA_TYPE', priorityTypeMessage);
      }
      const declared = Number(request.headers['content-length']);
      if (Number.isFinite(declared) && declared > maxBytes) throw tooLargeProblem(maxBytes);
      sendContinue(request, reply);
      const chunks: Buffer[] = [];
      let total = 0;
      for await (const chunk of request.body as AsyncIterable<Buffer>) {
        total += chunk.length;
        if (total > maxBytes) throw tooLargeProblem(maxBytes);
        chunks.push(chunk);
      }
      const stored = await storePriorityFile(deps.db, {
        dataset,
        body: Buffer.concat(chunks),
        source: 'upload',
        validators: { etag: null, lastModified: null, url: null },
        now: new Date(),
        logger: request.log,
        inTransaction: (tx, state) =>
          onStored(tx, { dataset, sizeBytes: state.sizeBytes ?? total, builtAt: state.dataDate }),
      });
      if ('problem' in stored) {
        // The body fit; the parser refused its inflated size or its entry count, and says which.
        const [status, code, title] =
          stored.problem.code === 'TOO_LARGE'
            ? ([413, 'TOO_LARGE', 'The file is too large'] as const)
            : ([422, 'INVALID_DATA', 'The file is not usable'] as const);
        throw new ProblemError(status, code, title, { detail: stored.problem.message });
      }
      request.log.info({ userId, dataset, sizeBytes: total }, 'vulndb priority file uploaded');
    };
    return { options, handle };
  };

  const audit = (executor: Executor, request: FastifyRequest, details: UploadDetails) =>
    deps.audit.record(executor, actorOf(request), [
      {
        action: 'vulndb.file_uploaded',
        target: { type: 'vulndb_settings', id: 'vulndb' },
        details,
      },
    ]);

  const kev = priorityUpload('kev');
  const epss = priorityUpload('epss');

  app.put('/system/vulnerability-db/file/kev', kev.options, async (request, reply) => {
    const principal = requireInstanceAdmin(request);
    await kev.handle(request, reply, principal.user.id, (tx, details) =>
      audit(tx, request, details),
    );
    return readDto();
  });
  app.put('/system/vulnerability-db/file/epss', epss.options, async (request, reply) => {
    const principal = requireInstanceAdmin(request);
    await epss.handle(request, reply, principal.user.id, (tx, details) =>
      audit(tx, request, details),
    );
    return readDto();
  });
};
