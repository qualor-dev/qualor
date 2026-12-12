import { Readable } from 'node:stream';
import {
  SBOM_MAX_JSON_CONTAINERS,
  SBOM_MAX_JSON_KEYS,
  SBOM_MAX_JSON_VALUES,
  type SbomInventory,
} from '@qualor/shared';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteDeps } from '../app';
import { actorOf, type AuditActorContext, type AuditRecorder } from '../audit/recorder';
import { accessOf, requirePrincipal } from '../auth/access';
import { sendContinue } from '../http/expect-continue';
import { closeAfterRefusal } from '../http/lingering-close';
import type { RouteOpenApi } from '../http/openapi';
import { ProblemError, validationFailed } from '../http/problem';
import { TransferSlots } from '../ingest/upload';
import { PROJECT_KEY_PATTERN } from '../patterns';
import { projectForBomUpload, type BomProjectResolution } from '../projects/access';
import { ensureProjectInOrganization } from '../projects/ensure';
import { gzipOf, parseSbomText, storeSbomVersion } from '../sbom/ingest';
import {
  DT_JSON_BODY_MAX_BYTES,
  DT_MULTIPART_BODY_MAX_BYTES,
  parseMultipartBoundary,
  readJsonBom,
  readMultipartBom,
  type DtBomPayload,
} from '../sbom/multipart';
import { SBOM_BODY_MAX_BYTES, sbomLabel, sbomTooLarge } from '../sbom/upload';

export const dtBomUploadAnswerSchema = z.object({ token: z.uuid() });
export const dtBomTokenStatusSchema = z.object({ processing: z.literal(false) });

const BOM_HEADERS: NonNullable<RouteOpenApi['headers']> = [
  {
    in: 'header',
    name: 'Content-Encoding',
    required: false,
    description: 'Send `gzip` for a gzipped body; without it the body is plain.',
    schema: { type: 'string', enum: ['gzip'] },
  },
  {
    in: 'header',
    name: 'Expect',
    required: false,
    description:
      'Send `100-continue` to have authentication, media type, encoding, declared length, and upload slots checked before the body is sent.',
    schema: { type: 'string', enum: ['100-continue'] },
  },
];

const BOM_SECURITY = [{ apiKey: [] }, { bearer: [] }] as const;

const PROJECT_KEY_MESSAGE =
  'projectName must be 1–255 characters of A-Z, a-z, 0-9, ., _, /, :, or -';

function bomOpenApi(opts: {
  mediaType: 'multipart/form-data' | 'application/json';
  maxBodyBytes: number;
  bodyDescription: string;
  bodySchema: Record<string, unknown>;
  unsupportedType: string;
  extraSbomInvalid?: string;
  extra422: string;
}): RouteOpenApi {
  const sbomInvalidSuffix = opts.extraSbomInvalid ? `, ${opts.extraSbomInvalid}` : '';
  return {
    problems: [404, 409, 413, 415, 422, 503],
    problemDescriptions: {
      404: 'PROJECT_NOT_FOUND: no such project, one the caller cannot see, or a project token of another project',
      409: 'ORGANIZATION_REQUIRED: autoCreate needs an organization and the caller can create projects in more than one; PROJECT_KEY_TAKEN: projectName belongs to a project in another organization; VERSION_LABEL_TAKEN: a tag scan made the version of this label; upload the image SBOM to a project of its own, with the same label',
      413: `SBOM_TOO_LARGE: the body is over ${opts.maxBodyBytes} bytes (also by its declared Content-Length, before 100 Continue), the bom is over ${SBOM_BODY_MAX_BYTES} bytes, or the SBOM holds more than ${SBOM_MAX_JSON_CONTAINERS} JSON objects and arrays, ${SBOM_MAX_JSON_VALUES} JSON keys and values or ${SBOM_MAX_JSON_KEYS} distinct JSON keys`,
      415: `UNSUPPORTED_MEDIA_TYPE: ${opts.unsupportedType}; UNSUPPORTED_ENCODING: a Content-Encoding other than gzip`,
      422: `VERSION_LABEL_INVALID: \`projectVersion\` over 100 characters, or absent/blank while the SBOM names no version (or its version is over 100 characters); SBOM_INVALID: not gzip as Content-Encoding says${sbomInvalidSuffix}, not UTF-8, not JSON (SPDX tag-value included), neither CycloneDX nor SPDX, or a field of the wrong shape (\`detail\` names its JSON path); SBOM_FORMAT_UNSUPPORTED: CycloneDX XML, SPDX 3, an attestation or a version outside CycloneDX 1.2–1.7 and SPDX 2.2–2.3 (\`detail\` says what to export); SBOM_TOO_MANY_PACKAGES: over 50 000 packages; SBOM_MULTIPLE_OS: more than one operating system; VALIDATION_FAILED: ${opts.extra422}`,
      503: 'UPLOADS_BUSY: the upload slots are taken, or another SBOM is being read; see Retry-After',
    },
    requestBody: {
      required: true,
      description: opts.bodyDescription,
      content: { [opts.mediaType]: { schema: opts.bodySchema } },
    },
    headers: BOM_HEADERS,
  };
}

function validateDtBomMetadata(payload: DtBomPayload): void {
  if (payload.project !== undefined && !z.uuid().safeParse(payload.project).success) {
    throw validationFailed([{ path: 'body.project', message: 'Invalid UUID' }]);
  }
  if (
    payload.project === undefined &&
    payload.projectName !== undefined &&
    !PROJECT_KEY_PATTERN.test(payload.projectName)
  ) {
    throw new ProblemError(422, 'VALIDATION_FAILED', 'Request validation failed', {
      detail: PROJECT_KEY_MESSAGE,
      errors: [{ path: 'body.projectName', message: PROJECT_KEY_MESSAGE }],
    });
  }
  // Ruling R4: a given label is judged before parsing the SBOM; an absent one waits for the SBOM's.
  if (payload.projectVersion !== undefined) sbomLabel(payload.projectVersion, null);
}

async function persistResolvedBom(opts: {
  deps: RouteDeps;
  audit: AuditRecorder;
  actor: AuditActorContext;
  resolution: BomProjectResolution;
  label: string;
  inventory: SbomInventory;
}): Promise<string> {
  const { deps, audit, actor, resolution, label, inventory } = opts;
  const project =
    resolution.kind === 'create'
      ? (
          await ensureProjectInOrganization(deps.db, {
            organizationId: resolution.organizationId,
            key: resolution.key,
            name: resolution.key,
            mainBranchName: 'main',
            createdBy: { audit, actor },
          })
        ).project
      : resolution.project;
  const stored = await storeSbomVersion({
    db: deps.db,
    audit,
    actor,
    project,
    label,
    inventory,
  });
  return stored.version.id;
}

async function runDtBomUpload(opts: {
  request: FastifyRequest;
  reply: FastifyReply;
  slots: TransferSlots;
  parses: TransferSlots;
  maxBodyBytes: number;
  readPayload: (gzip: boolean) => Promise<DtBomPayload>;
  resolveProject: (target: {
    projectId?: string;
    projectName?: string;
    autoCreate: boolean;
  }) => Promise<BomProjectResolution>;
  persist: (
    resolution: BomProjectResolution,
    label: string,
    inventory: SbomInventory,
  ) => Promise<string>;
}): Promise<string> {
  const { request, reply, slots, parses, maxBodyBytes, readPayload, resolveProject, persist } =
    opts;
  const gzip = gzipOf(request.headers['content-encoding']);
  const declared = Number(request.headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBodyBytes) {
    throw sbomTooLarge(`The body is larger than ${maxBodyBytes} bytes.`);
  }
  slots.take();
  try {
    let resolution: BomProjectResolution;
    let inventory: SbomInventory;
    let label: string;
    parses.take();
    try {
      sendContinue(request, reply);
      let payload: DtBomPayload;
      try {
        payload = await readPayload(gzip);
      } catch (err) {
        if (err instanceof ProblemError && err.code === 'CLIENT_ABORTED') {
          request.log.debug({ err }, 'client aborted the BOM upload');
        }
        throw err;
      }
      validateDtBomMetadata(payload);
      resolution = await resolveProject({
        projectId: payload.project,
        projectName: payload.projectName,
        autoCreate: payload.autoCreate,
      });
      inventory = parseSbomText(payload.bomText);
      label = sbomLabel(payload.projectVersion, inventory.subjectVersion);
    } finally {
      parses.release();
    }
    return await persist(resolution, label, inventory);
  } finally {
    slots.release();
  }
}

/**
 * Dependency-Track compatible `/api/v1/bom` routes in an isolated Fastify plugin: its raw-stream
 * body parsers stay in its encapsulation context, and `allowApiKeyHeader` opens `X-Api-Key` only
 * on these routes.
 */
export const dependencyTrackBomRoutes: FastifyPluginAsyncZod<{
  deps: RouteDeps;
  uploadSlots?: TransferSlots;
  parseSlots?: TransferSlots;
}> = async (app, { deps, uploadSlots, parseSlots }) => {
  app.removeAllContentTypeParsers();
  for (const type of ['multipart/form-data', 'application/json', '*']) {
    app.addContentTypeParser(type, (_request, payload, done) => {
      done(null, payload);
    });
  }
  const slots = uploadSlots ?? new TransferSlots(deps.config.maxConcurrentUploads);
  const parses = parseSlots ?? new TransferSlots(1);

  app.post(
    '/api/v1/bom',
    {
      bodyLimit: Number.MAX_SAFE_INTEGER,
      config: {
        allowApiKeyHeader: true,
        deferContinue: true,
        openapi: bomOpenApi({
          mediaType: 'multipart/form-data',
          maxBodyBytes: DT_MULTIPART_BODY_MAX_BYTES,
          bodyDescription:
            'Dependency-Track multipart BOM upload: CycloneDX JSON 1.2–1.7 or SPDX 2.2–2.3 JSON in the `bom` form part, with optional `project` (UUID), `projectName`, `projectVersion`, and `autoCreate` fields.',
          bodySchema: {
            type: 'object',
            required: ['bom'],
            properties: {
              project: { type: 'string', format: 'uuid' },
              projectName: { type: 'string' },
              projectVersion: { type: 'string' },
              autoCreate: { type: 'string', enum: ['true', 'false'] },
              bom: { type: 'string', format: 'binary' },
            },
          },
          unsupportedType: 'another Content-Type (send multipart/form-data with a boundary)',
          extra422:
            'invalid multipart body, missing bom or project/projectName, invalid project UUID / projectName key / autoCreate, NUL or lone surrogates',
        }),
      },
      schema: {
        tags: ['versions'],
        summary: 'Upload an SBOM using the Dependency-Track multipart BOM endpoint',
        security: [...BOM_SECURITY],
        response: { 200: dtBomUploadAnswerSchema },
      },
      onSend: async (request, reply, payload) => {
        closeAfterRefusal(request, reply, DT_MULTIPART_BODY_MAX_BYTES);
        return payload;
      },
    },
    async (request, reply) => {
      const principal = requirePrincipal(request);
      const boundary = parseMultipartBoundary(request.headers['content-type']);
      if (!boundary || !(request.body instanceof Readable)) {
        throw new ProblemError(
          415,
          'UNSUPPORTED_MEDIA_TYPE',
          'Send the BOM upload as multipart/form-data with a boundary',
        );
      }
      const body = request.body;
      const token = await runDtBomUpload({
        request,
        reply,
        slots,
        parses,
        maxBodyBytes: DT_MULTIPART_BODY_MAX_BYTES,
        readPayload: (gzip) => readMultipartBom(body, { boundary, gzip }),
        resolveProject: (target) => projectForBomUpload(accessOf(deps), principal, target),
        persist: (resolution, label, inventory) =>
          persistResolvedBom({
            deps,
            audit: deps.audit,
            actor: actorOf(request),
            resolution,
            label,
            inventory,
          }),
      });
      return reply.code(200).send({ token });
    },
  );

  app.put(
    '/api/v1/bom',
    {
      bodyLimit: Number.MAX_SAFE_INTEGER,
      config: {
        allowApiKeyHeader: true,
        deferContinue: true,
        openapi: bomOpenApi({
          mediaType: 'application/json',
          maxBodyBytes: DT_JSON_BODY_MAX_BYTES,
          bodyDescription:
            'Dependency-Track JSON BOM upload: base64-encoded CycloneDX JSON 1.2–1.7 or SPDX 2.2–2.3 JSON in `bom`, with optional `project` (UUID), `projectName`, `projectVersion`, and `autoCreate` fields.',
          bodySchema: {
            type: 'object',
            required: ['bom'],
            properties: {
              project: { type: 'string', format: 'uuid' },
              projectName: { type: 'string' },
              projectVersion: { type: 'string' },
              autoCreate: { type: 'boolean' },
              bom: {
                type: 'string',
                format: 'byte',
                description: 'Base64-encoded CycloneDX or SPDX JSON SBOM',
              },
            },
          },
          unsupportedType: 'another Content-Type (send application/json)',
          extraSbomInvalid: 'invalid base64 bom',
          extra422:
            'invalid JSON body or field types, missing bom or project/projectName, invalid project UUID / projectName key / autoCreate, NUL or lone surrogates',
        }),
      },
      schema: {
        tags: ['versions'],
        summary: 'Upload an SBOM using the Dependency-Track JSON BOM endpoint',
        security: [...BOM_SECURITY],
        response: { 200: dtBomUploadAnswerSchema },
      },
      onSend: async (request, reply, payload) => {
        closeAfterRefusal(request, reply, DT_JSON_BODY_MAX_BYTES);
        return payload;
      },
    },
    async (request, reply) => {
      const principal = requirePrincipal(request);
      const mime = request.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
      if (mime !== 'application/json' || !(request.body instanceof Readable)) {
        throw new ProblemError(
          415,
          'UNSUPPORTED_MEDIA_TYPE',
          'Send the BOM upload as application/json',
        );
      }
      const body = request.body;
      const token = await runDtBomUpload({
        request,
        reply,
        slots,
        parses,
        maxBodyBytes: DT_JSON_BODY_MAX_BYTES,
        readPayload: (gzip) => readJsonBom(body, { gzip }),
        resolveProject: (target) => projectForBomUpload(accessOf(deps), principal, target),
        persist: (resolution, label, inventory) =>
          persistResolvedBom({
            deps,
            audit: deps.audit,
            actor: actorOf(request),
            resolution,
            label,
            inventory,
          }),
      });
      return reply.code(200).send({ token });
    },
  );

  app.get(
    '/api/v1/bom/token/:uuid',
    {
      config: { allowApiKeyHeader: true },
      schema: {
        tags: ['versions'],
        summary:
          'Check Dependency-Track BOM processing status (always complete; Qualor ingests synchronously)',
        security: [...BOM_SECURITY],
        params: z.strictObject({ uuid: z.uuid() }),
        response: { 200: dtBomTokenStatusSchema },
      },
    },
    async (request) => {
      requirePrincipal(request);
      return { processing: false as const };
    },
  );
};
