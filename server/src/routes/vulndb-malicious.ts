import { Readable } from 'node:stream';
import type { FastifyRequest } from 'fastify';
import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteDeps } from '../app';
import { actorOf } from '../audit/recorder';
import { requireInstanceAdmin } from '../auth/access';
import { sendContinue } from '../http/expect-continue';
import { closeAfterRefusal } from '../http/lingering-close';
import { ProblemError } from '../http/problem';
import { clientAborted } from '../ingest/upload';
import { isMalwareType, type MalwareType } from '../malicious/ecosystems';
import { MALWARE_TYPES } from '../malicious/state';
import { storeMalwareUpload } from '../malicious/upload';
import { settingsDto, tooLargeProblem, vulndbDto } from './vulndb';

const ZIP_TYPES = ['application/zip', 'application/octet-stream'] as const;

const params = z.object({
  type: z.string().meta({ description: `The ecosystem: ${MALWARE_TYPES.join(', ')}` }),
});

const wrongType = () =>
  new ProblemError(
    415,
    'UNSUPPORTED_MEDIA_TYPE',
    'Send the file as application/zip or application/octet-stream',
  );

/** The ecosystem in the path; 404 for any other. */
function typeOf(request: FastifyRequest): MalwareType {
  const { type } = params.parse(request.params);
  if (!isMalwareType(type)) {
    throw new ProblemError(404, 'ECOSYSTEM_NOT_FOUND', 'Unknown ecosystem', {
      detail: `Lists of malicious packages exist for ${MALWARE_TYPES.join(', ')}`,
    });
  }
  return type;
}

/**
 * The upload of a list of malicious packages, for a server that downloads nothing. In a plugin of
 * its own (routes/index.ts), so its raw-stream parsers reach no other route.
 */
export const maliciousUploadRoutes: FastifyPluginAsyncZod<{ deps: RouteDeps }> = async (
  app,
  { deps },
) => {
  const readDto = vulndbDto(deps);
  const maxBytes = deps.config.vulndb.uploadMaxBytes;
  for (const type of ZIP_TYPES) {
    app.addContentTypeParser(type, (_request, payload, done) => {
      done(null, payload);
    });
  }

  app.put(
    '/system/vulnerability-db/file/malicious/:type',
    {
      // The route enforces the limit itself, with its own TOO_LARGE.
      bodyLimit: Number.MAX_SAFE_INTEGER,
      config: {
        deferContinue: true,
        openapi: {
          problems: [403, 404, 413, 415, 422, 507],
          problemDescriptions: {
            403: 'instance admins only',
            404: 'ECOSYSTEM_NOT_FOUND: there is no list for this ecosystem',
            413: 'TOO_LARGE: the file, or what is packed in it, is too large; `detail` says which',
            422: 'INVALID_DATA: the file is not a list of malicious packages of this ecosystem; `detail` says why',
            507: 'DISK: the server cannot write the file to QUALOR_VULNDB_DIR',
          },
          requestBody: {
            required: true,
            description:
              'The file all.zip of the ecosystem from the OSV data, as downloaded, at most QUALOR_VULNDB_UPLOAD_MAX_BYTES (default 1 GiB).',
            content: Object.fromEntries(
              ZIP_TYPES.map((type) => [type, { schema: { type: 'string', format: 'binary' } }]),
            ),
          },
        },
      },
      schema: {
        tags: ['system'],
        summary:
          'Upload the list of malicious packages of an ecosystem, all.zip of the OSV data (instance admins); it replaces the list',
        params,
        response: { 200: settingsDto },
      },
      // Before any body is read: the administrator, the ecosystem, the type.
      preParsing: async (request, _reply, payload) => {
        requireInstanceAdmin(request);
        typeOf(request);
        const mime = request.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
        if (!ZIP_TYPES.some((type) => type === mime)) throw wrongType();
        return payload;
      },
      onSend: async (request, reply, payload) => {
        closeAfterRefusal(request, reply, maxBytes);
        return payload;
      },
    },
    async (request, reply) => {
      const principal = requireInstanceAdmin(request);
      const type = typeOf(request);
      if (!(request.body instanceof Readable)) throw wrongType();
      const declared = Number(request.headers['content-length']);
      if (Number.isFinite(declared) && declared > maxBytes) throw tooLargeProblem(maxBytes);
      sendContinue(request, reply);
      const stored = await storeMalwareUpload(
        { db: deps.db, config: deps.config, logger: request.log },
        {
          type,
          chunks: request.body as AsyncIterable<Buffer>,
          maxBytes,
          onStored: (tx, state, sizeBytes) =>
            deps.audit.record(tx, actorOf(request), [
              {
                action: 'vulndb.file_uploaded',
                target: { type: 'vulndb_settings', id: 'vulndb' },
                details: {
                  dataset: 'malicious',
                  ecosystem: type,
                  sizeBytes,
                  builtAt: state.cursor,
                },
              },
            ]),
        },
      );
      if ('problem' in stored) {
        const { code, message: detail } = stored.problem;
        // The client hung up: routine, and no file to judge.
        if (code === 'STREAM_FAILED' && reply.raw.destroyed) throw clientAborted();
        if (code === 'TOO_LARGE') {
          throw new ProblemError(413, 'TOO_LARGE', 'The file is too large', { detail });
        }
        if (code === 'DISK') {
          throw new ProblemError(507, 'DISK', 'The server cannot store the file', { detail });
        }
        throw new ProblemError(422, 'INVALID_DATA', 'The file is not usable', { detail });
      }
      request.log.info(
        { userId: principal.user.id, ecosystem: type, sizeBytes: stored.sizeBytes },
        'list of malicious packages uploaded',
      );
      return readDto();
    },
  );
};
