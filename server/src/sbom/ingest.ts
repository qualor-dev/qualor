/**
 * Shared SBOM ingestion helpers for both `PUT /api/v0/projects/sbom` and the Dependency-Track
 * compatible `/api/v1/bom` routes: encoding negotiation, parser refusal mapping, UTF-8 decoding,
 * and transactional version persistence.
 */
import { parseSbom, type SbomInventory, type SbomRefusal } from '@qualor/shared';
import type { AuditActorContext, AuditRecorder } from '../audit/recorder';
import { projectRefs } from '../audit/refs';
import type { Db } from '../db/client';
import type { ProjectVersionRow } from '../db/schema';
import { ProblemError } from '../http/problem';
import { malwareTypesOf } from '../malicious/ecosystems';
import { requestMissingEcosystems } from '../malicious/request';
import { upsertVersion } from '../versions/store';
import { enqueueRecheck } from '../vulnerabilities/recheck';
import { monitoringOn } from '../vulnerabilities/targets';
import { decodeSbomUtf8, readSbomText, toVersionEntries } from './upload';

export { decodeSbomUtf8 };

/** The longest `detail` a refusal of the parser carries (its messages are bounded already). */
const DETAIL_MAX_CHARS = 2_000;

const TITLES: Record<SbomRefusal['code'], string> = {
  SBOM_INVALID: 'The SBOM cannot be read',
  SBOM_FORMAT_UNSUPPORTED: 'The SBOM format is not supported',
  SBOM_TOO_MANY_PACKAGES: 'The SBOM holds too many packages',
  SBOM_MULTIPLE_OS: 'The SBOM describes more than one operating system',
  SBOM_TOO_LARGE: 'The SBOM is too large',
};

/** `gzip` for `Content-Encoding: gzip`; none or `identity` is plain; any other is a 415. */
export function gzipOf(encoding: string | undefined): boolean {
  // RFC 9110 §8.4: content codings are compared case-insensitively.
  const coding = encoding?.trim().toLowerCase();
  if (coding === 'gzip') return true;
  if (coding === undefined || coding === '' || coding === 'identity') return false;
  throw new ProblemError(
    415,
    'UNSUPPORTED_ENCODING',
    'Send the SBOM plain or with Content-Encoding: gzip',
  );
}

/** Maps a parser refusal into the corresponding HTTP problem response. */
export function refusalProblem(refusal: SbomRefusal): ProblemError {
  const detail = refusal.message.slice(0, DETAIL_MAX_CHARS);
  return new ProblemError(
    refusal.code === 'SBOM_TOO_LARGE' ? 413 : 422,
    refusal.code,
    TITLES[refusal.code],
    { detail },
  );
}

/**
 * 409: a tag scan made the version of this label, and a tag scan outranks an SBOM (spec §6.6). An
 * image's SBOM belongs in a project of its own; another label is never suggested.
 */
export function labelTaken(projectKey: string, label: string): ProblemError {
  return new ProblemError(409, 'VERSION_LABEL_TAKEN', 'A tag scan made this version', {
    detail: `A tag scan of this project made version ${label}, and an SBOM never replaces it. Upload the image's SBOM to a project of its own (for example ${projectKey}-image), with the same label.`,
  });
}

/** Parses SBOM text into a normalized inventory, throwing {@link refusalProblem} on refusal. */
export function parseSbomText(text: string): SbomInventory {
  const result = parseSbom(text);
  if ('refusal' in result) throw refusalProblem(result.refusal);
  return result.inventory;
}

/**
 * The body read and parsed. The text and the parsed document stay inside: only the inventory
 * leaves, so neither is held while the version is written.
 */
export async function readSbomInventory(
  body: AsyncIterable<Buffer>,
  gzip: boolean,
): Promise<SbomInventory> {
  return parseSbomText(await readSbomText(body, { gzip }));
}

export interface StoreSbomVersionInput {
  db: Db;
  audit: AuditRecorder;
  actor: AuditActorContext;
  project: { id: string; key: string; name: string };
  label: string;
  inventory: SbomInventory;
}

export interface StoreSbomVersionResult {
  version: ProjectVersionRow;
  created: boolean;
  monitored: boolean;
}

/**
 * Persists an uploaded SBOM as a project version, records its audit event, and queues a
 * vulnerability re-check when monitoring is enabled, all in one transaction. The lists of malicious
 * packages that no project needed before are asked for first.
 */
export async function storeSbomVersion(
  input: StoreSbomVersionInput,
): Promise<StoreSbomVersionResult> {
  const { project, label, inventory } = input;
  const { format, subject, distribution, osPackages } = inventory;
  const packages = inventory.entries.length;
  const dependencies = toVersionEntries(inventory.entries);

  // On its own: it holds its locks until the commit, and an upload of such a list takes them before
  // the audit log's lock, which is taken first below.
  await input.db.transaction(async (tx) => {
    if (!(await monitoringOn(tx, project.id))) return;
    await requestMissingEcosystems(tx, malwareTypesOf(dependencies));
  });

  // One transaction: the version, its rows and the audit entry. The re-check is queued last,
  // as after a tag scan (it holds a global lock until the commit).
  return input.db.transaction(async (tx) => {
    const written = await upsertVersion(tx, {
      projectId: project.id,
      label,
      source: 'sbom',
      tag: null,
      analysisId: null,
      analyzedAt: new Date(),
      inventory: { dependencies, ignores: null },
      sbom: { format, subject, distribution },
    });
    if (written === 'taken') throw labelTaken(project.key, label);
    const created = written.previous === null;
    if (input.audit.active()) {
      const refs = await projectRefs(tx, project.id);
      await input.audit.record(tx, input.actor, [
        {
          action: 'project_version.sbom_uploaded',
          organization: refs.organization,
          project: refs.project,
          target: { type: 'project', id: project.id, label: project.name },
          details: {
            label,
            format,
            packages,
            osPackages,
            outcome: created ? 'created' : 'replaced',
          },
        },
      ]);
    }
    const monitored = await monitoringOn(tx, project.id);
    if (monitored) await enqueueRecheck(tx, { projectIds: [project.id] });
    return { version: written.version, created, monitored };
  });
}
