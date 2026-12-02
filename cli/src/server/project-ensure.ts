import { z } from 'zod';
import { CliError, EXIT } from '../errors';
import type { Logger } from '../log';
import {
  clean,
  describeFailure,
  parseJson,
  parseProblem,
  request,
  type HttpResponse,
  type ServerEndpoint,
} from './http';

/** Raised on `404 PROJECT_NOT_FOUND` so callers can auto-create the project and retry once. */
export class ProjectNotFoundError extends CliError {
  override name = 'ProjectNotFoundError';
  constructor(message: string) {
    super(EXIT.SERVER, message);
  }
}

export interface EnsureProjectInput {
  key: string;
  name?: string;
  mainBranchName?: string;
  organizationKey?: string;
}

export interface EnsuredProject {
  id: string;
  key: string;
  name: string;
  mainBranchName: string;
}

export type EnsureProjectOutcome =
  | { status: 'created'; project: EnsuredProject }
  | { status: 'exists'; project: EnsuredProject }
  | { status: 'not_allowed' }
  | { status: 'unsupported' };

const MAX_ENSURE_RESPONSE_BYTES = 64 * 1024;

const ensureResponseSchema = z.looseObject({
  id: z.string(),
  key: z.string(),
  name: z.string(),
  mainBranchName: z.string(),
});

/**
 * Calls `POST /api/v0/projects/ensure` to idempotently create a project when absent.
 * Returns `'not_allowed'` on 403 and `'unsupported'` on an older server's 404 so callers
 * can fall back to their original `404 PROJECT_NOT_FOUND` error.
 */
export async function ensureProject(
  ep: ServerEndpoint,
  input: EnsureProjectInput,
  log: Logger,
): Promise<EnsureProjectOutcome> {
  const res = await request(ep, {
    method: 'POST',
    path: 'api/v0/projects/ensure',
    json: {
      key: input.key,
      ...(input.name !== undefined && { name: input.name }),
      ...(input.mainBranchName !== undefined && { mainBranchName: input.mainBranchName }),
      ...(input.organizationKey !== undefined && { organizationKey: input.organizationKey }),
    },
    maxResponseBytes: MAX_ENSURE_RESPONSE_BYTES,
  });

  if (res.status === 200 || res.status === 201) {
    const parsed = parseJson(res, ensureResponseSchema, 'project ensure response');
    const project: EnsuredProject = {
      id: parsed.id,
      key: parsed.key,
      name: parsed.name,
      mainBranchName: parsed.mainBranchName,
    };
    if (res.status === 201) {
      log.info(
        `created project ${clean(project.key)} (main branch: ${clean(project.mainBranchName)})`,
      );
      return { status: 'created', project };
    }
    return { status: 'exists', project };
  }

  if (res.status === 403) {
    log.debug(`project auto-creation not allowed: ${describeFailure(res)}`);
    return { status: 'not_allowed' };
  }

  return ensureFailure(res, input);
}

/** An answer that is no success and no 403: `unsupported` on an older server's 404, else it throws. */
function ensureFailure(res: HttpResponse, input: EnsureProjectInput): EnsureProjectOutcome {
  const problem = parseProblem(res.body);

  if (res.status === 404) {
    if (problem?.code === 'ORGANIZATION_NOT_FOUND') {
      const org = input.organizationKey !== undefined ? ` "${clean(input.organizationKey)}"` : '';
      throw new CliError(
        EXIT.USAGE,
        `organization${org} does not exist on the server or you do not have access to it`,
      );
    }
    return { status: 'unsupported' };
  }

  if (res.status === 409 && problem?.code === 'ORGANIZATION_REQUIRED') {
    const reason =
      clean(problem.title ?? problem.detail ?? '') ||
      'multiple organizations allow creating projects';
    throw new CliError(
      EXIT.USAGE,
      `${reason}; specify --organization, QUALOR_ORGANIZATION, or project.organization in qualor.yml`,
    );
  }

  if (res.status === 409 && problem?.code === 'PROJECT_KEY_TAKEN') {
    throw new CliError(
      EXIT.SERVER,
      `project key ${clean(input.key)} already belongs to another organization on the server (409 PROJECT_KEY_TAKEN)`,
    );
  }

  if (res.status === 401) {
    throw new CliError(
      EXIT.AUTH,
      `the server rejected the token when creating project ${clean(input.key)} (${describeFailure(res)})`,
    );
  }

  throw new CliError(
    EXIT.SERVER,
    `the server answered ${describeFailure(res)} when creating project ${clean(input.key)}`,
  );
}

/**
 * Runs `run`. If it throws `ProjectNotFoundError` and `ensure` is defined, calls `ensure()` once
 * and retries `run()` once when the project was `'created'` or `'exists'`. Otherwise rethrows the
 * original `ProjectNotFoundError`.
 */
export async function withAutoCreate<T>(
  run: () => Promise<T>,
  ensure?: () => Promise<EnsureProjectOutcome>,
): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (!(err instanceof ProjectNotFoundError) || ensure === undefined) throw err;
    const outcome = await ensure();
    if (outcome.status === 'created' || outcome.status === 'exists') {
      return await run();
    }
    throw err;
  }
}
