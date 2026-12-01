import { describe, expect, it } from 'vitest';
import { json, problem, useTestServers } from '../../test/http';
import { REDACTED_VALUE } from '../config/render';
import { CliError, EXIT } from '../errors';
import { createLogger, silentLogger } from '../log';
import { ensureProject, ProjectNotFoundError } from './project-ensure';

const serve = useTestServers();
const TOKEN = 'qlr_pat_super_secret_token';
const endpoint = (url: string, token = TOKEN) => ({ url, token, timeoutMs: 5_000 });

describe('ProjectNotFoundError', () => {
  it('is a CliError with exitCode EXIT.SERVER (4) and name ProjectNotFoundError', () => {
    const err = new ProjectNotFoundError('project acme/app does not exist');
    expect(err).toBeInstanceOf(CliError);
    expect(err.exitCode).toBe(EXIT.SERVER);
    expect(err.name).toBe('ProjectNotFoundError');
    expect(err.message).toBe('project acme/app does not exist');
  });
});

describe('ensureProject', () => {
  it('creates a project on 201, logs a sanitized info line, and omits undefined fields from the JSON body', async () => {
    const { url, requests } = await serve((_req, res) =>
      json(res, 201, {
        id: '11111111-1111-1111-1111-111111111111',
        organizationId: '22222222-2222-2222-2222-222222222222',
        key: 'acme/app',
        name: 'acme/app',
        mainBranchName: 'main',
        created: true,
      }),
    );
    const lines: string[] = [];
    const outcome = await ensureProject(
      endpoint(url),
      { key: 'acme/app', name: undefined, mainBranchName: undefined, organizationKey: undefined },
      createLogger('info', (t) => lines.push(t)),
    );

    expect(outcome).toEqual({
      status: 'created',
      project: {
        id: '11111111-1111-1111-1111-111111111111',
        key: 'acme/app',
        name: 'acme/app',
        mainBranchName: 'main',
      },
    });
    expect(requests[0]?.method).toBe('POST');
    expect(requests[0]?.url).toBe('/api/v0/projects/ensure');
    expect(requests[0]?.headers.authorization).toBe(`Bearer ${TOKEN}`);
    const sent = JSON.parse(requests[0]!.body.toString('utf8')) as Record<string, unknown>;
    expect(sent).toEqual({ key: 'acme/app' });
    expect('name' in sent).toBe(false);
    expect('mainBranchName' in sent).toBe(false);
    expect('organizationKey' in sent).toBe(false);
    expect(lines.join('')).toContain('created project acme/app (main branch: main)');
  });

  it('sends optional fields when defined and returns exists on 200 without logging creation', async () => {
    const { url, requests } = await serve((_req, res) =>
      json(res, 200, {
        id: '11111111-1111-1111-1111-111111111111',
        organizationId: '22222222-2222-2222-2222-222222222222',
        key: 'acme/app',
        name: 'Acme App',
        mainBranchName: 'trunk',
        created: false,
      }),
    );
    const lines: string[] = [];
    const outcome = await ensureProject(
      endpoint(url),
      { key: 'acme/app', name: 'Acme App', mainBranchName: 'trunk', organizationKey: 'acme' },
      createLogger('info', (t) => lines.push(t)),
    );

    expect(outcome).toEqual({
      status: 'exists',
      project: {
        id: '11111111-1111-1111-1111-111111111111',
        key: 'acme/app',
        name: 'Acme App',
        mainBranchName: 'trunk',
      },
    });
    expect(JSON.parse(requests[0]!.body.toString('utf8'))).toEqual({
      key: 'acme/app',
      name: 'Acme App',
      mainBranchName: 'trunk',
      organizationKey: 'acme',
    });
    expect(lines).toEqual([]);
  });

  it.each(['TOKEN_NOT_ALLOWED', 'INSUFFICIENT_SCOPE', 'FORBIDDEN'])(
    'returns { status: "not_allowed" } on 403 %s',
    async (code) => {
      const { url } = await serve((_req, res) => problem(res, 403, code));
      expect(await ensureProject(endpoint(url), { key: 'acme/app' }, silentLogger)).toEqual({
        status: 'not_allowed',
      });
    },
  );

  it('returns { status: "unsupported" } on 404 NOT_FOUND or plain 404 from an older server', async () => {
    const withCode = await serve((_req, res) => problem(res, 404, 'NOT_FOUND'));
    expect(await ensureProject(endpoint(withCode.url), { key: 'acme/app' }, silentLogger)).toEqual({
      status: 'unsupported',
    });

    const plain = await serve((_req, res) => {
      res.writeHead(404).end('Not Found');
    });
    expect(await ensureProject(endpoint(plain.url), { key: 'acme/app' }, silentLogger)).toEqual({
      status: 'unsupported',
    });
  });

  it('throws CliError(EXIT.USAGE) on 404 ORGANIZATION_NOT_FOUND naming the cleaned organizationKey without token', async () => {
    const { url } = await serve((_req, res) =>
      problem(res, 404, 'ORGANIZATION_NOT_FOUND', `Organization not found (${TOKEN})`),
    );
    const err = await ensureProject(
      endpoint(url),
      { key: 'acme/app', organizationKey: 'ghost-\u001b[31morg' },
      silentLogger,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CliError);
    expect((err as CliError).exitCode).toBe(EXIT.USAGE);
    expect((err as CliError).message).toContain('ghost-org');
    expect((err as CliError).message).not.toContain('\u001b');
    expect((err as CliError).message).not.toContain(TOKEN);
  });

  it('throws CliError(EXIT.USAGE) on 409 ORGANIZATION_REQUIRED with cleaned server title and flag/env/config guidance', async () => {
    const { url } = await serve((_req, res) =>
      json(res, 409, {
        code: 'ORGANIZATION_REQUIRED',
        title: `Multiple organizations allow creating projects (alpha\u001b[31m, beta); specify organizationKey ${TOKEN}`,
      }),
    );
    const err = await ensureProject(endpoint(url), { key: 'acme/app' }, silentLogger).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(CliError);
    expect((err as CliError).exitCode).toBe(EXIT.USAGE);
    const msg = (err as CliError).message;
    expect(msg).toContain('Multiple organizations allow creating projects (alpha, beta)');
    expect(msg).toContain('--organization');
    expect(msg).toContain('QUALOR_ORGANIZATION');
    expect(msg).toContain('project.organization');
    expect(msg).not.toContain('\u001b');
    expect(msg).not.toContain(TOKEN);
  });

  it('uses the default reason on 409 ORGANIZATION_REQUIRED when title has only control characters', async () => {
    const { url } = await serve((_req, res) =>
      json(res, 409, {
        code: 'ORGANIZATION_REQUIRED',
        title: '\u001b[31m\n\t',
      }),
    );
    const err = await ensureProject(endpoint(url), { key: 'acme/app' }, silentLogger).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(CliError);
    expect((err as CliError).exitCode).toBe(EXIT.USAGE);
    const msg = (err as CliError).message;
    expect(msg).toMatch(/^multiple organizations allow creating projects; specify --organization/);
  });

  it('throws CliError(EXIT.SERVER) on 409 PROJECT_KEY_TAKEN without echoing token', async () => {
    const { url } = await serve((_req, res) =>
      json(res, 409, {
        code: 'PROJECT_KEY_TAKEN',
        title: `That project key is already taken (${TOKEN})`,
      }),
    );
    const err = await ensureProject(
      endpoint(url),
      { key: 'acme/\u001b[31mapp' },
      silentLogger,
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CliError);
    expect((err as CliError).exitCode).toBe(EXIT.SERVER);
    expect((err as CliError).message).toContain('acme/app');
    expect((err as CliError).message).not.toContain('\u001b');
    expect((err as CliError).message).not.toContain(TOKEN);
  });

  it('throws CliError(EXIT.AUTH) on 401 and CliError(EXIT.SERVER) on 500 without echoing token', async () => {
    const unauth = await serve((_req, res) => problem(res, 401, 'UNAUTHENTICATED', TOKEN));
    const err401 = await ensureProject(
      endpoint(unauth.url),
      { key: 'acme/app' },
      silentLogger,
    ).catch((e: unknown) => e);
    expect(err401).toBeInstanceOf(CliError);
    expect((err401 as CliError).exitCode).toBe(EXIT.AUTH);
    expect((err401 as CliError).message).not.toContain(TOKEN);

    const boom = await serve((_req, res) => problem(res, 500, 'INTERNAL_ERROR', TOKEN));
    const err500 = await ensureProject(endpoint(boom.url), { key: 'acme/app' }, silentLogger).catch(
      (e: unknown) => e,
    );
    expect(err500).toBeInstanceOf(CliError);
    expect((err500 as CliError).exitCode).toBe(EXIT.SERVER);
    expect((err500 as CliError).message).not.toContain(TOKEN);
  });

  it('strips ANSI/control characters from 201 key and mainBranchName in logs and never leaks token', async () => {
    const { url } = await serve((_req, res) =>
      json(res, 201, {
        id: '11111111-1111-1111-1111-111111111111',
        organizationId: '22222222-2222-2222-2222-222222222222',
        key: `acme/\u001b[31mapp-${TOKEN}`,
        name: 'Acme',
        mainBranchName: 'ma\u001b[2Jin\nbad',
        created: true,
      }),
    );
    const lines: string[] = [];
    await ensureProject(
      endpoint(url),
      { key: 'acme/app' },
      createLogger('info', (t) => lines.push(t)),
    );
    const logged = lines.join('');
    expect(logged).toContain(`created project acme/app-${REDACTED_VALUE} (main branch: main bad)`);
    expect(logged).not.toContain('\u001b');
    expect(logged).not.toContain(TOKEN);
  });
});
