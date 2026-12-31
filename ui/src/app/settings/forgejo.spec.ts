import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import {
  expectNoPasswordManager,
  FakeServer,
  me,
  ORG_ID,
  page,
  problem,
  provideFakeServer,
  settle,
} from '../../testing/fake-server';
import { SessionStore } from '../auth/session';
import { forgejoProblemText } from './forgejo-text';
import { type Connection, ForgejoPage } from './forgejo.page';

const CONNECTION: Connection = {
  id: 'f1',
  organizationId: ORG_ID,
  provider: 'forgejo',
  baseUrl: 'https://forgejo.example.com',
  createdAt: '2026-12-18T10:00:00.000Z',
  github: null,
  gitlab: null,
  azure: null,
  forgejo: { webhookSecretSet: false, webhookSecretReadable: false },
  ciSetup: { available: false, reason: 'not_allowed', missing: [] },
  fixMrsAllowed: false,
  problem: null,
};

const GITLAB: Connection = {
  ...CONNECTION,
  id: 'g1',
  provider: 'gitlab',
  baseUrl: 'https://gitlab.example.com',
  gitlab: {
    webhookSecretSet: false,
    webhookSecretReadable: false,
    webhookUrl: null,
    ciSetupAllowed: false,
  },
  forgejo: null,
};

function setup(admin = true): FakeServer {
  const server = new FakeServer();
  server.on('GET', '/api/v0/organizations', {
    body: page([{ id: ORG_ID, key: 'default', name: 'Default', createdAt: '', updatedAt: '' }]),
  });
  server.on('GET', '/api/v0/scm-connections', { body: page([CONNECTION]) });
  TestBed.configureTestingModule({
    providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
  });
  TestBed.inject(SessionStore).set(me({ admin }));
  return server;
}

function type(root: HTMLElement, selector: string, value: string): void {
  const input = root.querySelector<HTMLInputElement>(selector)!;
  input.value = value;
  input.dispatchEvent(new Event('input'));
}

function button(root: HTMLElement, text: string, within: ParentNode = root): HTMLButtonElement {
  return [...within.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)!;
}

async function render() {
  const fixture = TestBed.createComponent(ForgejoPage);
  await settle(fixture);
  return { fixture, root: fixture.nativeElement as HTMLElement };
}

const submitCreate = (root: HTMLElement) =>
  root.querySelector<HTMLFormElement>('#create-dialog form')!.dispatchEvent(new Event('submit'));

describe('ForgejoPage (docs/guide/forgejo.md)', () => {
  it('adds a connection: the token is sent once, never shown, and the field is emptied', async () => {
    const server = setup();
    server.on('POST', '/api/v0/scm-connections', {
      status: 201,
      body: { ...CONNECTION, id: 'f2' },
    });
    const { fixture, root } = await render();
    expect(root.querySelector('section')?.textContent).toContain('https://forgejo.example.com');
    const create = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    button(root, 'New connection').click();
    await settle(fixture);
    expect(create.open).toBe(true);
    const token = root.querySelector<HTMLInputElement>('#forgejo-token')!;
    expect(token.type).toBe('password');
    expect(token.getAttribute('autocomplete')).toBe('new-password');
    expectNoPasswordManager(token);
    type(root, '#forgejo-url', 'https://forgejo.acme.test');
    type(root, '#forgejo-token', 'fj-secret-value');
    submitCreate(root);
    await settle(fixture);
    // No webhook secret and no CI-setup or fix switches: the first part of the provider has none.
    expect(server.requestsTo('POST', '/api/v0/scm-connections')[0]?.body).toEqual({
      organizationId: ORG_ID,
      provider: 'forgejo',
      baseUrl: 'https://forgejo.acme.test',
      token: 'fj-secret-value',
    });
    expect(token.value).toBe('');
    expect(root.textContent).not.toContain('fj-secret-value');
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'Forgejo connection added.',
    );
    expect(create.open).toBe(false);
    expect(root.querySelector('input[type="checkbox"]')).toBeNull();
  });

  it('maps a refused address and a missing token to their fields, in the UI’s own words', async () => {
    const server = setup();
    server.on('POST', '/api/v0/scm-connections', {
      status: 422,
      body: problem(422, 'VALIDATION_FAILED', [
        { path: 'body.baseUrl', message: 'Use the web address without /api/v1' },
      ]),
    });
    const { fixture, root } = await render();
    type(root, '#forgejo-url', 'https://forgejo.acme.test/api/v1');
    type(root, '#forgejo-token', 'fj-x');
    submitCreate(root);
    await settle(fixture);
    expect(root.querySelector('#forgejo-url')?.getAttribute('aria-invalid')).toBe('true');
    expect(root.querySelector('#forgejo-url-error')?.textContent).toContain('not /api/v1');
    expect(root.textContent).not.toContain('Use the web address without /api/v1');
    // A missing token is refused before any request.
    type(root, '#forgejo-token', '');
    submitCreate(root);
    await settle(fixture);
    expect(root.querySelector('#forgejo-token-error')?.textContent).toContain(
      'Paste the access token',
    );
    expect(server.requestsTo('POST', '/api/v0/scm-connections')).toHaveLength(1);
  });

  it('tests a connection and says what went wrong without Forgejo’s own words', async () => {
    const server = setup();
    let answer: unknown = {
      ok: true,
      user: { username: 'qualor-bot' },
      project: null,
      problem: null,
    };
    server.on('POST', '/api/v0/scm-connections/f1/test', () => ({ body: answer }));
    const { fixture, root } = await render();
    const state = () => root.querySelector('section .connection-state')?.textContent?.trim();
    expect(state()).toBe('Not tested yet');
    button(root, 'Test').click();
    await settle(fixture);
    expect(server.requestsTo('POST', '/api/v0/scm-connections/f1/test')[0]?.body).toEqual({});
    expect(state()).toBe('Connected');
    expect(root.querySelector('section')?.textContent).toContain('Connected as qualor-bot.');
    answer = {
      ok: false,
      user: null,
      project: null,
      problem: { code: 'token_refused', message: 'Forgejo refused the token (HTTP 401)' },
    };
    button(root, 'Test').click();
    await settle(fixture);
    const text = root.querySelector('section')?.textContent;
    expect(text).toContain(forgejoProblemText('token_refused'));
    expect(text).not.toContain('HTTP 401');
    expect(state()).toBe('Test failed');
    // A failed test reads as the failure it is, never in the green news of a success.
    expect(root.querySelector('[role="status"]')?.textContent?.trim()).toBe('');
    expect(root.querySelector('p[role="alert"]')?.textContent).toContain(
      forgejoProblemText('token_refused'),
    );
    // A 403 is a missing permission of a valid token, in words of its own.
    expect(forgejoProblemText('permission_missing')).toContain('write:repository');
  });

  it('replaces a token without echoing it, and deletes after the page’s own confirmation', async () => {
    const server = setup();
    server.on('PATCH', '/api/v0/scm-connections/f1', { body: CONNECTION });
    let connections = [CONNECTION];
    server.on('GET', '/api/v0/scm-connections', () => ({ body: page(connections) }));
    server.on('DELETE', '/api/v0/scm-connections/f1', () => {
      connections = [];
      return { status: 204 };
    });
    const confirm = vi.spyOn(window, 'confirm');
    const { fixture, root } = await render();
    const field = root.querySelector<HTMLInputElement>('#token-f1')!;
    field.value = 'fj-new';
    field.closest('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('PATCH', '/api/v0/scm-connections/f1')[0]?.body).toEqual({
      token: 'fj-new',
    });
    expect(field.value).toBe('');
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'The token of https://forgejo.example.com was replaced.',
    );
    button(root, 'Delete').click();
    await settle(fixture);
    const ask = root.querySelector<HTMLDialogElement>('dialog#confirm-dialog')!;
    expect(ask.open).toBe(true);
    expect(ask.querySelector('#confirm-text')?.textContent?.trim()).toBe(
      'Delete the Forgejo connection to https://forgejo.example.com? Its projects stop being decorated.',
    );
    button(root, 'Delete', ask).click();
    await settle(fixture);
    expect(confirm).not.toHaveBeenCalled();
    expect(server.requestsTo('DELETE', '/api/v0/scm-connections/f1')).toHaveLength(1);
    expect(root.textContent).toContain('No Forgejo connection yet.');
    confirm.mockRestore();
  });

  it('asks for the token again when the address changes (scm.md §2.1)', async () => {
    const server = setup();
    server.on('PATCH', '/api/v0/scm-connections/f1', (request) => ({
      body: { ...CONNECTION, baseUrl: (request.body as { baseUrl: string }).baseUrl },
    }));
    const { fixture, root } = await render();
    const form = root.querySelector<HTMLInputElement>('#token-f1')!.closest('form')!;
    expect(form.textContent?.replace(/\s+/g, ' ')).toContain(
      'Replacing https://forgejo.example.com (token and address)',
    );
    // Another address without a token is refused before any request, on the token field.
    type(root, '#url-f1', 'https://forgejo.other.test');
    form.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('PATCH', '/api/v0/scm-connections/f1')).toHaveLength(0);
    const token = root.querySelector<HTMLInputElement>('#token-f1')!;
    expect(token.getAttribute('aria-invalid')).toBe('true');
    expect(root.querySelector('#token-error-f1')?.textContent).toContain(
      'Changing the address needs the token again',
    );
    expect(document.activeElement).toBe(token);
    token.value = 'fj-new';
    form.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('PATCH', '/api/v0/scm-connections/f1')[0]?.body).toEqual({
      baseUrl: 'https://forgejo.other.test',
      token: 'fj-new',
    });
    expect(token.value).toBe('');
    expect(root.textContent).not.toContain('fj-new');
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'The connection now points at https://forgejo.other.test.',
    );
  });

  it('lists only Forgejo connections, and leaves the mapping to Repositories', async () => {
    const server = setup();
    server.on('GET', '/api/v0/scm-connections', { body: page([CONNECTION, GITLAB]) });
    const { root } = await render();
    const cards = root.querySelectorAll('.connection-list section.card');
    expect(cards).toHaveLength(1);
    expect(cards[0]?.textContent).toContain('https://forgejo.example.com');
    expect(root.textContent).not.toContain('gitlab.example.com');
    expect(root.querySelector('table')).toBeNull();
    expect(root.querySelector('a[href="/settings/repositories"]')?.textContent?.trim()).toBe(
      'Repositories',
    );
  });

  it('tells a member who is not an organization admin, and asks the server nothing', async () => {
    const server = setup(false);
    const { root } = await render();
    expect(root.textContent).toContain('Only organization administrators connect Forgejo.');
    expect(server.requestsTo('GET', '/api/v0/scm-connections')).toHaveLength(0);
    expect(root.querySelector('form')).toBeNull();
  });
});
