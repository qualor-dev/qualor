import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import {
  FakeServer,
  FakeUserDirectory,
  me,
  MEMBER_PROJECT_PERMISSIONS,
  ORG_ADMIN_PERMISSIONS,
  ORG_ID,
  page,
  problem,
  provideFakeServer,
  settle,
} from '../../testing/fake-server';
import type { ProjectGrant, ProjectInheritedAccess } from '../api/types';
import { SessionStore } from '../auth/session';
import { OrgContext } from '../org/org-context';
import { SEARCH_DELAY_MS } from '../shared/user-picker';
import { AccessPage } from './access.page';
import { ProjectPage } from './project.page';

const PROJECT = '0190a6c2-0000-7000-8000-0000000000f1';
const BOB = '0190a6c2-0000-7000-8000-00000000000b';
const CAROL = '0190a6c2-0000-7000-8000-00000000000c';
const BEA = '0190a6c2-0000-7000-8000-0000000000be';
const ROOT = '0190a6c2-0000-7000-8000-000000000002';
const OLGA = '0190a6c2-0000-7000-8000-000000000003';
const CONN = '0190a6c2-0000-7000-8000-0000000000c1';
const OTHER_ORG = '0190a6c2-0000-7000-8000-000000000099';
const MEMBERS = `/api/v0/projects/${PROJECT}/members`;
const INHERITED = `/api/v0/projects/${PROJECT}/inherited-access`;

function grant(userId: string, username: string, role: ProjectGrant['role']): ProjectGrant {
  return { userId, username, displayName: null, role, createdAt: '2026-09-01T00:00:00.000Z' };
}

function inheritedAccess(
  userId: string,
  username: string,
  source: ProjectInheritedAccess['source'],
  role: ProjectInheritedAccess['role'],
  options: {
    displayName?: string | null;
    managedBy?: ProjectInheritedAccess['managedBy'];
  } = {},
): ProjectInheritedAccess {
  return {
    userId,
    username,
    displayName: options.displayName ?? null,
    source,
    role,
    managedBy: options.managedBy ?? null,
  };
}

interface Setup {
  /** The caller's role in the project's organisation. */
  role?: 'admin' | 'member';
  /** Whether the caller is an instance administrator (false by default). */
  isInstanceAdmin?: boolean;
  /** The active enterprise features; none (the community edition) by default. */
  features?: string[];
  grants?: ProjectGrant[];
  inherited?: ProjectInheritedAccess[];
}

function setup(options: Setup = {}): FakeServer {
  const server = new FakeServer();
  const role = options.role ?? 'admin';
  server.on('GET', '/api/v0/organizations', {
    body: page([
      {
        id: ORG_ID,
        key: 'default',
        name: 'Default',
        createdAt: '',
        updatedAt: '',
      },
    ]),
  });
  server.on('GET', '/api/v0/system/info', {
    body: {
      version: '0.1.0',
      edition: options.features?.length ? 'enterprise' : 'community',
      features: options.features ?? [],
      extensions: [],
    },
  });
  server.on('GET', `/api/v0/projects/${PROJECT}`, {
    body: {
      id: PROJECT,
      organizationId: ORG_ID,
      key: 'acme/payments',
      name: 'Payments',
      mainBranchName: 'main',
      qualityGateId: null,
      newCodeDefinition: null,
      scmConnectionId: null,
      scmProjectRef: null,
      createdAt: '',
      updatedAt: '',
      permissions: [...MEMBER_PROJECT_PERMISSIONS],
    },
  });
  server.on('GET', MEMBERS, {
    body: page(options.grants ?? [grant(BOB, 'bob', 'viewer')]),
  });
  server.on('GET', INHERITED, {
    body: page(options.inherited ?? []),
  });
  TestBed.configureTestingModule({
    providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
  });
  const base = me({ admin: options.isInstanceAdmin ?? false });
  TestBed.inject(SessionStore).set({
    ...base,
    user: {
      ...base.user,
      isInstanceAdmin: options.isInstanceAdmin ?? false,
    },
    memberships: [
      {
        ...base.memberships[0]!,
        role,
        permissions: role === 'admin' ? [...ORG_ADMIN_PERMISSIONS] : ['org.read'],
      },
    ],
  });
  return server;
}

async function render() {
  const fixture = TestBed.createComponent(AccessPage);
  fixture.componentRef.setInput('projectId', PROJECT);
  await settle(fixture);
  return { fixture, root: fixture.nativeElement as HTMLElement };
}

function type(root: HTMLElement, selector: string, value: string): void {
  const input = root.querySelector<HTMLInputElement>(selector)!;
  input.value = value;
  input.dispatchEvent(new Event('input'));
}

function choose(root: HTMLElement, selector: string, value: string): void {
  const select = root.querySelector<HTMLSelectElement>(selector)!;
  select.value = value;
  select.dispatchEvent(new Event('change'));
}

function row(root: HTMLElement, userId: string): HTMLElement {
  return root.querySelector<HTMLElement>(`tr[data-key="${userId}"]`)!;
}

function button(root: HTMLElement, text: string): HTMLButtonElement {
  return [...root.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)!;
}

function dialog(root: HTMLElement, id: string): HTMLDialogElement {
  return root.querySelector<HTMLDialogElement>(`dialog#${id}`)!;
}

/** Opens the "Add member" dialog (step 5: the add form lives in it). */
async function openAdd(root: HTMLElement, fixture: { whenStable(): Promise<unknown> }) {
  button(root, 'Add member').click();
  await settle(fixture);
  return dialog(root, 'add-dialog');
}

describe('AccessPage (rbac-audit.md §16, §17)', () => {
  it("lists the project's grants with their role labels, and says organization roles apply on top", async () => {
    setup({ grants: [grant(BOB, 'bob', 'viewer'), grant(CAROL, 'carol', 'project_admin')] });
    const { root } = await render();
    expect(row(root, BOB).textContent).toContain('bob');
    expect(row(root, BOB).querySelector('select')?.value).toBe('viewer');
    expect(
      [...row(root, CAROL).querySelectorAll('option')].map((o) => o.textContent?.trim()),
    ).toEqual(['Project admin', 'Maintainer', 'Viewer']);
    expect(root.textContent).toContain('Organization roles apply on top of these.');
    expect(root.textContent).toContain('2 grants');
  });

  it('shows when each role was added, and what each role allows', async () => {
    setup();
    const { root } = await render();
    // Intended change (step 5 review): the date is the grant's creation, kept when the role
    // changes, so the column says "Added", not "Since".
    expect([...root.querySelectorAll('thead th')].map((th) => th.textContent?.trim())).toContain(
      'Added',
    );
    const since = row(root, BOB).querySelector('td.since span[title]');
    expect(since?.textContent?.trim()).toBe('Sep 1, 2026');
    expect(since?.getAttribute('title')).toBe('Sep 1, 2026, 12:00 AM UTC');
    // The person as every table shows one (styles.css): the avatar keeps its circle beside a
    // name that wraps.
    expect(row(root, BOB).querySelector('.person > .avatar + .name-stack')).not.toBeNull();
    const legend = root.querySelector('[aria-labelledby="roles-legend-heading"]');
    expect(legend?.querySelector('h2')?.textContent?.trim()).toBe('Roles on a project');
    expect([...(legend?.querySelectorAll('dt') ?? [])].map((d) => d.textContent?.trim())).toEqual([
      'Project admin',
      'Maintainer',
      'Viewer',
    ]);
    // As the guide's roles table: not the repository mapping, and the SonarQube status import.
    expect(legend?.querySelector('dd')?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      "Changes the project's settings (not its repository mapping) and analysis tokens, deletes branches and merge requests, and runs the SonarQube status import. And all a Maintainer does.",
    );
  });

  it('adds a grant: looks the name up, then sends PUT with the chosen role', async () => {
    const server = setup({ grants: [] });
    server.on('GET', '/api/v0/users/lookup', {
      body: { id: CAROL, username: 'carol', displayName: 'Carol' },
    });
    server.on('PUT', `${MEMBERS}/${CAROL}`, { body: grant(CAROL, 'carol', 'member') });
    const { fixture, root } = await render();
    expect(root.textContent).toContain('No one has a role on this project alone yet.');
    // Intended change (step 5): the form is in the "Add member" dialog.
    const add = await openAdd(root, fixture);
    expect(add.open).toBe(true);
    type(root, '#grant-username', ' carol ');
    choose(root, '#grant-role', 'member');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(add.open).toBe(false);
    expect(
      server.requestsTo('GET', '/api/v0/users/lookup').map((r) => r.query.get('username')),
    ).toEqual(['carol']);
    expect(server.requestsTo('PUT', `${MEMBERS}/${CAROL}`).map((r) => r.body)).toEqual([
      { role: 'member' },
    ]);
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'carol now has the role Maintainer on this project.',
    );
    expect(root.querySelector<HTMLInputElement>('#grant-username')?.value).toBe('');
  });

  it('suggests the active users without a grant here, members or not, and grants the one picked', async () => {
    const server = setup();
    // A grant may go to anyone active: carol is in no organization (rbac-audit.md §16).
    FakeUserDirectory.install(server, {
      users: [
        { id: BEA, username: 'bea', displayName: 'Bea Boyd' },
        { id: BOB, username: 'bob', displayName: null },
        { id: CAROL, username: 'carol', displayName: 'Carol Bond' },
      ],
      memberships: [{ organizationId: ORG_ID, userId: BEA, role: 'viewer' }],
      // bob's grant is on the page's first page; the server knows it whatever the page loaded.
      grants: [{ projectId: PROJECT, userId: BOB }],
    });
    server.on('PUT', `${MEMBERS}/${CAROL}`, { body: grant(CAROL, 'carol', 'viewer') });
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    expect(add.querySelector('#grant-username')?.getAttribute('role')).toBe('combobox');
    type(root, '#grant-username', 'b');
    await new Promise((resolve) => setTimeout(resolve, SEARCH_DELAY_MS + 20));
    await settle(fixture);
    // One character is too few for an organization admin: a hint, no request.
    expect(server.requestsTo('GET', '/api/v0/users/search')).toEqual([]);
    expect(add.textContent).toContain('Type at least 2 characters to see suggestions.');
    type(root, '#grant-username', 'Bo');
    await new Promise((resolve) => setTimeout(resolve, SEARCH_DELAY_MS + 20));
    await settle(fixture);
    const asked = server.requestsTo('GET', '/api/v0/users/search');
    expect(
      asked.map((r) => [
        r.query.get('q'),
        r.query.get('excludeProject'),
        r.query.get('excludeOrganization'),
      ]),
    ).toEqual([['Bo', PROJECT, null]]);
    // bob already has a role here: the server leaves him out (excludeProject).
    const offered = [...add.querySelectorAll<HTMLElement>('[role="option"]')];
    expect(offered.map((o) => o.textContent?.replace(/\s+/g, ' ').trim())).toEqual([
      'bea — Bea Boyd',
      'carol — Carol Bond',
    ]);
    offered[1]!.click();
    await settle(fixture);
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('GET', '/api/v0/users/lookup')).toEqual([]);
    expect(server.requestsTo('PUT', `${MEMBERS}/${CAROL}`).map((r) => r.body)).toEqual([
      { role: 'viewer' },
    ]);
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'carol now has the role Viewer on this project.',
    );
  });

  it('marks the name required, and closing the dialog drops a search still pending', async () => {
    const server = setup();
    FakeUserDirectory.install(server, {
      users: [{ id: CAROL, username: 'carol', displayName: null }],
    });
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    expect(add.querySelector('#grant-username')?.getAttribute('aria-required')).toBe('true');
    type(root, '#grant-username', 'ca');
    add.removeAttribute('open');
    add.dispatchEvent(new Event('close'));
    await new Promise((resolve) => setTimeout(resolve, SEARCH_DELAY_MS + 20));
    await settle(fixture);
    expect(server.requestsTo('GET', '/api/v0/users/search')).toEqual([]);
  });

  it('offers Viewer first for a new grant, and refuses an unknown name on the field', async () => {
    const server = setup();
    server.on('GET', '/api/v0/users/lookup', { status: 404, body: problem(404, 'NOT_FOUND') });
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    expect(root.querySelector<HTMLSelectElement>('#grant-role')?.value).toBe('viewer');
    type(root, '#grant-username', 'nobody');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(add.open).toBe(true);
    const field = root.querySelector('#grant-username')!;
    expect(root.querySelector('#grant-username-error')?.textContent).toContain(
      'No active user has that name',
    );
    expect(field.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(field);
    expect(server.requests.filter((r) => r.method === 'PUT')).toEqual([]);
  });

  it('refuses a user who already has a grant, on the field', async () => {
    const server = setup();
    server.on('GET', '/api/v0/users/lookup', {
      body: { id: BOB, username: 'bob', displayName: null },
    });
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    type(root, '#grant-username', 'bob');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(root.querySelector('#grant-username-error')?.textContent).toContain(
      'bob already has a role on this project. Change it in the table.',
    );
    expect(server.requests.filter((r) => r.method === 'PUT')).toEqual([]);
  });

  it('changes a grant with PUT after a confirmation', async () => {
    const server = setup();
    server.on('PUT', `${MEMBERS}/${BOB}`, { body: grant(BOB, 'bob', 'project_admin') });
    const confirm = vi.spyOn(window, 'confirm');
    const { fixture, root } = await render();
    choose(row(root, BOB), 'select', 'project_admin');
    button(row(root, BOB), 'Change role').click();
    await settle(fixture);
    // Intended change (step 5): the page's own dialog asks, not the browser's.
    expect(confirm).not.toHaveBeenCalled();
    const ask = dialog(root, 'confirm-dialog');
    expect(ask.open).toBe(true);
    expect(ask.querySelector('#confirm-text')?.textContent?.trim()).toBe(
      'Change the role of bob on Payments to Project admin?',
    );
    button(ask, 'Change role').click();
    await settle(fixture);
    expect(ask.open).toBe(false);
    expect(server.requestsTo('PUT', `${MEMBERS}/${BOB}`).map((r) => r.body)).toEqual([
      { role: 'project_admin' },
    ]);
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'bob now has the role Project admin on this project.',
    );
    confirm.mockRestore();
  });

  it('removes a grant with DELETE after a confirmation, and not without one', async () => {
    const server = setup();
    server.on('DELETE', `${MEMBERS}/${BOB}`, { status: 204 });
    const confirm = vi.spyOn(window, 'confirm');
    const { fixture, root } = await render();
    const ask = dialog(root, 'confirm-dialog');
    button(row(root, BOB), 'Remove').click();
    await settle(fixture);
    expect(ask.querySelector('#confirm-text')?.textContent?.trim()).toBe(
      'Remove the role of bob on Payments? Their organization role, if they have one, still applies.',
    );
    button(ask, 'Cancel').click();
    await settle(fixture);
    expect(ask.open).toBe(false);
    expect(server.requestsTo('DELETE', `${MEMBERS}/${BOB}`)).toEqual([]);
    button(row(root, BOB), 'Remove').click();
    await settle(fixture);
    button(ask, 'Remove').click();
    await settle(fixture);
    expect(confirm).not.toHaveBeenCalled();
    expect(server.requestsTo('DELETE', `${MEMBERS}/${BOB}`)).toHaveLength(1);
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'The role of bob on this project was removed.',
    );
    confirm.mockRestore();
  });

  it('offers Viewer again each time the Add member dialog opens (least privilege)', async () => {
    const server = setup({ grants: [] });
    server.on('GET', '/api/v0/users/lookup', {
      body: { id: CAROL, username: 'carol', displayName: null },
    });
    server.on('PUT', `${MEMBERS}/${CAROL}`, { body: grant(CAROL, 'carol', 'project_admin') });
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    type(root, '#grant-username', 'carol');
    choose(root, '#grant-role', 'project_admin');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    await openAdd(root, fixture);
    expect(root.querySelector<HTMLSelectElement>('#grant-role')?.value).toBe('viewer');
  });

  it("names the person in the question's title", async () => {
    setup();
    const { fixture, root } = await render();
    const title = () => dialog(root, 'confirm-dialog').querySelector('#confirm-title')?.textContent;
    choose(row(root, BOB), 'select', 'project_admin');
    button(row(root, BOB), 'Change role').click();
    await settle(fixture);
    expect(title()?.trim()).toBe('Change the role of bob');
    button(dialog(root, 'confirm-dialog'), 'Cancel').click();
    await settle(fixture);
    button(row(root, BOB), 'Remove').click();
    await settle(fixture);
    expect(title()?.trim()).toBe('Remove the role of bob');
  });

  it('keeps the question open with the reason when the server refuses, until Cancel', async () => {
    const server = setup();
    server.on('PUT', `${MEMBERS}/${BOB}`, { status: 403, body: problem(403, 'FORBIDDEN') });
    const { fixture, root } = await render();
    choose(row(root, BOB), 'select', 'project_admin');
    button(row(root, BOB), 'Change role').click();
    await settle(fixture);
    const ask = dialog(root, 'confirm-dialog');
    button(ask, 'Change role').click();
    await settle(fixture);
    // Intended change (step 11): the refusal stays in the dialog that asked, as a branch delete's.
    expect(ask.open).toBe(true);
    expect(ask.querySelector('[role="alert"]')?.textContent).toContain(
      'You are not allowed to do this.',
    );
    expect(
      [...root.querySelectorAll('[role="alert"]')].filter((a) => !a.closest('dialog')),
    ).toEqual([]);
    button(ask, 'Cancel').click();
    await settle(fixture);
    expect(ask.open).toBe(false);
    expect(row(root, BOB).querySelector('select')?.value).toBe('viewer');
  });

  it('asks again with the reason when a removal is refused after Escape', async () => {
    const server = setup();
    let refuse!: () => void;
    server.on(
      'DELETE',
      `${MEMBERS}/${BOB}`,
      () =>
        new Promise((resolve) => {
          refuse = () => resolve({ status: 403, body: problem(403, 'FORBIDDEN') });
        }),
    );
    const { fixture, root } = await render();
    button(row(root, BOB), 'Remove').click();
    await settle(fixture);
    const ask = dialog(root, 'confirm-dialog');
    button(ask, 'Remove').click();
    await settle(fixture);
    // Escape while the server answers.
    ask.removeAttribute('open');
    ask.dispatchEvent(new Event('close'));
    await settle(fixture);
    refuse();
    await settle(fixture);
    expect(ask.open).toBe(true);
    expect(ask.querySelector('#confirm-text')?.textContent).toContain('Remove the role of bob');
    expect(ask.querySelector('[role="alert"]')?.textContent).toContain(
      'You are not allowed to do this.',
    );
  });

  it('puts the role back when the question is closed with Escape', async () => {
    const server = setup();
    const { fixture, root } = await render();
    choose(row(root, BOB), 'select', 'project_admin');
    button(row(root, BOB), 'Change role').click();
    await settle(fixture);
    const ask = dialog(root, 'confirm-dialog');
    ask.removeAttribute('open');
    ask.dispatchEvent(new Event('close'));
    await settle(fixture);
    expect(server.requests.filter((r) => r.method === 'PUT')).toEqual([]);
    expect(row(root, BOB).querySelector('select')?.value).toBe('viewer');
  });

  it("moves focus after a removal to the next person's role, never a muted button", async () => {
    let removed = false;
    const server = setup({
      grants: [grant(BOB, 'bob', 'viewer'), grant(CAROL, 'carol', 'member')],
    });
    server.on('GET', MEMBERS, () => ({
      body: page(
        removed
          ? [grant(CAROL, 'carol', 'member')]
          : [grant(BOB, 'bob', 'viewer'), grant(CAROL, 'carol', 'member')],
      ),
    }));
    server.on('DELETE', `${MEMBERS}/${BOB}`, () => {
      removed = true;
      return { status: 204 };
    });
    const { fixture, root } = await render();
    button(row(root, BOB), 'Remove').click();
    await settle(fixture);
    button(dialog(root, 'confirm-dialog'), 'Remove').click();
    await settle(fixture);
    expect(document.activeElement).toBe(row(root, CAROL).querySelector('select'));
  });

  it('names its table by the panel heading once, with no caption repeating it', async () => {
    setup();
    const { root } = await render();
    const table = root.querySelector('table')!;
    expect(table.querySelector('caption')).toBeNull();
    expect(table.getAttribute('aria-labelledby')).toBe('access-heading');
  });

  it('puts the role back when a change is cancelled', async () => {
    const server = setup();
    const { fixture, root } = await render();
    choose(row(root, BOB), 'select', 'project_admin');
    button(row(root, BOB), 'Change role').click();
    await settle(fixture);
    button(dialog(root, 'confirm-dialog'), 'Cancel').click();
    await settle(fixture);
    expect(server.requests.filter((r) => r.method === 'PUT')).toEqual([]);
    expect(row(root, BOB).querySelector('select')?.value).toBe('viewer');
  });

  it('asks on a phone as soon as a role is chosen: there the select stands for Change role', async () => {
    // A phone's picker commits once; the row has no room for a Change role button (step 11).
    vi.stubGlobal('matchMedia', (query: string) => ({ matches: query === '(max-width: 40rem)' }));
    try {
      const server = setup();
      const { fixture, root } = await render();
      choose(row(root, BOB), 'select', 'project_admin');
      await settle(fixture);
      const ask = dialog(root, 'confirm-dialog');
      expect(ask.open).toBe(true);
      expect(ask.querySelector('#confirm-text')?.textContent?.trim()).toBe(
        'Change the role of bob on Payments to Project admin?',
      );
      button(ask, 'Cancel').click();
      await settle(fixture);
      expect(server.requests.filter((r) => r.method === 'PUT')).toEqual([]);
      expect(row(root, BOB).querySelector('select')?.value).toBe('viewer');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('asks nothing at full width until Change role: arrowing through the roles opens no dialog', async () => {
    setup();
    const { fixture, root } = await render();
    choose(row(root, BOB), 'select', 'project_admin');
    await settle(fixture);
    expect(dialog(root, 'confirm-dialog').open).toBe(false);
  });

  it('explains the grant limit when the server refuses one more', async () => {
    const server = setup({ grants: [] });
    server.on('GET', '/api/v0/users/lookup', {
      body: { id: CAROL, username: 'carol', displayName: null },
    });
    server.on('PUT', `${MEMBERS}/${CAROL}`, {
      status: 409,
      body: problem(409, 'PROJECT_GRANT_LIMIT_REACHED'),
    });
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    type(root, '#grant-username', 'carol');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(add.open).toBe(true);
    expect(add.querySelector('[role="alert"]')?.textContent).toContain(
      'This project has as many role grants as it can have',
    );
  });

  it('stays closed after a success that follows a refusal on the field (final review)', async () => {
    const server = setup({ grants: [] });
    let exists = false;
    server.on('GET', '/api/v0/users/lookup', () =>
      exists
        ? { body: { id: CAROL, username: 'carol', displayName: null } }
        : { status: 404, body: problem(404, 'NOT_FOUND') },
    );
    server.on('PUT', `${MEMBERS}/${CAROL}`, { body: grant(CAROL, 'carol', 'viewer') });
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    type(root, '#grant-username', 'carol');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(root.querySelector('#grant-username-error')).not.toBeNull();
    // The user now exists: the same name again, without typing.
    exists = true;
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(add.open).toBe(false);
    expect(root.querySelector('#grant-username-error')).toBeNull();
  });

  it('opens Add member again on a refusal that came after it was closed', async () => {
    const server = setup({ grants: [] });
    server.on('GET', '/api/v0/users/lookup', {
      body: { id: CAROL, username: 'carol', displayName: null },
    });
    let answer = (): void => undefined;
    server.on(
      'PUT',
      `${MEMBERS}/${CAROL}`,
      () =>
        new Promise((resolve) => {
          answer = () =>
            resolve({ status: 409, body: problem(409, 'PROJECT_GRANT_LIMIT_REACHED') });
        }),
    );
    const { fixture, root } = await render();
    const add = await openAdd(root, fixture);
    type(root, '#grant-username', 'carol');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    // Escape while the server answers.
    add.removeAttribute('open');
    add.dispatchEvent(new Event('close'));
    await settle(fixture);
    answer();
    await settle(fixture);
    expect(add.open).toBe(true);
    expect(add.querySelector('[role="alert"]')?.textContent).toContain(
      'This project has as many role grants as it can have',
    );
  });

  it('lists, adds, changes and removes grants through the core API without any feature', async () => {
    const server = setup({ features: [] });
    server.on('GET', '/api/v0/users/lookup', {
      body: { id: CAROL, username: 'carol', displayName: null },
    });
    server.on('PUT', `${MEMBERS}/${CAROL}`, { body: grant(CAROL, 'carol', 'viewer') });
    server.on('PUT', `${MEMBERS}/${BOB}`, { body: grant(BOB, 'bob', 'member') });
    server.on('DELETE', `${MEMBERS}/${BOB}`, { status: 204 });
    const { fixture, root } = await render();
    expect(row(root, BOB).textContent).toContain('bob');
    expect(root.textContent).not.toContain('enterprise licence');
    const add = await openAdd(root, fixture);
    type(root, '#grant-username', 'carol');
    add.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    const ask = dialog(root, 'confirm-dialog');
    choose(row(root, BOB), 'select', 'member');
    button(row(root, BOB), 'Change role').click();
    await settle(fixture);
    button(ask, 'Change role').click();
    await settle(fixture);
    button(row(root, BOB), 'Remove').click();
    await settle(fixture);
    button(ask, 'Remove').click();
    await settle(fixture);
    expect(server.requestsTo('GET', MEMBERS).length).toBeGreaterThan(0);
    expect(server.requestsTo('PUT', `${MEMBERS}/${CAROL}`).map((r) => r.body)).toEqual([
      { role: 'viewer' },
    ]);
    expect(server.requestsTo('PUT', `${MEMBERS}/${BOB}`).map((r) => r.body)).toEqual([
      { role: 'member' },
    ]);
    expect(server.requestsTo('DELETE', `${MEMBERS}/${BOB}`)).toHaveLength(1);
    expect(server.requests.filter((r) => r.path.startsWith('/api/v0/ee/'))).toEqual([]);
  });

  it('shows the grants when the server information cannot be loaded', async () => {
    const server = setup();
    server.on('GET', '/api/v0/system/info', { status: 500, body: problem(500, 'INTERNAL') });
    const { root } = await render();
    expect(row(root, BOB).textContent).toContain('bob');
    expect(server.requests.filter((r) => r.path.startsWith('/api/v0/ee/'))).toEqual([]);
  });

  it('asks nothing, and shows nothing to change, for someone who does not manage members', async () => {
    const server = setup({ role: 'member' });
    const { root } = await render();
    expect(root.textContent).toContain('Only organization administrators manage project access.');
    expect(server.requestsTo('GET', MEMBERS)).toEqual([]);
    expect(root.querySelector('form')).toBeNull();
    expect(root.querySelector('dialog')).toBeNull();
  });

  it('lists inherited access with role labels, source labels, SSO sync hint, and count', async () => {
    setup({
      grants: [grant(BOB, 'bob', 'member')],
      inherited: [
        inheritedAccess(ROOT, 'root', 'instance_admin', 'instance_admin', {
          displayName: 'Root Admin',
        }),
        inheritedAccess(OLGA, 'olga', 'organization', 'admin', {
          managedBy: { connectionId: CONN, connectionName: 'Okta' },
        }),
        inheritedAccess(BOB, 'bob', 'organization', 'viewer'),
      ],
    });
    const { root } = await render();
    const inheritedPanel = root.querySelector<HTMLElement>(
      'section[aria-labelledby="inherited-heading"]',
    )!;
    const directPanel = root.querySelector<HTMLElement>('[aria-labelledby="access-heading"]')!;
    expect(inheritedPanel).not.toBeNull();

    const rootRow = row(inheritedPanel, ROOT);
    expect(rootRow.textContent).toContain('root');
    expect(rootRow.textContent).toContain('Root Admin');
    expect(rootRow.querySelector('.role-cell')?.textContent?.trim()).toBe('Instance admin');
    expect(rootRow.querySelector('.since')?.textContent).toContain('Instance');

    const olgaRow = row(inheritedPanel, OLGA);
    expect(olgaRow.textContent).toContain('olga');
    expect(olgaRow.textContent).toContain('From SSO group sync: Okta');
    expect(olgaRow.querySelector('.role-cell')?.textContent?.trim()).toBe('Organization admin');
    expect(olgaRow.querySelector('.since')?.textContent).toContain('Organization');

    const bobInheritedRow = row(inheritedPanel, BOB);
    expect(bobInheritedRow.textContent).toContain('bob');
    expect(bobInheritedRow.querySelector('.role-cell')?.textContent?.trim()).toBe('Viewer');
    expect(bobInheritedRow.querySelector('.since')?.textContent).toContain('Organization');

    expect(inheritedPanel.querySelector('.panel-foot')?.textContent?.trim()).toBe('3 people');
    expect(inheritedPanel.querySelectorAll('select')).toHaveLength(0);
    expect(inheritedPanel.querySelectorAll('button')).toHaveLength(0);

    const bobDirectRow = row(directPanel, BOB);
    expect(bobDirectRow.querySelector('select')?.value).toBe('member');
    expect(button(bobDirectRow, 'Remove')).toBeDefined();
  });

  it('shows the singular count when one user has inherited access', async () => {
    setup({
      inherited: [inheritedAccess(ROOT, 'root', 'instance_admin', 'instance_admin')],
    });
    const { root } = await render();
    const panel = root.querySelector<HTMLElement>('section[aria-labelledby="inherited-heading"]')!;
    expect(panel.querySelector('.panel-foot')?.textContent?.trim()).toBe('1 person');
  });

  it('links to Settings → Members (selecting the project organization) and omits Settings → Users for non-instance admins', async () => {
    localStorage.setItem('qualor.organizationId', OTHER_ORG);
    try {
      const server = setup({ isInstanceAdmin: false });
      server.on('GET', '/api/v0/organizations', {
        body: page([
          { id: OTHER_ORG, key: 'other', name: 'Other', createdAt: '', updatedAt: '' },
          { id: ORG_ID, key: 'default', name: 'Default', createdAt: '', updatedAt: '' },
        ]),
      });
      const { fixture, root } = await render();
      const org = TestBed.inject(OrgContext);
      expect(org.currentId()).toBe(OTHER_ORG);

      const panel = root.querySelector<HTMLElement>(
        'section[aria-labelledby="inherited-heading"]',
      )!;
      expect(panel).not.toBeNull();
      expect(panel.textContent).toContain('No one has inherited access to this project.');
      const links = [...panel.querySelectorAll('a')];
      const membersLink = links.find((a) => a.textContent?.trim() === 'Settings → Members');
      const usersLink = links.find((a) => a.textContent?.trim() === 'Settings → Users');
      expect(membersLink?.getAttribute('href')).toBe('/settings/members');
      expect(usersLink).toBeUndefined();

      membersLink!.click();
      await settle(fixture);
      expect(org.currentId()).toBe(ORG_ID);
      expect(localStorage.getItem('qualor.organizationId')).toBe(ORG_ID);
    } finally {
      localStorage.removeItem('qualor.organizationId');
    }
  });

  it('shows Settings → Members and Settings → Users to instance admins', async () => {
    setup({ isInstanceAdmin: true });
    const { root } = await render();
    const panel = root.querySelector<HTMLElement>('section[aria-labelledby="inherited-heading"]')!;
    const links = [...panel.querySelectorAll('a')];
    expect(
      links.find((a) => a.textContent?.trim() === 'Settings → Members')?.getAttribute('href'),
    ).toBe('/settings/members');
    expect(
      links.find((a) => a.textContent?.trim() === 'Settings → Users')?.getAttribute('href'),
    ).toBe('/settings/users');
  });

  it('does not load inherited access when the caller cannot read organization members', async () => {
    const server = setup({ role: 'member' });
    await render();
    expect(server.requestsTo('GET', INHERITED)).toEqual([]);
  });

  it('loads more inherited access rows when paginated', async () => {
    const server = setup();
    server.on('GET', INHERITED, (req) => {
      if (req.query.get('cursor') === 'c2') {
        return { body: page([inheritedAccess(BOB, 'bob', 'organization', 'viewer')], null) };
      }
      return {
        body: page([inheritedAccess(ROOT, 'root', 'instance_admin', 'instance_admin')], 'c2'),
      };
    });
    const { fixture, root } = await render();
    const panel = root.querySelector<HTMLElement>('section[aria-labelledby="inherited-heading"]')!;
    expect(panel).not.toBeNull();
    expect(row(panel, ROOT).textContent).toContain('root');
    expect(row(panel, BOB)).toBeNull();

    button(panel, 'Load more').click();
    await settle(fixture);

    expect(row(panel, ROOT).textContent).toContain('root');
    expect(row(panel, BOB).textContent).toContain('bob');
    expect(button(panel, 'Load more')).toBeUndefined();
    expect(panel.querySelector('.panel-foot')?.textContent?.trim()).toBe('2 people');
  });

  it('shows an inherited access error inside its panel without hiding direct grants', async () => {
    const server = setup({ grants: [grant(BOB, 'bob', 'viewer')] });
    server.on('GET', INHERITED, { status: 500, body: problem(500, 'INTERNAL') });
    const { root } = await render();
    const directPanel = root.querySelector<HTMLElement>('[aria-labelledby="access-heading"]')!;
    expect(row(directPanel, BOB).textContent).toContain('bob');
    const alert = root.querySelector('section[aria-labelledby="inherited-heading"] [role="alert"]');
    expect(alert?.textContent).toContain('The request failed (HTTP 500, INTERNAL).');
    expect(
      root.querySelector('section[aria-labelledby="inherited-heading"]')?.textContent,
    ).not.toContain('No one has inherited access to this project.');
  });
});

describe('ProjectPage Access tab (rbac-audit.md §17)', () => {
  async function tabs(): Promise<(string | undefined)[]> {
    const fixture = TestBed.createComponent(ProjectPage);
    fixture.componentRef.setInput('projectId', PROJECT);
    await settle(fixture);
    const nav = (fixture.nativeElement as HTMLElement).querySelector('nav[aria-label="Project"]');
    return [...(nav?.querySelectorAll('a') ?? [])].map((a) => a.textContent?.trim());
  }

  it('shows Access to an organization admin in the community edition', async () => {
    setup({ features: [] });
    expect(await tabs()).toEqual([
      'Overview',
      'Branches and merge requests',
      'Issues',
      'Dependencies',
      'Code',
      'Access',
      'Settings',
    ]);
  });

  it('hides Access from a maintainer', async () => {
    setup({ role: 'member' });
    expect(await tabs()).not.toContain('Access');
  });
});
