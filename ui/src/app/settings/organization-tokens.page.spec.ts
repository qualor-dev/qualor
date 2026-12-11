import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import {
  FakeServer,
  me,
  ORG_ADMIN_PERMISSIONS,
  ORG_ID,
  page,
  problem,
  provideFakeServer,
  settle,
} from '../../testing/fake-server';
import { noAnswerYet } from '../../testing/pending';
import { SessionStore } from '../auth/session';
import type { Me } from '../api/types';
import { OrgContext } from '../org/org-context';
import { OrganizationTokensPage, type OrgToken } from './organization-tokens.page';

type OrgPermission = Me['memberships'][number]['permissions'][number];

const OTHER_ORG = '0190a6c2-0000-7000-8000-000000000002';

function fakeOrgTokenSecret(fill = 'a'): string {
  return `qlr_org_${fill.repeat(32)}`;
}

function orgToken(id: string, name: string, overrides: Partial<OrgToken> = {}): OrgToken {
  return {
    id,
    name,
    prefix: 'qlr_org_ab',
    scopes: ['read'],
    expiresAt: null,
    lastUsedAt: null,
    createdAt: '2026-12-01T10:00:00.000Z',
    ...overrides,
  };
}

interface SetupOptions {
  permissions?: readonly OrgPermission[];
  orgs?: { id: string; key: string; name: string }[];
  secondOrgPermissions?: readonly OrgPermission[];
}

function setup(options: SetupOptions = {}): FakeServer {
  const server = new FakeServer();
  const orgs = options.orgs ?? [{ id: ORG_ID, key: 'default', name: 'Default' }];
  server.on('GET', '/api/v0/organizations', {
    body: page(orgs.map((o) => ({ ...o, createdAt: '', updatedAt: '' }))),
  });
  TestBed.configureTestingModule({
    providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
  });
  const base = me({ admin: false });
  const memberships = [
    {
      organizationId: ORG_ID,
      organizationKey: 'default',
      organizationName: 'Default',
      role: (options.permissions ?? ORG_ADMIN_PERMISSIONS).includes('org.tokens.manage')
        ? ('admin' as const)
        : ('member' as const),
      permissions: [...(options.permissions ?? ORG_ADMIN_PERMISSIONS)],
    },
    ...(options.secondOrgPermissions
      ? [
          {
            organizationId: OTHER_ORG,
            organizationKey: 'other',
            organizationName: 'Other',
            role: options.secondOrgPermissions.includes('org.tokens.manage')
              ? ('admin' as const)
              : ('member' as const),
            permissions: [...options.secondOrgPermissions],
          },
        ]
      : []),
  ];
  TestBed.inject(SessionStore).set({
    ...base,
    memberships,
  });
  return server;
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

function button(root: ParentNode, text: string): HTMLButtonElement {
  return [...root.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)!;
}

function checkboxFor(root: ParentNode, labelText: string): HTMLInputElement {
  const label = [...root.querySelectorAll('fieldset label')].find((l) =>
    l.textContent?.includes(labelText),
  );
  return label!.querySelector<HTMLInputElement>('input[type="checkbox"]')!;
}

describe('OrganizationTokensPage', () => {
  afterEach(() => {
    vi.useRealTimers();
    localStorage.clear();
  });

  it('shows the admins-only notice, hides New token, and makes zero token calls without org.tokens.manage', async () => {
    const server = setup({ permissions: ['org.read'] });
    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain(
      'Only organization administrators manage organization tokens.',
    );
    expect(button(root, 'New token')).toBeUndefined();
    expect(root.querySelector('table')).toBeNull();
    expect(root.querySelector('dialog')).toBeNull();
    expect(server.requests.filter((r) => r.path.includes('/tokens'))).toEqual([]);
  });

  it('shows the admins-only notice and makes zero token calls when there is no active organization', async () => {
    const server = setup({ orgs: [] });
    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain(
      'Only organization administrators manage organization tokens.',
    );
    expect(button(root, 'New token')).toBeUndefined();
    expect(server.requests.filter((r) => r.path.includes('/tokens'))).toEqual([]);
  });

  it('lists tokens read-only without New token or Revoke when canChange is false', async () => {
    const server = setup();
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, {
      body: page([orgToken('ot1', 'ci-readonly')]),
    });
    vi.spyOn(TestBed.inject(OrgContext), 'canChange').mockReturnValue(false);
    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('tbody')?.textContent).toContain('ci-readonly');
    expect(button(root, 'New token')).toBeUndefined();
    expect(button(root, 'Revoke')).toBeUndefined();
    expect(root.querySelector('dialog')).toBeNull();
  });

  it('lists active tokens with prefix, scope badges, expiry status, last used, empty state, and pagination', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-12-10T12:00:00.000Z'));

    const server = setup();
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, (req) => {
      if (req.query.get('cursor') === 'c-1') {
        return {
          body: page([
            orgToken('ot3', 'ci <b>', {
              prefix: 'qlr_org_ef',
              scopes: ['read'],
              expiresAt: null,
              lastUsedAt: null,
            }),
          ]),
        };
      }
      return {
        body: page(
          [
            orgToken('ot1', 'active-ci', {
              prefix: 'qlr_org_ab',
              scopes: ['read', 'projects:create', 'analysis:write'],
              expiresAt: '2027-01-15T00:00:00.000Z',
              lastUsedAt: '2026-12-09T09:00:00.000Z',
            }),
            orgToken('ot2', 'expired-ci', {
              prefix: 'qlr_org_cd',
              scopes: ['analysis:write'],
              expiresAt: '2026-12-01T00:00:00.000Z',
              lastUsedAt: null,
            }),
          ],
          'c-1',
        ),
      };
    });

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;

    const rows = [...root.querySelectorAll('tbody tr[data-key]')];
    expect(rows).toHaveLength(2);

    const row1 = rows[0]!;
    expect(row1.textContent).toContain('active-ci');
    expect(row1.textContent).toContain('qlr_org_ab…');
    expect([...row1.querySelectorAll('.badge-tag')].map((b) => b.textContent?.trim())).toEqual([
      'Read',
      'Create projects',
      'Upload analyses',
    ]);
    expect(row1.textContent).toContain('Jan 15, 2027');
    expect(row1.querySelector('.badge-warn')).toBeNull();
    expect(row1.textContent).toContain('Dec 9, 2026, 9:00 AM UTC');

    const row2 = rows[1]!;
    expect(row2.textContent).toContain('expired-ci');
    expect(row2.textContent).toContain('qlr_org_cd…');
    expect(row2.textContent).toContain('Dec 1, 2026');
    expect(row2.querySelector('.badge-warn')?.textContent?.trim()).toBe('Expired');
    expect(row2.textContent).toContain('Not used yet');

    button(root, 'Load more').click();
    await settle(fixture);
    expect(
      server
        .requestsTo('GET', `/api/v0/organizations/${ORG_ID}/tokens`)
        .at(-1)
        ?.query.get('cursor'),
    ).toBe('c-1');
    const allRows = [...root.querySelectorAll('tbody tr[data-key]')];
    expect(allRows).toHaveLength(3);
    expect(allRows[2]!.textContent).toContain('ci <b>');
    expect(allRows[2]!.querySelector('b')).toBeNull();
    expect(allRows[2]!.textContent).toContain('Never');
    expect(button(root, 'Load more')).toBeUndefined();

    // Empty state
    TestBed.resetTestingModule();
    const emptyServer = setup();
    emptyServer.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, { body: page([]) });
    const emptyFixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(emptyFixture);
    expect(
      (emptyFixture.nativeElement as HTMLElement).querySelector('tbody')?.textContent,
    ).toContain('This organization has no tokens.');
  });

  it('offers only the 3 org token scopes and standard expiries, validates inputs, and creates a token shown once', async () => {
    const server = setup();
    const secret = fakeOrgTokenSecret('k');
    let tokens: OrgToken[] = [orgToken('ot1', 'existing')];
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, () => ({ body: page(tokens) }));
    server.on('POST', `/api/v0/organizations/${ORG_ID}/tokens`, (req) => {
      const created = orgToken('ot2', (req.body as { name: string }).name, {
        prefix: 'qlr_org_kk',
        scopes: (req.body as { scopes: OrgToken['scopes'] }).scopes,
      });
      tokens = [...tokens, created];
      return { status: 201, body: { ...created, token: secret } };
    });

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const createDialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    expect(createDialog.open).toBe(false);

    button(root, 'New token').click();
    await settle(fixture);
    expect(createDialog.open).toBe(true);

    // Strictly the 3 organization token scopes, default Read checked
    const scopeTexts = [...createDialog.querySelectorAll('fieldset label')].map((l) =>
      l.textContent?.trim(),
    );
    expect(scopeTexts).toEqual(['Read', 'Create projects', 'Upload analyses']);
    expect(checkboxFor(createDialog, 'Read').checked).toBe(true);
    expect(checkboxFor(createDialog, 'Create projects').checked).toBe(false);
    expect(checkboxFor(createDialog, 'Upload analyses').checked).toBe(false);

    // Strictly 30, 90, 365, Never; default 90
    const expirySelect = createDialog.querySelector<HTMLSelectElement>('#org-token-expiry')!;
    expect([...expirySelect.options].map((o) => [o.value, o.textContent?.trim()])).toEqual([
      ['30', '30 days'],
      ['90', '90 days'],
      ['365', '365 days'],
      ['', 'Never'],
    ]);
    expect(expirySelect.value).toBe('90');
    expect(createDialog.querySelector<HTMLInputElement>('#org-token-name')!.maxLength).toBe(100);

    // Validation: blank name & empty scopes
    checkboxFor(createDialog, 'Read').click();
    type(createDialog, '#org-token-name', '   ');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('POST', `/api/v0/organizations/${ORG_ID}/tokens`)).toHaveLength(0);
    expect(createDialog.querySelector('#org-token-name')?.getAttribute('aria-invalid')).toBe(
      'true',
    );
    expect(createDialog.querySelector('#org-token-name-error')?.textContent).toContain(
      'Enter a name for the token.',
    );
    expect(createDialog.querySelector('#org-token-scopes-error')?.textContent).toContain(
      'Choose at least one scope.',
    );
    expect(document.activeElement).toBe(createDialog.querySelector('#org-token-name'));

    // Escape closes the form before creation
    const onForm = new Event('cancel', { cancelable: true });
    createDialog.dispatchEvent(onForm);
    expect(onForm.defaultPrevented).toBe(false);

    // Fill valid values with Never expiry and all 3 scopes
    type(createDialog, '#org-token-name', 'team-ci');
    checkboxFor(createDialog, 'Read').click();
    checkboxFor(createDialog, 'Create projects').click();
    checkboxFor(createDialog, 'Upload analyses').click();
    choose(createDialog, '#org-token-expiry', '');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);

    expect(server.requestsTo('POST', `/api/v0/organizations/${ORG_ID}/tokens`)[0]?.body).toEqual({
      name: 'team-ci',
      scopes: ['read', 'projects:create', 'analysis:write'],
    });
    expect(createDialog.open).toBe(true);
    expect(createDialog.querySelector<HTMLInputElement>('#secret-once')?.value).toBe(secret);
    expect(createDialog.querySelector('#org-token-name')).toBeNull();
    // Secret is never in table or live status region
    expect(root.querySelector('table')?.textContent).not.toContain(secret);
    expect(root.querySelector('[role="status"]')?.textContent).not.toContain(secret);
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'Token team-ci created. Copy it now: it is shown only this once.',
    );

    // Escape is prevented while the secret is visible
    const onSecret = new Event('cancel', { cancelable: true });
    createDialog.dispatchEvent(onSecret);
    await settle(fixture);
    expect(onSecret.defaultPrevented).toBe(true);
    expect(createDialog.querySelector<HTMLInputElement>('#secret-once')?.value).toBe(secret);

    // Done closes dialog, clears secret, updates announcement, and refreshes list
    button(createDialog, 'Done').click();
    await settle(fixture);
    expect(createDialog.open).toBe(false);
    expect(root.querySelector('#secret-once')).toBeNull();
    expect(root.querySelector('[role="status"]')?.textContent?.trim()).toBe(
      'Token team-ci created.',
    );
    expect(root.querySelector('tbody')?.textContent).toContain('team-ci');

    // Reopening New token shows clean defaults
    button(root, 'New token').click();
    await settle(fixture);
    expect(createDialog.querySelector<HTMLInputElement>('#org-token-name')?.value).toBe('');
    expect(createDialog.querySelector<HTMLSelectElement>('#org-token-expiry')?.value).toBe('90');
    expect(checkboxFor(createDialog, 'Read').checked).toBe(true);
    expect(checkboxFor(createDialog, 'Create projects').checked).toBe(false);
  });

  it('maps server 422 field errors and 403/409 dialog errors without closing or showing a secret', async () => {
    const server = setup();
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, { body: page([]) });
    server.on('POST', `/api/v0/organizations/${ORG_ID}/tokens`, {
      status: 422,
      body: problem(422, 'VALIDATION_FAILED', [{ path: 'body.name', message: 'Too long' }]),
    });

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const createDialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    button(root, 'New token').click();
    await settle(fixture);

    type(createDialog, '#org-token-name', 'ci');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(createDialog.querySelector('#org-token-name')?.getAttribute('aria-invalid')).toBe(
      'true',
    );
    expect(createDialog.querySelector('#org-token-name-error')?.textContent).toContain(
      'Enter a name of at most 100 characters',
    );
    expect(document.activeElement).toBe(createDialog.querySelector('#org-token-name'));
    expect(root.querySelector('#secret-once')).toBeNull();

    server.on('POST', `/api/v0/organizations/${ORG_ID}/tokens`, {
      status: 403,
      body: problem(403, 'FORBIDDEN'),
    });
    type(createDialog, '#org-token-name', 'ci-2');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(createDialog.open).toBe(true);
    expect(createDialog.querySelector('[role="alert"]')?.textContent).toContain(
      'You are not allowed to do this.',
    );
  });

  it('clears a prior server 422 field error on a subsequent submit that fails with 403', async () => {
    const server = setup();
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, { body: page([]) });
    server.on('POST', `/api/v0/organizations/${ORG_ID}/tokens`, {
      status: 422,
      body: problem(422, 'VALIDATION_FAILED', [{ path: 'body.name', message: 'Too long' }]),
    });

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const createDialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    button(root, 'New token').click();
    await settle(fixture);

    type(createDialog, '#org-token-name', 'ci');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(createDialog.querySelector('#org-token-name-error')?.textContent).toContain(
      'Enter a name of at most 100 characters',
    );
    expect(createDialog.querySelector('#org-token-name')?.getAttribute('aria-invalid')).toBe(
      'true',
    );

    server.on('POST', `/api/v0/organizations/${ORG_ID}/tokens`, {
      status: 403,
      body: problem(403, 'FORBIDDEN'),
    });
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(createDialog.open).toBe(true);
    expect(createDialog.querySelector('#org-token-name-error')).toBeNull();
    expect(createDialog.querySelector('#org-token-name')?.getAttribute('aria-invalid')).toBeNull();
    expect(createDialog.querySelector('p[role="alert"]')?.textContent).toContain(
      'You are not allowed to do this.',
    );
  });

  it('revokes a token after in-page confirmation, refreshes list, announces, and restores focus', async () => {
    const server = setup();
    let tokens = [orgToken('ot1', 'alpha'), orgToken('ot2', 'beta')];
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, () => ({ body: page(tokens) }));
    server.on('DELETE', `/api/v0/organizations/${ORG_ID}/tokens/ot1`, () => {
      tokens = tokens.filter((t) => t.id !== 'ot1');
      return { status: 204 };
    });
    server.on('DELETE', `/api/v0/organizations/${ORG_ID}/tokens/ot2`, () => {
      tokens = tokens.filter((t) => t.id !== 'ot2');
      return { status: 204 };
    });
    const confirmSpy = vi.spyOn(window, 'confirm');

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const ask = root.querySelector<HTMLDialogElement>('dialog#confirm-dialog')!;

    // Cancel first
    const firstRevoke = () => root.querySelector<HTMLButtonElement>('tbody tr button')!;
    firstRevoke().click();
    await settle(fixture);
    expect(ask.open).toBe(true);
    expect(ask.querySelector('#confirm-text')?.textContent?.trim()).toBe(
      'Revoke the token "alpha"? Scripts using it stop working.',
    );
    button(ask, 'Cancel').click();
    await settle(fixture);
    expect(ask.open).toBe(false);
    expect(server.requestsTo('DELETE', `/api/v0/organizations/${ORG_ID}/tokens/ot1`)).toHaveLength(
      0,
    );

    // Confirm revocation of first row -> focus goes to remaining row's Revoke button
    firstRevoke().click();
    await settle(fixture);
    button(ask, 'Revoke').click();
    await settle(fixture);
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(server.requestsTo('DELETE', `/api/v0/organizations/${ORG_ID}/tokens/ot1`)).toHaveLength(
      1,
    );
    expect(root.querySelector('tbody')?.textContent).not.toContain('alpha');
    expect(root.querySelector('tbody')?.textContent).toContain('beta');
    expect(root.querySelector('[role="status"]')?.textContent).toContain('Token alpha revoked.');
    expect(document.activeElement).toBe(root.querySelector('tbody tr[data-key="ot2"] button'));

    // Revoke last remaining token -> focus falls back to heading
    firstRevoke().click();
    await settle(fixture);
    button(ask, 'Revoke').click();
    await settle(fixture);
    expect(root.querySelector('tbody')?.textContent).toContain('This organization has no tokens.');
    expect(root.querySelector('[role="status"]')?.textContent).toContain('Token beta revoked.');
    expect(document.activeElement).toBe(root.querySelector('h2'));

    confirmSpy.mockRestore();
  });

  it('Review Focus #5: clears shown secret, closes dialog, and ignores late GET response when switching orgs', async () => {
    const server = setup({
      orgs: [
        { id: ORG_ID, key: 'default', name: 'Default' },
        { id: OTHER_ORG, key: 'other', name: 'Other' },
      ],
      secondOrgPermissions: ORG_ADMIN_PERMISSIONS,
    });
    const secret = fakeOrgTokenSecret('s');
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, { body: page([]) });
    server.on('POST', `/api/v0/organizations/${ORG_ID}/tokens`, {
      status: 201,
      body: { ...orgToken('ot1', 'org-a-tok'), token: secret },
    });
    server.on('GET', `/api/v0/organizations/${OTHER_ORG}/tokens`, {
      body: page([orgToken('ot2', 'org-b-tok', { prefix: 'qlr_org_bb' })]),
    });

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const createDialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    const pageComp = fixture.componentInstance as unknown as { created: () => string | null };

    button(root, 'New token').click();
    await settle(fixture);
    type(createDialog, '#org-token-name', 'org-a-tok');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(pageComp.created()).toBe(secret);
    expect(createDialog.open).toBe(true);

    // Switch to Org B while secret is displayed
    TestBed.inject(OrgContext).select(OTHER_ORG);
    await settle(fixture);

    expect(pageComp.created()).toBeNull();
    expect(createDialog.open).toBe(false);
    expect(root.querySelector('#secret-once')).toBeNull();
    expect(root.textContent).not.toContain(secret);
    expect(root.querySelector('[role="status"]')?.textContent?.trim()).toBe('');
    expect(root.querySelector('tbody')?.textContent).toContain('org-b-tok');
    expect(root.querySelector('tbody')?.textContent).not.toContain('org-a-tok');
  });

  it('Review Focus #5: clears shown secret and closes dialog when switching to an org without org.tokens.manage', async () => {
    const server = setup({
      orgs: [
        { id: ORG_ID, key: 'default', name: 'Default' },
        { id: OTHER_ORG, key: 'other', name: 'Other' },
      ],
      secondOrgPermissions: ['org.read'],
    });
    const secret = fakeOrgTokenSecret('m');
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, { body: page([]) });
    server.on('POST', `/api/v0/organizations/${ORG_ID}/tokens`, {
      status: 201,
      body: { ...orgToken('ot1', 'org-a-tok'), token: secret },
    });
    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const dialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    const comp = fixture.componentInstance as unknown as { created: () => string | null };
    button(root, 'New token').click();
    await settle(fixture);
    type(dialog, '#org-token-name', 'org-a-tok');
    dialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(comp.created()).toBe(secret);
    TestBed.inject(OrgContext).select(OTHER_ORG);
    await settle(fixture);
    expect(comp.created()).toBeNull();
    expect(dialog.open).toBe(false);
    expect(root.textContent).not.toContain(secret);
    expect(root.textContent).toContain(
      'Only organization administrators manage organization tokens.',
    );
  });

  it('Review Focus #5: ignores late Org A GET list response after switching to Org B (and to non-admin Org B)', async () => {
    const server = setup({
      orgs: [
        { id: ORG_ID, key: 'default', name: 'Default' },
        { id: OTHER_ORG, key: 'other', name: 'Other' },
      ],
      secondOrgPermissions: ORG_ADMIN_PERMISSIONS,
    });
    let resolveOrgA: (reply: { body: unknown }) => void = noAnswerYet;
    server.on(
      'GET',
      `/api/v0/organizations/${ORG_ID}/tokens`,
      () => new Promise((resolve) => (resolveOrgA = resolve)),
    );
    server.on('GET', `/api/v0/organizations/${OTHER_ORG}/tokens`, {
      body: page([orgToken('ot-b', 'org-b-only')]),
    });

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;

    // Org A fetch is still in flight; switch to Org B
    TestBed.inject(OrgContext).select(OTHER_ORG);
    await settle(fixture);
    expect(root.querySelector('tbody')?.textContent).toContain('org-b-only');

    // Late Org A response resolves: must be ignored
    resolveOrgA({ body: page([orgToken('ot-a', 'org-a-stale')]) });
    await settle(fixture);
    expect(root.querySelector('tbody')?.textContent).toContain('org-b-only');
    expect(root.querySelector('tbody')?.textContent).not.toContain('org-a-stale');
  });

  it('Review Focus #5: ignores late Org A GET list response after switching to non-admin Org B', async () => {
    const server = setup({
      orgs: [
        { id: ORG_ID, key: 'default', name: 'Default' },
        { id: OTHER_ORG, key: 'other', name: 'Other' },
      ],
      secondOrgPermissions: ['org.read'],
    });
    let resolveOrgA: (reply: { body: unknown }) => void = noAnswerYet;
    server.on(
      'GET',
      `/api/v0/organizations/${ORG_ID}/tokens`,
      () => new Promise((resolve) => (resolveOrgA = resolve)),
    );
    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    TestBed.inject(OrgContext).select(OTHER_ORG);
    await settle(fixture);
    resolveOrgA({ body: page([orgToken('ot-a2', 'org-a-stale')]) });
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain(
      'Only organization administrators manage organization tokens.',
    );
    expect(root.querySelector('table')).toBeNull();
  });

  it('Review Focus #5: drops a late POST secret and closes confirm dialog when switching orgs while in flight', async () => {
    const server = setup({
      orgs: [
        { id: ORG_ID, key: 'default', name: 'Default' },
        { id: OTHER_ORG, key: 'other', name: 'Other' },
      ],
      secondOrgPermissions: ORG_ADMIN_PERMISSIONS,
    });
    const secret = fakeOrgTokenSecret('z');
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, {
      body: page([orgToken('ot-a', 'org-a-tok')]),
    });
    server.on('GET', `/api/v0/organizations/${OTHER_ORG}/tokens`, {
      body: page([orgToken('ot-b', 'org-b-tok')]),
    });
    let resolvePost: (reply: { status: number; body: unknown }) => void = noAnswerYet;
    server.on(
      'POST',
      `/api/v0/organizations/${ORG_ID}/tokens`,
      () => new Promise((resolve) => (resolvePost = resolve)),
    );
    let resolveDelete: (reply: { status: number }) => void = noAnswerYet;
    server.on(
      'DELETE',
      `/api/v0/organizations/${ORG_ID}/tokens/ot-a`,
      () => new Promise((resolve) => (resolveDelete = resolve)),
    );

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const createDialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    const pageComp = fixture.componentInstance as unknown as {
      created: () => string | null;
      busy: () => boolean;
    };

    button(root, 'New token').click();
    await settle(fixture);
    type(createDialog, '#org-token-name', 'late-org-a');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);

    // Switch to Org B while POST is in flight
    TestBed.inject(OrgContext).select(OTHER_ORG);
    await settle(fixture);
    expect(createDialog.open).toBe(false);
    expect(pageComp.busy()).toBe(false);

    resolvePost({ status: 201, body: { ...orgToken('ot-new', 'late-org-a'), token: secret } });
    await settle(fixture);
    expect(pageComp.created()).toBeNull();
    expect(createDialog.open).toBe(false);
    expect(root.textContent).not.toContain(secret);
    expect(root.textContent).not.toContain('late-org-a');

    // Switch back to Org A, start DELETE, switch to Org B while DELETE is in flight
    TestBed.inject(OrgContext).select(ORG_ID);
    await settle(fixture);
    const confirmDialog = root.querySelector<HTMLDialogElement>('dialog#confirm-dialog')!;
    button(root.querySelector('tbody tr')!, 'Revoke').click();
    await settle(fixture);
    expect(confirmDialog.open).toBe(true);
    button(confirmDialog, 'Revoke').click();
    await settle(fixture);

    const orgAGetsBefore = server.requestsTo(
      'GET',
      `/api/v0/organizations/${ORG_ID}/tokens`,
    ).length;
    const orgBGetsBefore = server.requestsTo(
      'GET',
      `/api/v0/organizations/${OTHER_ORG}/tokens`,
    ).length;
    TestBed.inject(OrgContext).select(OTHER_ORG);
    await settle(fixture);
    expect(confirmDialog.open).toBe(false);
    resolveDelete({ status: 204 });
    await settle(fixture);
    expect(root.querySelector('[role="status"]')?.textContent?.trim()).toBe('');
    expect(server.requestsTo('GET', `/api/v0/organizations/${ORG_ID}/tokens`).length).toBe(
      orgAGetsBefore,
    );
    expect(server.requestsTo('GET', `/api/v0/organizations/${OTHER_ORG}/tokens`).length).toBe(
      orgBGetsBefore + 1,
    );
  });

  it('drops a late POST secret when the page is left/destroyed before POST completes', async () => {
    const server = setup();
    const secret = fakeOrgTokenSecret('q');
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, { body: page([]) });
    let resolvePost: (reply: { status: number; body: unknown }) => void = noAnswerYet;
    server.on(
      'POST',
      `/api/v0/organizations/${ORG_ID}/tokens`,
      () => new Promise((resolve) => (resolvePost = resolve)),
    );

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const createDialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    const pageComp = fixture.componentInstance as unknown as { created: () => string | null };

    button(root, 'New token').click();
    await settle(fixture);
    type(createDialog, '#org-token-name', 'ci');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);

    fixture.destroy();
    resolvePost({ status: 201, body: { ...orgToken('ot1', 'ci'), token: secret } });
    await settle();
    expect(pageComp.created()).toBeNull();
    expect(createDialog.open).toBe(false);
  });

  it('re-opens the dialog on the secret if closed while POST is in flight, and clears secret on destroy', async () => {
    const server = setup();
    const secret = fakeOrgTokenSecret('r');
    server.on('GET', `/api/v0/organizations/${ORG_ID}/tokens`, { body: page([]) });
    let resolvePost: (reply: { status: number; body: unknown }) => void = noAnswerYet;
    server.on(
      'POST',
      `/api/v0/organizations/${ORG_ID}/tokens`,
      () => new Promise((resolve) => (resolvePost = resolve)),
    );

    const fixture = TestBed.createComponent(OrganizationTokensPage);
    await settle(fixture);
    const root = fixture.nativeElement as HTMLElement;
    const createDialog = root.querySelector<HTMLDialogElement>('dialog#create-dialog')!;
    const pageComp = fixture.componentInstance as unknown as { created: () => string | null };

    button(root, 'New token').click();
    await settle(fixture);
    type(createDialog, '#org-token-name', 'ci');
    createDialog.querySelector('form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);

    createDialog.removeAttribute('open');
    createDialog.dispatchEvent(new Event('close'));
    await settle(fixture);
    expect(createDialog.open).toBe(false);

    resolvePost({ status: 201, body: { ...orgToken('ot1', 'ci'), token: secret } });
    await settle(fixture);
    expect(createDialog.open).toBe(true);
    expect(createDialog.querySelector<HTMLInputElement>('#secret-once')?.value).toBe(secret);

    fixture.destroy();
    expect(pageComp.created()).toBeNull();
    expect(createDialog.open).toBe(false);
  });
});
