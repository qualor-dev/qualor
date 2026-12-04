import { noAnswerYet } from '../../testing/pending';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router, withComponentInputBinding } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import {
  FakeServer,
  me,
  ORG_ID,
  page,
  problem,
  provideFakeServer,
  settle,
} from '../../testing/fake-server';
import { SessionStore } from '../auth/session';
import { OrgContext } from '../org/org-context';
import { type Project, ProjectsPage } from './projects.page';

const OTHER_ORG_ID = '0190a6c2-0000-7000-8000-000000000002';

function project(id: string, name: string, overrides: Partial<Project> = {}): Project {
  return {
    id,
    organizationId: ORG_ID,
    key: `acme/${id}`,
    name,
    mainBranchName: 'main',
    qualityGateId: null,
    newCodeDefinition: null,
    scmConnectionId: null,
    scmProjectRef: null,
    createdAt: '2026-09-01T00:00:00.000Z',
    updatedAt: '2026-09-01T00:00:00.000Z',
    mainBranch: {
      id: `${id}-main`,
      name: 'main',
      gateStatus: 'failed',
      lastAnalysisId: `${id}-a1`,
      lastAnalyzedAt: '2026-09-15T09:00:00.000Z',
      measures: { issues: 9, coverage: 65.74, duplicated_lines_density: 1.25, ncloc: 12345 },
    },
    permissions: ['project.read'],
    autoFix: { available: false, enabled: true, organizationEnabled: false, excludedFromAi: false },
    aiReview: { enabled: false, organizationEnabled: false, reason: 'review_disabled' },
    vulnerabilities: null,
    ...overrides,
  };
}

const text = (el: Element | null | undefined) => el?.textContent?.replace(/\s+/g, ' ').trim();

describe('ProjectsPage', () => {
  let server: FakeServer;

  function configure(admin: boolean) {
    server = new FakeServer();
    server.on('GET', '/api/v0/organizations', {
      body: page([{ id: ORG_ID, key: 'default', name: 'Default', createdAt: '', updatedAt: '' }]),
    });
    TestBed.configureTestingModule({
      imports: [ProjectsPage],
      providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
    });
    TestBed.inject(SessionStore).set(me({ admin }));
  }

  beforeEach(() => configure(true));

  async function render(q?: string) {
    const fixture = TestBed.createComponent(ProjectsPage);
    if (q !== undefined) fixture.componentRef.setInput('q', q);
    await settle(fixture);
    return { fixture, root: fixture.nativeElement as HTMLElement };
  }

  const buttonNamed = (root: HTMLElement, name: string) =>
    [...root.querySelectorAll('button')].find((b) => b.textContent?.trim() === name);
  const openCreate = (root: HTMLElement) => buttonNamed(root, 'New project')!.click();

  const type = (root: HTMLElement, id: string, value: string) => {
    const input = root.querySelector<HTMLInputElement>(id)!;
    input.value = value;
    input.dispatchEvent(new Event('input'));
  };

  /** The projects list's `vulnerabilities` with nothing new, and the given counts. */
  const vulns = (
    over: Partial<NonNullable<Project['vulnerabilities']>> = {},
  ): NonNullable<Project['vulnerabilities']> => ({
    newIn: { main: false, branches: 0, versions: 0 },
    main: { critical: 0, high: 0 },
    exploited: null,
    vulnerableReleases: 0,
    ...over,
  });
  const vulnCell = (row: Element | undefined) => row?.querySelectorAll('td')[2];
  const chipTexts = (cell: Element | undefined) =>
    [...(cell?.querySelectorAll('q-severity-chips .badge') ?? [])].map((b) => text(b));
  const hidden = (cell: Element | undefined) =>
    text(cell?.querySelector(':scope > .visually-hidden'));

  describe('the Vulnerabilities column (brief §A)', () => {
    it('comes after Quality gate', async () => {
      server.on('GET', '/api/v0/projects', { body: page([project('payments', 'Payments API')]) });
      const { root } = await render();
      expect([...root.querySelectorAll('thead th')].map((th) => text(th)).slice(0, 4)).toEqual([
        'Project',
        'Quality gate',
        'Vulnerabilities',
        'Issues',
      ]);
    });

    it("shows main's non-zero Critical and High chips, the affected releases and a label", async () => {
      server.on('GET', '/api/v0/projects', {
        body: page([
          project('shop', 'Shop', {
            mainBranchName: 'master',
            vulnerabilities: vulns({ main: { critical: 7, high: 23 }, vulnerableReleases: 5 }),
          }),
          project('high', 'Only high', {
            vulnerabilities: vulns({ main: { critical: 0, high: 2 }, vulnerableReleases: 1 }),
          }),
        ]),
      });
      const { root } = await render();
      const [shop, high] = [...root.querySelectorAll('tbody tr')].map(vulnCell);
      expect(chipTexts(shop)).toEqual(['7 Critical', '23 High']);
      expect(shop?.querySelector('.badge-critical')).not.toBeNull();
      expect(shop?.querySelector('.badge-high')).not.toBeNull();
      // The chips are hidden from screen readers: the sentence says it once.
      expect(shop?.querySelector('q-severity-chips')?.getAttribute('aria-hidden')).toBe('true');
      expect(hidden(shop)).toBe('Open on master: 7 critical, 23 high');
      const releases = shop?.querySelector<HTMLAnchorElement>('a.vuln-releases');
      expect(text(releases)).toBe('5 releases');
      expect(releases?.getAttribute('aria-label')).toBe('5 releases affected');
      expect(releases?.getAttribute('href')).toBe('/projects/shop/vulnerabilities');
      expect(chipTexts(high)).toEqual(['2 High']);
      expect(hidden(high)).toBe('Open on main: 2 high');
      expect(text(high?.querySelector('a.vuln-releases'))).toBe('1 release');
      expect(high?.querySelector('a.vuln-releases')?.getAttribute('aria-label')).toBe(
        '1 release affected',
      );
    });

    it('shows the exploited chip only with a number (vuln.priority) above zero', async () => {
      server.on('GET', '/api/v0/projects', {
        body: page([
          project('kev', 'KEV', {
            vulnerabilities: vulns({ main: { critical: 9, high: 38 }, exploited: 3 }),
          }),
          project('nokev', 'No KEV', {
            vulnerabilities: vulns({ main: { critical: 9, high: 38 }, exploited: 0 }),
          }),
          project('community', 'Community', {
            vulnerabilities: vulns({ main: { critical: 9, high: 38 }, exploited: null }),
          }),
        ]),
      });
      const { root } = await render();
      const [kev, nokev, community] = [...root.querySelectorAll('tbody tr')].map(vulnCell);
      expect(chipTexts(kev)).toEqual(['9 Critical', '38 High', '3 exploited']);
      expect(text(kev?.querySelector('.badge-exploited'))).toBe('3 exploited');
      expect(hidden(kev)).toBe('Open on main: 9 critical, 38 high; 3 exploited');
      expect(nokev?.querySelector('.badge-exploited')).toBeNull();
      expect(community?.querySelector('.badge-exploited')).toBeNull();
      expect(hidden(community)).not.toContain('exploited');
    });

    it('says none is open on main, without chips or a releases link', async () => {
      server.on('GET', '/api/v0/projects', {
        body: page([project('clean', 'Clean', { vulnerabilities: vulns() })]),
      });
      const { root } = await render();
      const cell = vulnCell(root.querySelector('tbody tr') ?? undefined);
      expect(text(cell?.querySelector('.vuln-facts'))).toBe('No critical or high');
      expect(cell?.querySelector('q-severity-chips')).toBeNull();
      expect(cell?.querySelector('a.vuln-releases')).toBeNull();
      expect(hidden(cell)).toBe('No critical or high open on main');
    });

    it('shows a dash while monitoring is off, or before main has an inventory', async () => {
      server.on('GET', '/api/v0/projects', {
        body: page([
          project('off', 'Off', { vulnerabilities: null }),
          project('fresh', 'Fresh', { vulnerabilities: vulns({ main: null }) }),
        ]),
      });
      const { root } = await render();
      const [off, fresh] = [...root.querySelectorAll('tbody tr')].map(vulnCell);
      expect(text(off?.querySelector('[aria-hidden="true"]'))).toBe('–');
      expect(text(off?.querySelector('.visually-hidden'))).toBe('Not monitored');
      expect(off?.querySelector('.badge')).toBeNull();
      expect(text(fresh?.querySelector('.vuln-facts'))).toBe('–');
      expect(hidden(fresh)).toBe('No vulnerability counts for main yet');
    });

    it('drops the dash when the releases say more than main can', async () => {
      server.on('GET', '/api/v0/projects', {
        body: page([
          project('tags', 'Tags only', {
            vulnerabilities: vulns({ main: null, exploited: 1, vulnerableReleases: 2 }),
          }),
        ]),
      });
      const { root } = await render();
      const cell = vulnCell(root.querySelector('tbody tr') ?? undefined);
      expect(text(cell?.querySelector('.vuln-facts'))).toBe('1 exploited 2 releases');
      expect(hidden(cell)).toBe('No vulnerability counts for main yet; 1 exploited');
    });

    it('shows a dash, and the new marker, for an older server without the counts', async () => {
      server.on('GET', '/api/v0/projects', {
        body: page([
          project('old', 'Old server', {
            // A server before the counts sends newIn alone.
            vulnerabilities: {
              newIn: { main: true, branches: 0, versions: 0 },
            } as Project['vulnerabilities'],
          }),
        ]),
      });
      const { root } = await render();
      const cell = vulnCell(root.querySelector('tbody tr') ?? undefined);
      expect(text(cell?.querySelector('.vuln-facts'))).toBe('–');
      expect(cell?.querySelector('q-severity-chips')).toBeNull();
      expect(cell?.querySelector('a.vuln-releases')).toBeNull();
      expect(text(cell?.querySelector('.vuln-new a.badge'))).toBe('New vulnerabilities in main');
    });
  });

  it('links the new marker under the chips to the vulnerabilities tab when something is new', async () => {
    server.on('GET', '/api/v0/projects', {
      body: page([
        project('payments', 'Payments API', {
          vulnerabilities: {
            newIn: { main: true, branches: 0, versions: 2 },
            main: null,
            exploited: null,
            vulnerableReleases: null,
          },
        }),
        project('quiet', 'Quiet', {
          vulnerabilities: {
            newIn: { main: false, branches: 0, versions: 0 },
            main: null,
            exploited: null,
            vulnerableReleases: null,
          },
        }),
        project('none', 'None', { vulnerabilities: null }),
      ]),
    });
    const { root } = await render();
    const rows = [...root.querySelectorAll('tbody tr')];
    const badge = vulnCell(rows[0])!.querySelector<HTMLAnchorElement>(
      '.vuln-new a.badge.badge-high',
    )!;
    expect(badge.textContent?.trim()).toBe('New vulnerabilities in main and 2 versions');
    expect(badge.getAttribute('href')).toBe('/projects/payments/vulnerabilities');
    expect(rows[1]!.querySelector('a.badge')).toBeNull();
    expect(rows[2]!.querySelector('a.badge')).toBeNull();
    expect(rows[0]!.querySelectorAll('td')).toHaveLength(rows[2]!.querySelectorAll('td').length);
  });

  it('lists projects of the current organization with gate and formatted measures', async () => {
    server.on('GET', '/api/v0/projects', {
      body: page([
        project('payments', 'Payments API'),
        project('legacy', 'Legacy Billing', { mainBranch: null }),
      ]),
    });
    const { root } = await render();
    const rows = [...root.querySelectorAll('tbody tr')].map((tr) =>
      [...tr.querySelectorAll('td')].map((td) => td.textContent?.replace(/\s+/g, ' ').trim()),
    );
    expect(rows[0]?.slice(0, 7)).toEqual([
      'Payments APIacme/payments',
      'Failed',
      '– Not monitored',
      '9',
      '65.7 %',
      '1.3 %',
      '12,345',
    ]);
    expect(rows[1]).toEqual([
      'Legacy Billingacme/legacy',
      'Not analyzed',
      '– Not monitored',
      '–',
      '–',
      '–',
      '–',
      'Never',
    ]);
    expect(server.requestsTo('GET', '/api/v0/projects')[0]?.query.get('organizationId')).toBe(
      ORG_ID,
    );
    // The last analysis is the day; its time is in the title.
    const when = root.querySelector('tbody tr td:last-child span');
    expect(when?.textContent?.trim()).toBe('Sep 15, 2026');
    expect(when?.getAttribute('title')).toBe('Sep 15, 2026, 9:00 AM UTC');
    // The summary of the listed projects.
    const strip = root.querySelector('[aria-labelledby="portfolio-heading"]');
    const cell = (name: string) =>
      strip?.querySelector(`[data-kpi="${name}"] .kpi-value`)?.textContent?.trim();
    expect([...(strip?.querySelectorAll('q-distribution li') ?? [])].map(text)).toEqual([
      'Passed 0',
      'Failed 1',
      'Not analyzed 1',
    ]);
    expect([cell('issues'), cell('coverage'), cell('ncloc')]).toEqual(['9', '65.7 %', '12,345']);
    expect(strip?.textContent).not.toContain('loaded so far');
  });

  it('draws the coverage bar of a project at 0 %, and none without coverage', async () => {
    const zero = project('zero', 'Zero');
    zero.mainBranch = { ...zero.mainBranch!, measures: { coverage: 0 } };
    server.on('GET', '/api/v0/projects', {
      body: page([zero, project('legacy', 'Legacy Billing', { mainBranch: null })]),
    });
    const { root } = await render();
    const [first, second] = [...root.querySelectorAll('tbody tr')];
    expect(first?.querySelector<HTMLElement>('.cov-bar > span')?.style.width).toBe('0%');
    expect(second?.querySelector('.cov-bar')).toBeNull();
  });

  it('says when the summary covers only the projects loaded so far, and never shows NaN', async () => {
    server.on('GET', '/api/v0/projects', {
      body: {
        items: [project('legacy', 'Legacy Billing', { mainBranch: null })],
        nextCursor: 'next',
      },
    });
    const { root } = await render();
    const strip = root.querySelector('[aria-labelledby="portfolio-heading"]');
    // The note covers the whole strip: a row of its own, not one figure's caption.
    const note = strip?.querySelector(':scope > .portfolio-note');
    expect(note?.textContent).toContain('loaded so far');
    expect(note?.closest('[data-kpi]')).toBeNull();
    expect(strip?.querySelector('[data-kpi] .kpi-note:not(:empty)')?.textContent).not.toContain(
      'loaded so far',
    );
    expect(strip?.textContent).not.toContain('NaN');
    expect(strip?.querySelector('[data-kpi="coverage"] .kpi-value')?.textContent?.trim()).toBe('–');
  });

  it('opens project creation in a dialog, and Cancel closes it', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    const { fixture, root } = await render();
    const dialog = root.querySelector('dialog')!;
    expect(dialog.open).toBe(false);
    openCreate(root);
    await settle(fixture);
    expect(dialog.open).toBe(true);
    expect(dialog.querySelector('h2')?.textContent?.trim()).toBe('New project');
    buttonNamed(root, 'Cancel')!.click();
    await settle(fixture);
    expect(dialog.open).toBe(false);
  });

  it('pages with "Load more" and searches through the URL', async () => {
    server.on('GET', '/api/v0/projects', (request) =>
      request.query.get('cursor') === 'next'
        ? { body: page([project('b', 'Beta')]) }
        : { body: page([project('a', 'Alpha')], 'next') },
    );
    const { fixture, root } = await render('al');
    expect(server.requestsTo('GET', '/api/v0/projects')[0]?.query.get('q')).toBe('al');
    const more = [...root.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('Load more'),
    );
    more!.click();
    await settle(fixture);
    expect([...root.querySelectorAll('tbody tr a')].map((a) => a.textContent)).toEqual([
      'Alpha',
      'Beta',
    ]);
    const input = root.querySelector<HTMLInputElement>('#projects-search')!;
    input.value = 'pay';
    input.dispatchEvent(new Event('input'));
    root.querySelector('form[role="search"]')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(TestBed.inject(Router).url).toBe('/?q=pay');
  });

  it('keeps "Load more" focusable while the next page loads', async () => {
    let answer: (reply: { body: unknown }) => void = noAnswerYet;
    server.on('GET', '/api/v0/projects', (request) =>
      request.query.get('cursor') === 'next'
        ? new Promise((resolve) => (answer = resolve))
        : { body: page([project('a', 'Alpha')], 'next') },
    );
    const { fixture, root } = await render();
    const more = [...root.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('Load more'),
    )!;
    more.focus();
    more.click();
    await settle(fixture);
    expect(more.disabled).toBe(false);
    expect(more.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(more);
    more.click();
    await settle(fixture);
    expect(server.requestsTo('GET', '/api/v0/projects')).toHaveLength(2);
    answer({ body: page([project('b', 'Beta')]) });
    await settle(fixture);
  });

  it('sends the search text encoded, as typed, and within the API limit', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    const tricky = 'a&b=c #/%20?x';
    await render(tricky);
    const request = server.requestsTo('GET', '/api/v0/projects')[0]!;
    expect(request.query.get('q')).toBe(tricky);
    expect([...request.query.keys()].sort()).toEqual(['limit', 'organizationId', 'q']);
    expect(request.query.get('limit')).toBe('50');

    const { root } = await render('x'.repeat(400));
    expect(server.requestsTo('GET', '/api/v0/projects')[1]?.query.get('q')).toBe('x'.repeat(255));
    expect(root.querySelector('#projects-search')?.getAttribute('maxlength')).toBe('255');
  });

  it('renders server text only as text, and a failed load as an alert', async () => {
    server.on('GET', '/api/v0/projects', {
      body: page([project('x', '<img src=x onerror="alert(1)">')]),
    });
    const { root } = await render();
    expect(root.querySelector('tbody tr a')?.textContent).toBe('<img src=x onerror="alert(1)">');
    expect(root.querySelector('tbody img')).toBeNull();

    server.on('GET', '/api/v0/projects', { status: 500, body: problem(500, 'INTERNAL') });
    const failed = await render();
    expect(failed.root.querySelector('[role="alert"]')?.textContent).toContain('HTTP 500');
  });

  it('lets an organization admin create a project and opens it', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    server.on('POST', '/api/v0/projects', { status: 201, body: project('new', 'New Service') });
    const { fixture, root } = await render();
    // Creation is the band's "New project" button, above the list.
    expect(text(root.querySelector('.empty-state p'))).toBe(
      'No projects yet. Add your repositories from GitHub or GitLab, or create one with New project.',
    );
    type(root, '#project-key', 'acme/new');
    type(root, '#project-name', 'New Service');
    root.querySelector('dialog form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('POST', '/api/v0/projects')[0]?.body).toEqual({
      organizationId: ORG_ID,
      key: 'acme/new',
      name: 'New Service',
    });
    expect(TestBed.inject(Router).url).toBe('/projects/new');
  });

  it('explains a taken key', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    server.on('POST', '/api/v0/projects', {
      status: 409,
      body: problem(409, 'PROJECT_KEY_TAKEN'),
    });
    const { fixture, root } = await render();
    type(root, '#project-key', 'acme/payments');
    type(root, '#project-name', 'Payments');
    root.querySelector('dialog form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(root.querySelector('dialog [role="alert"]')?.textContent).toBe(
      'A project with this key already exists.',
    );
  });

  it('puts a taken key, a refused key and a refused name on their fields, and focuses the first', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    let reply = { status: 409, body: problem(409, 'PROJECT_KEY_TAKEN') as unknown };
    server.on('POST', '/api/v0/projects', () => reply);
    const { fixture, root } = await render();
    openCreate(root);
    const submit = () => root.querySelector('dialog form')!.dispatchEvent(new Event('submit'));
    type(root, '#project-key', 'acme/payments');
    type(root, '#project-name', 'Payments');
    submit();
    await settle(fixture);
    const key = root.querySelector<HTMLInputElement>('#project-key')!;
    const name = root.querySelector<HTMLInputElement>('#project-name')!;
    expect(key.getAttribute('aria-invalid')).toBe('true');
    expect(key.getAttribute('aria-describedby')).toBe('project-key-error project-key-hint');
    expect(root.querySelector('#project-key-error')?.getAttribute('role')).toBe('alert');
    expect(root.querySelector('#project-key-error')?.textContent).toBe(
      'A project with this key already exists.',
    );
    expect(document.activeElement).toBe(key);
    expect(name.getAttribute('aria-invalid')).toBeNull();
    // Typing in the field clears its error.
    type(root, '#project-key', 'acme/payments-2');
    await settle(fixture);
    expect(root.querySelector('#project-key-error')).toBeNull();

    reply = {
      status: 422,
      body: problem(422, 'VALIDATION_FAILED', [
        { path: 'body.key', message: 'Invalid' },
        { path: 'body.name', message: 'Too long' },
      ]),
    };
    submit();
    await settle(fixture);
    expect(root.querySelector('#project-key-error')?.textContent).toBe(
      'Use letters, digits and . _ - / : for the key.',
    );
    expect(name.getAttribute('aria-invalid')).toBe('true');
    expect(name.getAttribute('aria-describedby')).toBe('project-name-error');
    expect(root.querySelector('#project-name-error')?.textContent).toContain(
      'Enter a name of at most 255 characters',
    );
    // The server's English messages are never shown.
    expect(root.textContent).not.toContain('Too long');
    expect(document.activeElement).toBe(key);
  });

  it('checks for a blank key or name before asking the server', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    const { fixture, root } = await render();
    type(root, '#project-key', 'acme/new');
    type(root, '#project-name', '   ');
    root.querySelector('dialog form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('POST', '/api/v0/projects')).toHaveLength(0);
    expect(root.querySelector('#project-name-error')?.textContent).toBe('Enter a name.');
    expect(root.querySelector('#project-key-error')).toBeNull();
    type(root, '#project-key', ' ');
    root.querySelector('dialog form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(root.querySelector('#project-key-error')?.textContent).toBe('Enter a key.');
  });

  it('keeps the submit button focusable while creating, and announces the result', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    let answer: (reply: { status: number; body: unknown }) => void = noAnswerYet;
    server.on('POST', '/api/v0/projects', () => new Promise((resolve) => (answer = resolve)));
    const { fixture, root } = await render();
    const status = root.querySelector('[role="status"]');
    expect(status).not.toBeNull();
    type(root, '#project-key', 'acme/new');
    type(root, '#project-name', 'New Service');
    const button = root.querySelector<HTMLButtonElement>('dialog form button[type="submit"]')!;
    root.querySelector('dialog form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(button.disabled).toBe(false);
    expect(button.getAttribute('aria-disabled')).toBe('true');
    // A second submit while the first runs sends nothing.
    root.querySelector('dialog form')!.dispatchEvent(new Event('submit'));
    await settle(fixture);
    expect(server.requestsTo('POST', '/api/v0/projects')).toHaveLength(1);
    answer({ status: 201, body: project('new', 'New Service') });
    await settle(fixture);
    expect(root.querySelector('[role="status"]')).toBe(status);
    expect(status?.textContent).toContain('Project New Service created.');
    expect(button.getAttribute('aria-disabled')).toBeNull();
  });

  it('announces the notice passed in the navigation state (a deleted project)', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    await TestBed.inject(Router).navigate(['/projects'], {
      state: { notice: 'Project Payments deleted.' },
    });
    const { root } = await render();
    expect(root.querySelector('[role="status"]')?.textContent).toContain(
      'Project Payments deleted.',
    );
  });

  it('shows no notice without one in the navigation state', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    await TestBed.inject(Router).navigate(['/projects']);
    const { root } = await render();
    expect(root.querySelector('[role="status"] .alert')).toBeNull();
  });

  it('offers project creation to organization admins only', async () => {
    TestBed.resetTestingModule();
    configure(false);
    server.on('GET', '/api/v0/projects', { body: page([project('a', 'Alpha')]) });
    const { root } = await render();
    expect(root.querySelector('tbody tr a')?.textContent).toBe('Alpha');
    expect(root.querySelector('dialog')).toBeNull();
    expect(root.querySelector('#project-key')).toBeNull();
    expect(root.textContent).not.toContain('New project');
    expect(root.textContent).not.toContain('Add repositories');
  });

  it("offers Add repositories as the band's primary action, after New project", async () => {
    server.on('GET', '/api/v0/projects', { body: page([project('a', 'Alpha')]) });
    const { root } = await render();
    const actions = [...root.querySelectorAll('.band-actions > :is(a, button)')];
    expect(actions.map(text)).toEqual(['New project', 'Add repositories']);
    const [create, add] = actions;
    expect(create?.classList).not.toContain('btn-primary');
    expect(create?.querySelector('q-icon')).toBeNull();
    expect(add?.classList).toContain('btn-primary');
    expect(add?.tagName).toBe('A');
    expect(add?.getAttribute('href')).toBe('/projects/add');
  });

  it('shows an empty organization only the empty state, with Add repositories', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    const { root } = await render();
    // No table: its columns would scroll sideways on a phone around a lone sentence.
    expect(root.querySelector('table')).toBeNull();
    const empty = root.querySelector('.empty-state')!;
    const add = empty.querySelector('a.btn-primary');
    expect(text(add)).toBe('Add repositories');
    expect(add?.getAttribute('href')).toBe('/projects/add');
  });

  it('keeps the table and says nothing matches when a search finds nothing', async () => {
    server.on('GET', '/api/v0/projects', { body: page([]) });
    const { root } = await render('zzz');
    expect(root.querySelector('table')).not.toBeNull();
    expect(text(root.querySelector('.empty-state p'))).toBe('No projects match.');
    expect(root.querySelector('.empty-state a')).toBeNull();
  });

  it('shows a member without projects that there are none yet, and nothing to add', async () => {
    TestBed.resetTestingModule();
    configure(false);
    server.on('GET', '/api/v0/projects', { body: page([]) });
    const { root } = await render();
    expect(text(root.querySelector('.empty-state p'))).toBe('No projects yet.');
    expect(root.querySelector('.empty-state a')).toBeNull();
  });

  describe('All organizations scope and cross-org search', () => {
    const TWO_ORGS = [
      { id: ORG_ID, key: 'default', name: 'Default', createdAt: '', updatedAt: '' },
      { id: OTHER_ORG_ID, key: 'acme', name: 'Acme', createdAt: '', updatedAt: '' },
    ];

    afterEach(() => localStorage.clear());

    async function setupHarness(
      orgs = TWO_ORGS,
      admin = true,
      orgsResponder?: () => Promise<{ body: ReturnType<typeof page> }>,
    ) {
      TestBed.resetTestingModule();
      localStorage.clear();
      server = new FakeServer();
      server.on('GET', '/api/v0/organizations', orgsResponder ?? (() => ({ body: page(orgs) })));
      TestBed.configureTestingModule({
        providers: [
          provideRouter(
            [
              { path: 'projects', component: ProjectsPage },
              { path: '**', children: [] },
            ],
            withComponentInputBinding(),
          ),
          provideFakeServer(server),
        ],
      });
      TestBed.inject(SessionStore).set(me({ admin }));
      const harness = await RouterTestingHarness.create();
      return harness;
    }

    async function openUrl(harness: RouterTestingHarness, url: string) {
      await harness.navigateByUrl(url);
      await settle(harness.fixture);
      harness.detectChanges();
      await settle(harness.fixture);
      return harness.fixture.nativeElement as HTMLElement;
    }

    it('hides scope switcher and falls back to organization when user has only one organization', async () => {
      const harness = await setupHarness([TWO_ORGS[0]!]);
      server.on('GET', '/api/v0/projects', { body: page([project('a', 'Alpha')]) });
      const root = await openUrl(harness, '/projects?scope=all');

      expect(root.querySelector('.segmented')).toBeNull();
      expect(server.requestsTo('GET', '/api/v0/projects')[0]?.query.get('organizationId')).toBe(
        ORG_ID,
      );
      expect(buttonNamed(root, 'New project')).toBeDefined();
      expect(root.querySelector('.band-actions a[href="/projects/add"]')).not.toBeNull();
      expect(root.querySelector('dialog')).not.toBeNull();
    });

    it('shows the scope switcher with This organization active by default for multi-org users', async () => {
      const harness = await setupHarness();
      server.on('GET', '/api/v0/projects', { body: page([project('a', 'Alpha')]) });
      const root = await openUrl(harness, '/projects');

      const group = root.querySelector('.segmented[role="group"]');
      expect(group).not.toBeNull();
      expect(group?.getAttribute('aria-label')).toBe('Scope');
      expect(buttonNamed(root, 'This organization')?.getAttribute('aria-pressed')).toBe('true');
      expect(buttonNamed(root, 'All organizations')?.getAttribute('aria-pressed')).toBe('false');
      expect(server.requestsTo('GET', '/api/v0/projects')[0]?.query.get('organizationId')).toBe(
        ORG_ID,
      );
    });

    it('omits organizationId, shows org names inline, and hides creation actions in All organizations mode', async () => {
      const harness = await setupHarness();
      server.on('GET', '/api/v0/projects', {
        body: page([
          project('p1', 'Payments', { organizationId: ORG_ID }),
          project('p2', 'Billing', { organizationId: OTHER_ORG_ID }),
          project('p3', 'Orphan', { organizationId: '0190a6c2-0000-7000-8000-000000000099' }),
        ]),
      });
      const root = await openUrl(harness, '/projects?scope=all');

      expect(buttonNamed(root, 'All organizations')?.getAttribute('aria-pressed')).toBe('true');
      expect(buttonNamed(root, 'This organization')?.getAttribute('aria-pressed')).toBe('false');
      const req = server.requestsTo('GET', '/api/v0/projects').at(-1)!;
      expect(req.query.has('organizationId')).toBe(false);

      const subtitles = [...root.querySelectorAll('tbody tr td:first-child .muted')].map(text);
      expect(subtitles).toEqual(['acme/p1 · Default', 'acme/p2 · Acme', 'acme/p3']);

      expect(buttonNamed(root, 'New project')).toBeUndefined();
      expect(root.querySelector('.band-actions a[href="/projects/add"]')).toBeNull();
      expect(root.querySelector('dialog')).toBeNull();

      // Empty state in All organizations mode also omits Add repositories.
      server.on('GET', '/api/v0/projects', { body: page([]) });
      const emptyRoot = await openUrl(harness, '/projects?scope=all&q=');
      expect(text(emptyRoot.querySelector('.empty-state p'))).toBe('No projects yet.');
      expect(emptyRoot.querySelector('.empty-state a')).toBeNull();
    });

    it('preserves scope and search query across search, scope switches, and Load more', async () => {
      const harness = await setupHarness();
      server.on('GET', '/api/v0/projects', (request) =>
        request.query.get('cursor') === 'next'
          ? { body: page([project('b', 'Beta', { organizationId: OTHER_ORG_ID })]) }
          : { body: page([project('a', 'Alpha', { organizationId: ORG_ID })], 'next') },
      );
      const root = await openUrl(harness, '/projects?scope=all');
      const router = TestBed.inject(Router);

      // Load more omits organizationId.
      buttonNamed(root, 'Load more')!.click();
      await settle(harness.fixture);
      const moreReq = server.requestsTo('GET', '/api/v0/projects').at(-1)!;
      expect(moreReq.query.get('cursor')).toBe('next');
      expect(moreReq.query.has('organizationId')).toBe(false);

      // Submitting search in All organizations preserves scope=all.
      type(root, '#projects-search', 'pay');
      root.querySelector('form[role="search"]')!.dispatchEvent(new Event('submit'));
      await settle(harness.fixture);
      expect(router.url).toBe('/projects?scope=all&q=pay');
      const searchReq = server.requestsTo('GET', '/api/v0/projects').at(-1)!;
      expect(searchReq.query.get('q')).toBe('pay');
      expect(searchReq.query.has('organizationId')).toBe(false);

      // Clearing search in All organizations preserves scope=all.
      type(root, '#projects-search', '');
      root.querySelector('form[role="search"]')!.dispatchEvent(new Event('submit'));
      await settle(harness.fixture);
      expect(router.url).toBe('/projects?scope=all');

      // Search again, then switch to This organization: preserves q and clears scope.
      type(root, '#projects-search', 'pay');
      root.querySelector('form[role="search"]')!.dispatchEvent(new Event('submit'));
      await settle(harness.fixture);
      buttonNamed(root, 'This organization')!.click();
      await settle(harness.fixture);
      expect(router.url).toBe('/projects?q=pay');
      const orgReq = server.requestsTo('GET', '/api/v0/projects').at(-1)!;
      expect(orgReq.query.get('organizationId')).toBe(ORG_ID);
      expect(orgReq.query.get('q')).toBe('pay');
    });

    it('keeps scope=all during initial async org load, then clears scope on explicit org switch while keeping q', async () => {
      let resolveOrgs!: (reply: { body: ReturnType<typeof page> }) => void;
      const harness = await setupHarness(
        TWO_ORGS,
        true,
        () => new Promise((resolve) => (resolveOrgs = resolve)),
      );
      server.on('GET', '/api/v0/projects', { body: page([project('a', 'Alpha')]) });

      await harness.navigateByUrl('/projects?scope=all&q=pay');
      harness.detectChanges();
      await new Promise((resolve) => setTimeout(resolve, 0));
      harness.detectChanges();
      const router = TestBed.inject(Router);
      expect(router.url).toBe('/projects?scope=all&q=pay');
      expect(server.requestsTo('GET', '/api/v0/projects')).toHaveLength(0);

      resolveOrgs({ body: page(TWO_ORGS) });
      await settle(harness.fixture);
      expect(router.url).toBe('/projects?scope=all&q=pay');
      const firstProjectsReq = server.requestsTo('GET', '/api/v0/projects').at(-1)!;
      expect(firstProjectsReq.query.has('organizationId')).toBe(false);
      expect(firstProjectsReq.query.get('q')).toBe('pay');

      TestBed.inject(OrgContext).select(OTHER_ORG_ID);
      await settle(harness.fixture);
      expect(router.url).toBe('/projects?q=pay');
      const afterSwitchReq = server.requestsTo('GET', '/api/v0/projects').at(-1)!;
      expect(afterSwitchReq.query.get('organizationId')).toBe(OTHER_ORG_ID);
      expect(afterSwitchReq.query.get('q')).toBe('pay');
    });
  });
});
