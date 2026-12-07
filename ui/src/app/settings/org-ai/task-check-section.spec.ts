import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import {
  FakeAiReview,
  type FakeAiReviewOptions,
  FakeServer,
  me,
  ORG_ADMIN_PERMISSIONS,
  ORG_ID,
  page,
  problem,
  provideFakeServer,
  settle,
} from '../../../testing/fake-server';
import { SessionStore } from '../../auth/session';
import { OrgContext } from '../../org/org-context';
import type { OrgAiReview } from '../ai-review';
import { TaskCheckSection } from './task-check-section';

const ROUTE = `/api/v0/organizations/${ORG_ID}/ai/review/task-check`;
const JIRA_ROUTE = `/api/v0/organizations/${ORG_ID}/ai/review/jira-projects`;
const OTHER_ID = '0190a6c2-0000-7000-8000-000000000002';

const A = { host: 'llm.example.com', model: 'gpt-review', models: ['gpt-review'] };
const B = { host: 'llm2.example.com:8443', model: 'gpt-next', models: ['gpt-next'] };
/** The notice for A with GitHub and Jira connected, word for word (design §7.9). */
const NOTICE_A =
  "Task check sends the title and description of the task linked to a merge request to llm.example.com (gpt-review), with the code AI review already sends. Qualor reads the task from GitHub and Jira with Default's connections. It does not read comments or attachments. Keys, tokens and labelled secrets in the text are masked.";
const NOTICE_B =
  "Task check sends the title and description of the task linked to a merge request to llm2.example.com:8443 (gpt-next), with the code AI review already sends. Qualor reads the task from GitHub and Jira with Default's connections. It does not read comments or attachments. Keys, tokens and labelled secrets in the text are masked.";
const NOTICE_NO_SOURCE =
  "Task check sends the title and description of the task linked to a merge request to llm.example.com (gpt-review), with the code AI review already sends. Qualor reads the task with Default's connections. It does not read comments or attachments. Keys, tokens and labelled secrets in the text are masked.";

const PAY = { id: '10001', key: 'PAY', name: 'Payments' };
const WEB = { id: '10002', key: 'WEB', name: 'Web Shop' };
const OPS = { id: '10003', key: 'OPS', name: 'Operations' };
const OPTIONS: FakeAiReviewOptions = {
  organizations: { [ORG_ID]: { enabled: true, consentFor: A } },
  scmSources: ['github'],
  jiraSite: 'acme.atlassian.net',
  jiraProjects: [PAY, WEB, OPS],
  mappedJiraProjects: [PAY],
};

function setup(options: FakeAiReviewOptions = OPTIONS): { server: FakeServer; fake: FakeAiReview } {
  const server = new FakeServer();
  server.on('GET', '/api/v0/organizations', {
    body: page([{ id: ORG_ID, key: 'default', name: 'Default', createdAt: '', updatedAt: '' }]),
  });
  const fake = FakeAiReview.install(server, options);
  TestBed.configureTestingModule({
    providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
  });
  const base = me();
  TestBed.inject(SessionStore).set({
    ...base,
    memberships: [
      { ...base.memberships[0]!, role: 'admin', permissions: [...ORG_ADMIN_PERMISSIONS] },
    ],
  });
  TestBed.inject(OrgContext).select(ORG_ID);
  return { server, fake };
}

/** The section for Default, over the saved answer; a change goes back into it, as the page does. */
async function render(fake: FakeAiReview, covered: number | null = 2) {
  const fixture = TestBed.createComponent(TaskCheckSection);
  fixture.componentRef.setInput('organizationId', ORG_ID);
  fixture.componentRef.setInput('review', fake.answer(ORG_ID));
  fixture.componentRef.setInput('coveredProjects', covered);
  const emitted: OrgAiReview[] = [];
  fixture.componentInstance.changed.subscribe((answer) => {
    emitted.push(answer);
    fixture.componentRef.setInput('review', answer);
  });
  await settle(fixture);
  return { fixture, root: fixture.nativeElement as HTMLElement, emitted };
}

type Fixture = { whenStable(): Promise<unknown> };

const text = (el: Element | null | undefined) => el?.textContent?.replace(/\s+/g, ' ').trim();
const button = (within: Element, name: string) =>
  [...within.querySelectorAll<HTMLButtonElement>('button')].find((b) => text(b) === name);
const buttons = (within: Element) => [...within.querySelectorAll('button')].map((b) => text(b));
const dialog = (root: HTMLElement) => root.querySelector<HTMLDialogElement>('dialog')!;
const ticks = (root: HTMLElement) =>
  [...dialog(root).querySelectorAll<HTMLInputElement>('ul.jira-list input[type="checkbox"]')].map(
    (box) => [text(box.closest('label')), box.checked],
  );
const bodies = (server: FakeServer) =>
  server.requests.filter((r) => r.method === 'PUT').map((r) => r.body);

async function click(fixture: Fixture, target: HTMLElement | undefined) {
  target!.click();
  await settle(fixture);
}

describe('TaskCheckSection (Task check, TC-3 Task 9)', () => {
  // OrgContext keeps the chosen organization in localStorage; the next spec must not inherit it.
  afterEach(() => localStorage.clear());

  it('shows "Switch on AI review first" and no switch while AI review is off', async () => {
    const { fake } = setup({ ...OPTIONS, organizations: {} });
    const { root } = await render(fake);
    expect(text(root.querySelector('h3'))).toBe('Task check');
    expect(text(root.querySelector('.sec-chips .badge'))).toBe('Off');
    expect(text(root.querySelector('#task-check-needs-review'))).toBe(
      'Task check works where AI review is on. Switch on AI review first.',
    );
    expect(buttons(root)).toEqual([]);
  });

  it('offers only Switch off while AI review is off and Task check is stored on', async () => {
    const { server, fake } = setup({
      ...OPTIONS,
      organizations: {},
      taskChecks: {
        [ORG_ID]: { enabled: true, consentFor: A, jiraProjects: [{ id: PAY.id, key: PAY.key }] },
      },
    });
    const { fixture, root } = await render(fake);
    expect(text(root.querySelector('.sec-chips .badge'))).toBe('Paused');
    expect(text(root.querySelector('#task-check-needs-review'))).toBe(
      'Task check works where AI review is on. Switch on AI review first.',
    );
    // No Switch on, Confirm or Change: only the way out.
    expect(buttons(root)).toEqual(['Switch off']);
    await click(fixture, button(root, 'Switch off'));
    expect(bodies(server)).toEqual([
      { enabled: false, jiraProjects: [{ id: PAY.id, key: PAY.key }] },
    ]);
    expect(text(root.querySelector('.sec-chips .badge'))).toBe('Off');
    expect(buttons(root)).toEqual([]);
  });

  it('lists the sources the organisation has, Jira always, and the fallback', async () => {
    const { fake } = setup({ ...OPTIONS, jiraSite: null, scmSources: ['github', 'azure'] });
    const { root } = await render(fake);
    expect(
      [...root.querySelectorAll('ul.sources > li')].map((li) => [
        li.getAttribute('data-source'),
        text(li),
      ]),
    ).toEqual([
      [
        'github',
        'GitHub issues Ready The issue a pull request closes: “Closes #12” in its description, or its Development list.',
      ],
      ['azure', 'Azure Boards work items Ready The work items linked to the pull request.'],
      [
        'jira',
        'Jira Not connected A key such as PROJ-412 in the branch name, the title or the description.',
      ],
      [
        'none',
        "No task linked Fallback Qualor checks the change against the merge request's description and says so.",
      ],
    ]);
    // Without Jira there is no project line and nothing to change.
    expect(root.querySelector('#task-check-jira-line')).toBeNull();
    expect(button(root, 'Change')).toBeUndefined();
    expect(text(root.querySelector('.setting-row:last-of-type p'))).toBe(
      "The task's title and description go to llm.example.com with the code AI review already sends. Keys, tokens and labelled secrets in the text are masked.",
    );
  });

  it('shows Jira as connected with its site, and the projects tasks are read from', async () => {
    const { fake } = setup({
      ...OPTIONS,
      scmSources: ['gitlab'],
      taskChecks: { [ORG_ID]: { jiraProjects: [{ id: PAY.id, key: PAY.key }] } },
    });
    const { root } = await render(fake);
    expect(text(root.querySelector('ul.sources > li[data-source="gitlab"]'))).toBe(
      'GitLab issues Ready The issues a merge request closes: “Closes #12” in its description.',
    );
    expect(text(root.querySelector('ul.sources > li[data-source="jira"]'))).toBe(
      'Jira Connected acme.atlassian.net. A key such as PROJ-412 in the branch name, the title or the description.',
    );
    expect(text(root.querySelector('#task-check-jira-line'))).toBe('Tasks are read from: PAY');
  });

  it('says no Jira project is selected while the list was never chosen', async () => {
    const { fake } = setup();
    const { root } = await render(fake);
    expect(text(root.querySelector('#task-check-jira-line'))).toBe('No Jira project selected');
  });

  it('the dialog shows the notice word for word, the project count and the mapped Jira projects ticked', async () => {
    const { fake } = setup();
    const { fixture, root } = await render(fake);
    expect(text(root.querySelector('.setting-actions'))).toBe('Switch on');
    await click(fixture, button(root, 'Switch on'));
    expect(dialog(root).open).toBe(true);
    expect(text(dialog(root).querySelector('h2'))).toBe('Switch on Task check');
    expect(text(dialog(root).querySelector('#task-check-notice'))).toBe(NOTICE_A);
    expect(text(dialog(root).querySelector('#task-check-projects'))).toBe(
      'It runs for the 2 projects AI review covers.',
    );
    expect(text(dialog(root).querySelector('#task-check-shown'))).toBe(
      "The task's title and the requirements Qualor lists from it are shown in the merge request's comment and in Qualor, to everyone who can read them there.",
    );
    expect(text(dialog(root).querySelector('#task-check-jira-help'))).toBe(
      'Jira tasks are read only from the projects ticked here.',
    );
    expect(ticks(root)).toEqual([
      ['PAY Payments', true],
      ['WEB Web Shop', false],
      ['OPS Operations', false],
    ]);
    expect(text(dialog(root).querySelector('#task-check-jira-empty'))).toBeUndefined();
    expect(buttons(dialog(root))).toEqual([
      'Cancel',
      'Switch on and send task text to llm.example.com',
    ]);
  });

  it('says it runs for the one project, and leaves the count out until it is known', async () => {
    const { fake } = setup();
    const one = await render(fake, 1);
    await click(one.fixture, button(one.root, 'Switch on'));
    expect(text(dialog(one.root).querySelector('#task-check-projects'))).toBe(
      'It runs for the one project AI review covers.',
    );
    TestBed.resetTestingModule();
    const { fake: again } = setup();
    const unknown = await render(again, null);
    await click(unknown.fixture, button(unknown.root, 'Switch on'));
    expect(dialog(unknown.root).querySelector('#task-check-projects')).toBeNull();
  });

  it('confirming sends enabled, the ticked Jira projects and the acknowledgement', async () => {
    const { server, fake } = setup();
    const { fixture, root, emitted } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    // Tick Web Shop too, and take the mapped Payments off again.
    const boxes = dialog(root).querySelectorAll<HTMLInputElement>('ul.jira-list input');
    boxes[1]!.click();
    boxes[0]!.click();
    boxes[0]!.click();
    await settle(fixture);
    await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
    expect(bodies(server)).toEqual([
      {
        enabled: true,
        jiraProjects: [
          { id: WEB.id, key: WEB.key },
          { id: PAY.id, key: PAY.key },
        ],
        acknowledgeDataSharing: { host: A.host, model: A.model, models: A.models },
      },
    ]);
    expect(dialog(root).open).toBe(false);
    expect(emitted).toHaveLength(1);
    expect(emitted[0]?.taskCheck).toMatchObject({ enabled: true, active: true });
    expect(text(root.querySelector('.sec-chips .badge'))).toBe('On');
    expect(buttons(root.querySelector('.setting-actions')!)).toEqual(['Switch off']);
    expect(text(root.querySelector('#task-check-jira-line'))).toBe('Tasks are read from: WEB, PAY');
  });

  it('with nothing ticked the dialog says no Jira task is read, and confirming sends an empty list', async () => {
    const { server, fake } = setup({ ...OPTIONS, mappedJiraProjects: [] });
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    expect(ticks(root).map(([, on]) => on)).toEqual([false, false, false]);
    expect(text(dialog(root).querySelector('#task-check-jira-empty'))).toBe(
      'No Jira project selected: no Jira task is read.',
    );
    await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
    expect(bodies(server)).toEqual([expect.objectContaining({ enabled: true, jiraProjects: [] })]);
  });

  it('searches the Jira projects and keeps what was ticked across searches', async () => {
    const { server, fake } = setup();
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    const search = dialog(root).querySelector<HTMLInputElement>('#task-check-jira-search')!;
    search.value = 'web';
    search.dispatchEvent(new Event('input'));
    await settle(fixture);
    expect(ticks(root)).toEqual([['WEB Web Shop', false]]);
    dialog(root).querySelector<HTMLInputElement>('ul.jira-list input')!.click();
    search.value = 'oper';
    search.dispatchEvent(new Event('input'));
    await settle(fixture);
    expect(ticks(root)).toEqual([['OPS Operations', false]]);
    expect(
      server.requests.filter((r) => r.path === JIRA_ROUTE).map((r) => r.query.get('query')),
    ).toEqual(['', 'web', 'oper']);
    await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
    expect(bodies(server)).toEqual([
      expect.objectContaining({
        jiraProjects: [
          { id: PAY.id, key: PAY.key },
          { id: WEB.id, key: WEB.key },
        ],
      }),
    ]);
  });

  it('without a Jira connection the dialog has no picker and sends the saved list', async () => {
    const { server, fake } = setup({ ...OPTIONS, jiraSite: null });
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    expect(dialog(root).querySelector('#task-check-jira-search')).toBeNull();
    expect(text(dialog(root).querySelector('#task-check-notice'))).toBe(
      NOTICE_A.replace('GitHub and Jira', 'GitHub'),
    );
    expect(server.requests.some((r) => r.path === JIRA_ROUTE)).toBe(false);
    await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
    expect(bodies(server)).toEqual([
      expect.objectContaining({ enabled: true, jiraProjects: null }),
    ]);
  });

  it('names no source in the notice while none is connected', async () => {
    const { fake } = setup({ ...OPTIONS, scmSources: [], jiraSite: null });
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    expect(text(dialog(root).querySelector('#task-check-notice'))).toBe(NOTICE_NO_SOURCE);
  });

  it('cancelling sends nothing', async () => {
    const { server, fake } = setup();
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    await click(fixture, button(dialog(root), 'Cancel'));
    expect(dialog(root).open).toBe(false);
    expect(bodies(server)).toEqual([]);
  });

  it('shows no switch-on while no provider is configured', async () => {
    const { fake } = setup({ ...OPTIONS, provider: null });
    const { root } = await render(fake);
    expect(button(root, 'Switch on')).toBeUndefined();
    expect(root.querySelector('.setting-actions')).toBeNull();
    expect(root.querySelector('#task-check-needs-review')).toBeNull();
  });

  describe('while on', () => {
    const ON: FakeAiReviewOptions = {
      ...OPTIONS,
      taskChecks: {
        [ORG_ID]: { enabled: true, consentFor: A, jiraProjects: [{ id: PAY.id, key: PAY.key }] },
      },
    };

    it('shows the chip On, Switch off and Change', async () => {
      const { fake } = setup(ON);
      const { root } = await render(fake);
      expect(text(root.querySelector('.sec-chips .badge'))).toBe('On');
      expect(buttons(root)).toEqual(['Switch off', 'Change']);
    });

    it('switching off sends enabled false without a dialog', async () => {
      const { server, fake } = setup(ON);
      const { fixture, root, emitted } = await render(fake);
      await click(fixture, button(root, 'Switch off'));
      expect(dialog(root).open).toBe(false);
      expect(bodies(server)).toEqual([
        { enabled: false, jiraProjects: [{ id: PAY.id, key: PAY.key }] },
      ]);
      expect(emitted[0]?.taskCheck.enabled).toBe(false);
      expect(text(root.querySelector('.sec-chips .badge'))).toBe('Off');
    });

    it('Change saves the ticked projects with the switch as saved and no acknowledgement', async () => {
      const { server, fake } = setup(ON);
      const { fixture, root } = await render(fake);
      await click(fixture, button(root, 'Change'));
      expect(text(dialog(root).querySelector('h2'))).toBe('Jira projects for Task check');
      expect(ticks(root)).toEqual([
        ['PAY Payments', true],
        ['WEB Web Shop', false],
        ['OPS Operations', false],
      ]);
      expect(buttons(dialog(root))).toEqual(['Cancel', 'Save']);
      dialog(root).querySelectorAll<HTMLInputElement>('ul.jira-list input')[2]!.click();
      await click(fixture, button(dialog(root), 'Save'));
      expect(bodies(server)).toEqual([
        {
          enabled: true,
          jiraProjects: [
            { id: PAY.id, key: PAY.key },
            { id: OPS.id, key: OPS.key },
          ],
        },
      ]);
      expect(text(root.querySelector('#task-check-jira-line'))).toBe(
        'Tasks are read from: PAY, OPS',
      );
    });

    it('a failed read of the Jira projects says why in place of the list and keeps the saved ones', async () => {
      const { server, fake } = setup(ON);
      fake.jiraUnavailable = true;
      const { fixture, root } = await render(fake);
      await click(fixture, button(root, 'Change'));
      expect(text(dialog(root).querySelector('#task-check-jira-error'))).toBe(
        'Jira could not be reached or refused the request. Try again later.',
      );
      expect(dialog(root).querySelector('ul.jira-list')).toBeNull();
      await click(fixture, button(dialog(root), 'Save'));
      expect(bodies(server)).toEqual([
        { enabled: true, jiraProjects: [{ id: PAY.id, key: PAY.key }] },
      ]);
    });

    it('a failed read does not stop switching on: a list never chosen is sent empty', async () => {
      const { server, fake } = setup({ ...OPTIONS });
      fake.jiraUnavailable = true;
      const { fixture, root } = await render(fake);
      await click(fixture, button(root, 'Switch on'));
      expect(text(dialog(root).querySelector('#task-check-jira-error'))).toContain('Jira');
      await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
      expect(bodies(server)).toEqual([
        expect.objectContaining({ enabled: true, jiraProjects: [] }),
      ]);
    });

    it('says why a save failed, under the head', async () => {
      const { server, fake } = setup(ON);
      server.on('PUT', ROUTE, { status: 500, body: problem(500, 'BROKEN') });
      const { fixture, root } = await render(fake);
      await click(fixture, button(root, 'Switch off'));
      expect(text(root.querySelector('.alert-error'))).toBe(
        'The request failed (HTTP 500, BROKEN).',
      );
    });
  });

  describe('paused', () => {
    const PAUSED: FakeAiReviewOptions = {
      ...OPTIONS,
      taskChecks: { [ORG_ID]: { enabled: true, consentFor: B } },
    };

    it('asks to confirm, and offers no Change meanwhile', async () => {
      const { fake } = setup(PAUSED);
      const { root } = await render(fake);
      expect(text(root.querySelector('.sec-chips .badge'))).toBe('Paused');
      expect(text(root.querySelector('#task-check-paused'))).toBe(
        'The AI provider changed. Confirm to keep Task check on.',
      );
      expect(buttons(root.querySelector('.setting-actions')!)).toEqual(['Confirm', 'Switch off']);
      expect(button(root, 'Change')).toBeUndefined();
    });

    it('Confirm opens the dialog and acknowledges the provider shown', async () => {
      const { server, fake } = setup(PAUSED);
      const { fixture, root } = await render(fake);
      await click(fixture, button(root, 'Confirm'));
      expect(text(dialog(root).querySelector('#task-check-notice'))).toBe(NOTICE_A);
      await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
      expect(bodies(server)).toEqual([
        {
          enabled: true,
          // The list was never chosen: the projects mapped to the organisation's were ticked.
          jiraProjects: [{ id: PAY.id, key: PAY.key }],
          acknowledgeDataSharing: { host: A.host, model: A.model, models: A.models },
        },
      ]);
      expect(text(root.querySelector('.sec-chips .badge'))).toBe('On');
    });
  });

  it('a 409 TASK_CHECK_PROVIDER_CHANGED re-reads and asks again with the new notice', async () => {
    const { server, fake } = setup();
    const { fixture, root, emitted } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    // The instance admin switches the provider while the dialog is open; a tick is kept.
    fake.changeProvider(B);
    dialog(root).querySelectorAll<HTMLInputElement>('ul.jira-list input')[1]!.click();
    await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
    expect(emitted).toHaveLength(1);
    expect(dialog(root).open).toBe(true);
    expect(text(dialog(root).querySelector('.alert-warn'))).toBe(
      'The AI provider changed while this was open. This is the notice for the new one.',
    );
    expect(text(dialog(root).querySelector('#task-check-notice'))).toBe(NOTICE_B);
    expect(ticks(root).map(([, on]) => on)).toEqual([true, true, false]);
    expect(server.requests.filter((r) => r.method === 'PUT')).toHaveLength(1);
    await click(
      fixture,
      button(dialog(root), 'Switch on and send task text to llm2.example.com:8443'),
    );
    expect(bodies(server).at(-1)).toEqual({
      enabled: true,
      jiraProjects: [
        { id: PAY.id, key: PAY.key },
        { id: WEB.id, key: WEB.key },
      ],
      acknowledgeDataSharing: { host: B.host, model: B.model, models: B.models },
    });
    expect(dialog(root).open).toBe(false);
  });

  it('a 409 TASK_CHECK_CONSENT_REQUIRED re-reads and asks again', async () => {
    const { server, fake } = setup();
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    let first = true;
    server.on('PUT', ROUTE, () => {
      if (!first) return { status: 500, body: problem(500, 'STOPPED') };
      first = false;
      return { status: 409, body: problem(409, 'TASK_CHECK_CONSENT_REQUIRED') };
    });
    await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
    expect(dialog(root).open).toBe(true);
    expect(dialog(root).querySelector('.alert-warn')).toBeNull();
  });

  it('a Jira read still loading when the organisation changes leaves the next dialog confirmable', async () => {
    const { server, fake } = setup({
      ...OPTIONS,
      organizations: {
        [ORG_ID]: { enabled: true, consentFor: A },
        [OTHER_ID]: { enabled: true, consentFor: A },
      },
    });
    // Default's read of its Jira projects is held back until the organisation has changed.
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    server.on('GET', JIRA_ROUTE, async () => {
      await held;
      return { body: { items: [], mapped: [] } };
    });
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    // The other organisation has no Jira connection: its dialog reads no Jira projects.
    fake.jiraSite = null;
    fixture.componentRef.setInput('organizationId', OTHER_ID);
    fixture.componentRef.setInput('review', fake.answer(OTHER_ID));
    await settle(fixture);
    // Default's answer comes in late, for an organisation no longer shown.
    release();
    await settle(fixture);
    await click(fixture, button(root, 'Switch on'));
    const confirm = button(dialog(root), 'Switch on and send task text to llm.example.com');
    expect(confirm?.getAttribute('aria-disabled')).toBeNull();
    await click(fixture, confirm);
    expect(
      server.requestsTo('PUT', `/api/v0/organizations/${OTHER_ID}/ai/review/task-check`),
    ).toHaveLength(1);
  });

  it('names the AI settings problem when AI is no longer allowed', async () => {
    const { server, fake } = setup();
    const { fixture, root } = await render(fake);
    await click(fixture, button(root, 'Switch on'));
    fake.organizationEnabled = false;
    await click(fixture, button(dialog(root), 'Switch on and send task text to llm.example.com'));
    expect(text(root.querySelector('.alert-error'))).toContain('AI review needs AI set up');
    expect(server.requests.filter((r) => r.method === 'PUT')).toHaveLength(1);
  });
});
