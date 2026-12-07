import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { FakeServer, me, provideFakeServer, settle } from '../../testing/fake-server';
import { SessionStore } from '../auth/session';
import { TestProtectionPanel } from './test-protection-panel';

const PROJECT = 'p1';
const BRANCH = '0190a6c2-0000-7000-8000-0000000000b1';

function facets(rules: Record<string, number>) {
  return {
    items: [],
    nextCursor: null,
    facets: { rule: Object.entries(rules).map(([value, count]) => ({ value, count })) },
  };
}

describe('TestProtectionPanel', () => {
  let server: FakeServer;

  function answer(open: Record<string, number>, accepted: Record<string, number>) {
    server.on('GET', '/api/v0/issues', (r) => ({
      body: r.query.getAll('status').includes('open') ? facets(open) : facets(accepted),
    }));
  }

  beforeEach(() => {
    server = new FakeServer();
    TestBed.configureTestingModule({
      imports: [TestProtectionPanel],
      providers: [provideRouter([{ path: '**', children: [] }]), provideFakeServer(server)],
    });
    TestBed.inject(SessionStore).set(me());
  });

  async function render(embedded = false) {
    const fixture = TestBed.createComponent(TestProtectionPanel);
    if (embedded) fixture.componentRef.setInput('embedded', true);
    fixture.componentRef.setInput('projectId', PROJECT);
    fixture.componentRef.setInput('branchId', BRANCH);
    await settle(fixture);
    return { fixture, root: fixture.nativeElement as HTMLElement };
  }
  const lines = (root: HTMLElement) =>
    [...root.querySelectorAll('li')].map((l) => l.textContent?.replace(/\s+/g, ' ').trim());

  it('the panel shows per-rule counts and links to the guard issues of the branch', async () => {
    answer(
      { 'guard:test-removed': 2, 'guard:suppression-added': 1, 'guard:other': 3 },
      { 'guard:test-removed': 1, 'guard:assertions-removed': 4 },
    );
    const { root } = await render();
    expect(root.querySelector('h2')?.textContent?.trim()).toBe('Tests in this change');
    expect(lines(root)).toEqual([
      'Tests removed: 2 open · 1 accepted',
      'Assertions removed: 0 open · 4 accepted',
      'Suppressions added: 1 open',
      'guard:other: 3 open',
    ]);
    const requests = server.requestsTo('GET', '/api/v0/issues');
    expect(requests).toHaveLength(2);
    for (const r of requests) {
      expect(r.query.get('branchId')).toBe(BRANCH);
      expect(r.query.get('engine')).toBe('guard');
      expect(r.query.get('facets')).toBe('rule');
      expect(r.query.get('limit')).toBe('1');
    }
    expect(requests.map((r) => r.query.getAll('status')).sort()).toEqual([
      ['open'],
      ['wont_fix', 'false_positive'],
    ]);
    const link = root.querySelector('a');
    expect(link?.textContent?.trim()).toBe('See the issues');
    const href = new URL(link!.getAttribute('href')!, 'http://x');
    expect(href.pathname).toBe(`/projects/${PROJECT}/issues`);
    expect(href.searchParams.get('branch')).toBe(BRANCH);
    expect(href.searchParams.getAll('engine')).toEqual(['guard']);
    expect(href.searchParams.getAll('status')).toEqual(['open', 'wont_fix', 'false_positive']);
  });

  it('embedded: the same lines and link under an h3, with no frame, no h2 and no card', async () => {
    answer({ 'guard:test-removed': 2 }, { 'guard:test-removed': 1 });
    const { root } = await render(true);
    expect(root.querySelector('.card')).toBeNull();
    expect(root.querySelector('h2')).toBeNull();
    expect(root.querySelector('h3')?.textContent?.trim()).toBe('Tests in this change');
    expect(lines(root)).toEqual(['Tests removed: 2 open · 1 accepted']);
    expect(root.querySelector('a')?.textContent?.trim()).toBe('See the issues');
    expect(root.classList.contains('has-rules')).toBe(true);
  });

  it('embedded renders nothing without guard issues, and the host has no has-rules', async () => {
    answer({}, {});
    const { root } = await render(true);
    expect(root.textContent?.trim()).toBe('');
    expect(root.classList.contains('has-rules')).toBe(false);
  });

  it('the panel renders nothing without guard issues', async () => {
    answer({}, {});
    const { root } = await render();
    expect(root.querySelector('h2')).toBeNull();
    expect(root.querySelector('a')).toBeNull();
    expect(root.textContent?.trim()).toBe('');
  });
});
