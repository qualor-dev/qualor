import { beforeEach, describe, expect, it, vi } from 'vitest';
import { COMMANDS } from '../constants';
import type {
  BranchIssue,
  BranchIssuesParams,
  BranchIssuesResult,
  QualorBinding,
  QualorDiagnosticData,
} from '../protocol';
import type { Shown } from '../ui/folder-view';
import { IssuesView, type IssuesViewDeps } from './issues-view';
import type { Row } from './rows';

/** The commands the view registered, what it ran, and what each run command answers. */
const vs = vi.hoisted(() => ({
  registered: new Map<string, (...args: unknown[]) => unknown>(),
  executed: [] as Array<{ command: string; args: unknown[] }>,
  answers: new Map<string, unknown>(),
}));

/** Enough of `vscode` for the Issues view. */
vi.mock('vscode', () => {
  class EventEmitter<T> {
    private readonly listeners: Array<(value: T) => void> = [];
    readonly event = (listener: (value: T) => void) => {
      this.listeners.push(listener);
      return { dispose: () => undefined };
    };
    fire(value: T): void {
      for (const listener of this.listeners) listener(value);
    }
    dispose(): void {
      this.listeners.length = 0;
    }
  }
  return {
    EventEmitter,
    window: {
      createTreeView: () => ({ badge: undefined, dispose: () => undefined }),
    },
    commands: {
      registerCommand: (command: string, run: (...args: unknown[]) => unknown) => {
        vs.registered.set(command, run);
        return { dispose: () => undefined };
      },
      executeCommand: (command: string, ...args: unknown[]) => {
        vs.executed.push({ command, args });
        return Promise.resolve(vs.answers.get(command));
      },
    },
  };
});

const FOLDER = 'file:///w';

function binding(over: Partial<QualorBinding> = {}): QualorBinding {
  return {
    folderUri: FOLDER,
    state: 'connected',
    serverUrl: 'https://q.example',
    serverVersion: '0.18.0',
    project: { id: 'p', key: 'k', name: 'n' },
    branch: { id: 'b1', name: 'main', source: 'branch' },
    lastAnalysisAt: '2026-11-29T10:00:00Z',
    aiAvailable: false,
    gate: null,
    message: null,
    ...over,
  };
}

function issue(over: Partial<BranchIssue> = {}): BranchIssue {
  return {
    id: 'i1',
    ruleKey: 'qualor:java/sqli',
    engine: 'qualor',
    severity: 'high',
    message: 'Query built from user input',
    path: 'a.ts',
    startLine: 3,
    startColumn: 1,
    endLine: 3,
    endColumn: 4,
    uri: null,
    ...over,
  };
}

const GROUPS: BranchIssuesResult = {
  ok: true,
  kind: 'groups',
  branchId: 'b1',
  total: 2,
  groups: [{ key: 'a.ts', count: 2 }],
  rest: 0,
};
const LISTED: BranchIssuesResult = {
  ok: true,
  kind: 'issues',
  branchId: 'b1',
  issues: [issue(), issue({ id: 'i2' })],
  truncated: false,
};
const NOT_CONNECTED: BranchIssuesResult = {
  ok: false,
  status: 0,
  code: 'NOT_CONNECTED',
  title: 'Not connected to a Qualor server',
};

/** A request the test answers when it chooses. */
interface Held {
  params: BranchIssuesParams;
  answer: (r: BranchIssuesResult) => void;
}

function harness(first: Shown['binding'] = binding()) {
  const held: Held[] = [];
  const request = vi.fn(
    (_method: string, params: unknown) =>
      new Promise<BranchIssuesResult>((resolve) => {
        held.push({ params: params as BranchIssuesParams, answer: resolve });
      }),
  );
  const listeners: Array<(s: Shown) => void> = [];
  let shown: Shown = { folderUri: FOLDER, gate: null, binding: first, engines: null };
  const memento = new Map<string, unknown>();
  const deps: IssuesViewDeps = {
    client: { request: request as IssuesViewDeps['client']['request'], state: () => 'running' },
    folderView: {
      shown: () => shown,
      onChange: (listener) => {
        listeners.push(listener);
        return { dispose: () => undefined };
      },
    },
    state: {
      get: <T>(key: string) => memento.get(key) as T,
      update: (key: string, value: unknown) => {
        memento.set(key, value);
        return Promise.resolve();
      },
    } as IssuesViewDeps['state'],
    openLink: () => Promise.resolve(),
    setContext: () => undefined,
  };
  const view = new IssuesView(deps);
  return {
    view,
    held,
    request,
    /** The folder view shows `next`, as a new binding or a new gate does. */
    show(next: Partial<Shown>): void {
      shown = { ...shown, ...next };
      for (const listener of listeners) listener(shown);
    },
    /** Answers the oldest request still held, then lets the view take the answer. */
    async answer(r: BranchIssuesResult): Promise<void> {
      const next = held.shift();
      if (next === undefined) throw new Error('no request is waiting');
      next.answer(r);
      await new Promise((resolve) => setTimeout(resolve, 0));
    },
  };
}

const labels = (rows: Row[]) => rows.map((r) => r.label);

beforeEach(() => {
  vs.registered.clear();
  vs.executed.length = 0;
  vs.answers.clear();
});

describe('IssuesView', () => {
  it('keeps the rows of a forced reload of the same scope until the answer lands', async () => {
    const h = harness();
    expect(labels(h.view.current())).toEqual(['Loading…']);
    await h.answer(GROUPS);
    expect(labels(h.view.current())).toEqual(['a.ts']);
    h.view.refresh();
    expect(h.held).toHaveLength(1);
    // The rows stay, so their ids do and VS Code keeps the open groups open.
    expect(labels(h.view.current())).toEqual(['a.ts']);
    await h.answer({ ...GROUPS, total: 3, groups: [{ key: 'a.ts', count: 3 }] });
    expect(h.view.current().map((r) => [r.id, r.description])).toEqual([
      ['issues.group.a.ts', '3'],
    ]);
  });

  it('starts a new scope from the loading row', async () => {
    const h = harness();
    await h.answer(GROUPS);
    await vs.registered.get(COMMANDS.issuesGroupBySeverity)?.();
    expect(labels(h.view.current())).toEqual(['Loading…']);
    expect(h.held[0]?.params).toMatchObject({ groupBy: 'severity', group: null });
  });

  it('sends no request after a triage the user cancelled, and reloads after one that was made', async () => {
    const h = harness();
    await h.answer(GROUPS);
    const loading = h.view.expand('a.ts');
    await h.answer(LISTED);
    await loading;
    const row = h.view.current()[0]?.children?.[0];
    const asked = h.request.mock.calls.length;
    vs.answers.set(COMMANDS.markFalsePositive, false);
    await vs.registered.get(COMMANDS.issueMarkFalsePositive)?.(row);
    expect(h.request.mock.calls.length).toBe(asked);
    const data = vs.executed.at(-1)?.args[0] as QualorDiagnosticData;
    expect(data).toMatchObject({ issueId: 'i1', origin: 'server', folderUri: FOLDER });
    vs.answers.set(COMMANDS.markFalsePositive, true);
    await vs.registered.get(COMMANDS.issueMarkFalsePositive)?.(row);
    expect(h.request.mock.calls.length).toBe(asked + 1);
    expect(h.held.at(-1)?.params).toMatchObject({ group: null });
  });

  it('asks again on the next binding after a not-connected answer, the binding unchanged', async () => {
    const h = harness();
    await h.answer(NOT_CONNECTED);
    expect(labels(h.view.current())).toEqual(['Not connected to a Qualor server']);
    h.show({ binding: binding() });
    expect(h.held).toHaveLength(1);
    await h.answer(GROUPS);
    expect(labels(h.view.current())).toEqual(['a.ts']);
    // Any other failure stands until something changes.
    h.view.refresh();
    await h.answer({ ok: false, status: 0, code: null, title: 'Cannot reach q.example' });
    h.show({ binding: binding() });
    expect(h.held).toHaveLength(0);
  });

  it('asks again at once when the binding came while the not-connected answer was on its way', async () => {
    const h = harness();
    h.show({ binding: binding() });
    expect(h.held).toHaveLength(1);
    await h.answer(NOT_CONNECTED);
    expect(h.held).toHaveLength(1);
    await h.answer(GROUPS);
    expect(labels(h.view.current())).toEqual(['a.ts']);
  });

  it('shows no row of a stopped LSP, and lists again on its first binding', async () => {
    const h = harness();
    await h.answer(GROUPS);
    h.show({ binding: null });
    expect(h.view.current()).toEqual([]);
    h.show({ binding: binding() });
    expect(labels(h.view.current())).toEqual(['Loading…']);
    expect(h.held).toHaveLength(1);
  });
});
