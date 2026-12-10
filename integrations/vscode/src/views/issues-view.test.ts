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
import type { LocalDiagnosticEntry } from './issues-model';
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

function harness(first: Shown['binding'] = binding(), initialLocals: LocalDiagnosticEntry[] = []) {
  const held: Held[] = [];
  const request = vi.fn(
    (_method: string, params: unknown) =>
      new Promise<BranchIssuesResult>((resolve) => {
        held.push({ params: params as BranchIssuesParams, answer: resolve });
      }),
  );
  const listeners: Array<(s: Shown) => void> = [];
  const localListeners: Array<() => void> = [];
  let locals = initialLocals;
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
    localIssues: {
      get: () => locals,
      onChange: (listener) => {
        localListeners.push(listener);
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
    /** Updates local diagnostics and fires onChange. */
    setLocals(next: LocalDiagnosticEntry[]): void {
      locals = next;
      for (const listener of localListeners) listener();
    },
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

  it('shows local issues grouped by file/severity when unbound, and shows rule description for local rows', async () => {
    const h = harness(binding({ state: 'local', serverUrl: null, project: null, branch: null }));
    expect(h.view.welcome()).toBe('signIn');
    expect(h.view.current()).toEqual([]);

    const entries: LocalDiagnosticEntry[] = [
      {
        docUri: `${FOLDER}/src/App.cs`,
        path: 'src/App.cs',
        ruleKey: 'qualor:csharp/new-guid-empty',
        engine: 'quality',
        severity: 'medium',
        message: 'new Guid() is empty',
        startLine: 13,
        startColumn: 5,
        endLine: 13,
        endColumn: 14,
        folderUri: FOLDER,
      },
      {
        docUri: `${FOLDER}/src/App.cs`,
        path: 'src/App.cs',
        ruleKey: 'qualor:csharp/weak-hash',
        engine: 'qualor',
        severity: 'low',
        message: 'Weak hash MD5',
        startLine: 15,
        startColumn: 5,
        endLine: 15,
        endColumn: 30,
        folderUri: FOLDER,
      },
    ];

    h.setLocals(entries);
    expect(h.view.welcome()).toBeNull();
    expect(h.view.badge()).toEqual({ value: 2, tooltip: '2 local issues in open files' });
    expect(labels(h.view.current())).toEqual(['App.cs']);
    const children = h.view.current()[0]?.children ?? [];
    expect(children).toHaveLength(2);
    expect(children.map((c) => c.contextValue)).toEqual(['issue.local', 'issue.local']);

    // Show Rule Description works on local rows with origin='local' and no issueId.
    await vs.registered.get(COMMANDS.issueShowRule)?.(children[0]);
    expect(vs.executed.at(-1)).toEqual({
      command: COMMANDS.showRule,
      args: [
        {
          ruleKey: 'qualor:csharp/new-guid-empty',
          engine: 'quality',
          origin: 'local',
          folderUri: FOLDER,
        },
      ],
    });

    // Toggle to By Severity works locally without calling the server.
    await vs.registered.get(COMMANDS.issuesGroupBySeverity)?.();
    expect(h.request).not.toHaveBeenCalled();
    expect(labels(h.view.current())).toEqual(['Medium', 'Low']);

    // Clearing local issues restores the welcome state.
    h.setLocals([]);
    expect(h.view.welcome()).toBe('signIn');
    expect(h.view.current()).toEqual([]);
    expect(h.view.badge()).toBeUndefined();
  });

  it('prepends a Local (open files) group above server groups when connected and clears it live', async () => {
    const h = harness();
    await h.answer(GROUPS);
    expect(labels(h.view.current())).toEqual(['a.ts']);
    expect(h.view.badge()).toEqual({ value: 2, tooltip: '2 open issues on main' });

    const callsBefore = h.request.mock.calls.length;
    h.setLocals([
      {
        docUri: `${FOLDER}/src/New.ts`,
        path: 'src/New.ts',
        ruleKey: 'sonarjs:S5852',
        engine: 'sonarjs',
        severity: 'high',
        message: 'Slow regex',
        startLine: 4,
        startColumn: 1,
        endLine: 4,
        endColumn: 20,
        folderUri: FOLDER,
      },
    ]);

    expect(h.request.mock.calls.length).toBe(callsBefore);
    expect(labels(h.view.current())).toEqual(['Local (open files)', 'a.ts']);
    expect(h.view.current()[0]?.children).toHaveLength(1);
    expect(h.view.current()[0]?.children?.[0]?.contextValue).toBe('issue.local');
    expect(h.view.badge()).toEqual({ value: 3, tooltip: '2 open issues on main (+1 local)' });

    h.setLocals([]);
    expect(labels(h.view.current())).toEqual(['a.ts']);
    expect(h.view.badge()).toEqual({ value: 2, tooltip: '2 open issues on main' });
  });

  it('hides the empty-branch notice when connected with 0 server issues and at least 1 local issue', async () => {
    const h = harness();
    await h.answer({ ok: true, kind: 'groups', branchId: 'b1', total: 0, groups: [], rest: 0 });
    expect(labels(h.view.current())).toEqual(['No open issues on this branch.']);
    expect(h.view.badge()).toBeUndefined();

    h.setLocals([
      {
        docUri: `${FOLDER}/src/New.ts`,
        path: 'src/New.ts',
        ruleKey: 'sonarjs:S5852',
        engine: 'sonarjs',
        severity: 'high',
        message: 'Slow regex',
        startLine: 4,
        startColumn: 1,
        endLine: 4,
        endColumn: 20,
        folderUri: FOLDER,
      },
    ]);
    expect(labels(h.view.current())).toEqual(['Local (open files)']);
    expect(h.view.badge()).toEqual({ value: 1, tooltip: '1 local issue in open files' });

    h.setLocals([]);
    expect(labels(h.view.current())).toEqual(['No open issues on this branch.']);
    expect(h.view.badge()).toBeUndefined();
  });
});
