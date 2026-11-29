import { describe, expect, it } from 'vitest';
import { FakeSecretStore } from '../test/helpers/fake-secrets';
import { SessionStore } from './auth/session-store';
import { STATE_KEYS } from './constants';
import { createTestApi } from './test-api';

/** A Memento over a map. */
class FakeMemento {
  readonly data = new Map<string, unknown>();

  constructor(entries: Record<string, unknown>) {
    for (const [key, value] of Object.entries(entries)) this.data.set(key, value);
  }

  keys(): readonly string[] {
    return [...this.data.keys()];
  }

  update(key: string, value: unknown): Promise<void> {
    if (value === undefined) this.data.delete(key);
    else this.data.set(key, value);
    return Promise.resolve();
  }
}

function fakeClient(state: 'running' | 'stopped') {
  const calls: string[] = [];
  return {
    calls,
    client: {
      state: () => state,
      restart: () => {
        calls.push('restart');
        return Promise.resolve();
      },
      resetRestartBudget: () => {
        calls.push('resetRestartBudget');
      },
      notify: (method: string, params: unknown) => {
        calls.push(`notify ${method} ${JSON.stringify(params)}`);
      },
    },
  };
}

function setup(state: 'running' | 'stopped' = 'running') {
  const folder = 'file:///work/app';
  const globalState = new FakeMemento({
    [STATE_KEYS.confirmedServers]: ['https://q.example.com'],
    'other.global': 1,
  });
  const workspaceState = new FakeMemento({
    [STATE_KEYS.project(folder)]: 'p1',
    [STATE_KEYS.project('file:///work/lib')]: 'p2',
    'other.workspace': 2,
  });
  const sessions = new SessionStore(new FakeSecretStore());
  const { client, calls } = fakeClient(state);
  const handled: string[] = [];
  const api = createTestApi({
    client,
    output: { text: () => 'kept text' },
    globalState,
    workspaceState,
    sessions,
    setPrompts: () => undefined,
    handleUri: (uri) => {
      handled.push(uri);
    },
    status: () => ({ text: '$(check) Qualor: app', tooltip: 't', command: null }),
    lastPanelHtml: (kind) => (kind === 'rule' ? '<p>rule</p>' : null),
    stubApplyEdit: () => undefined,
    views: () => ({
      connection: [],
      localChecks: [],
      issues: [],
      welcome: { connection: null, issues: null },
    }),
    issuesBadge: () => undefined,
    expandIssues: () => Promise.resolve(),
    reloadIssues: () => undefined,
    contextKey: () => undefined,
    lastExternal: () => null,
    lastSettingsQuery: () => null,
    resetUi: () => {
      calls.push('resetUi');
    },
    createSession: () =>
      Promise.resolve({
        id: 'https://new.example.com',
        accessToken: '',
        account: { id: 'u2', label: 'Grace (new.example.com)' },
        scopes: [],
      }),
    accounts: () =>
      Promise.resolve([
        {
          id: 'https://q.example.com',
          accessToken: '',
          account: { id: 'u1', label: 'Ada (q.example.com)' },
          scopes: [],
        },
      ]),
  });
  return { api, globalState, workspaceState, sessions, calls, handled };
}

describe('createTestApi', () => {
  it('reset removes sessions, confirmations and the project memory in workspaceState', async () => {
    const { api, globalState, workspaceState, sessions, calls } = setup();
    await sessions.write({
      serverUrl: 'https://q.example.com',
      kind: 'pat',
      accessToken: 'qlr_pat_x',
      refreshToken: null,
      expiresAt: null,
      clientId: null,
      issuer: null,
      tokenEndpoint: null,
      revocationEndpoint: null,
      account: { id: 'u1', label: 'Ada' },
      createdAt: 1,
    });

    await api.reset();

    expect(await sessions.list()).toEqual([]);
    expect(globalState.keys()).toEqual(['other.global']);
    expect(workspaceState.keys()).toEqual(['other.workspace']);
    expect(calls).toEqual(['resetUi', 'resetRestartBudget']);
  });

  it('reset restarts a stopped LSP', async () => {
    const { api, calls } = setup('stopped');
    await api.reset();
    expect(calls).toEqual(['resetUi', 'resetRestartBudget', 'restart']);
  });

  it('drives the LSP and reads the kept trace', () => {
    const { api, calls } = setup();
    api.notifyLsp('stub/crash');
    api.notifyLsp('stub/binding', { folderUri: 'f' });
    expect(calls).toEqual(['notify stub/crash {}', 'notify stub/binding {"folderUri":"f"}']);
    expect(api.clientState()).toBe('running');
    expect(api.traceText()).toBe('kept text');
  });

  it('reports what the status bar shows', () => {
    expect(setup().api.status().text).toBe('$(check) Qualor: app');
  });

  it("signs in through the auth provider's createSession and returns the entry's id", async () => {
    expect(await setup().api.createSession()).toBe('https://new.example.com');
  });

  it('hands a URI to the URI handler and lists the accounts without their tokens', async () => {
    const { api, handled } = setup();
    api.handleUri('vscode://qualor.qualor-vscode/auth?code=c&state=s');
    expect(handled).toEqual(['vscode://qualor.qualor-vscode/auth?code=c&state=s']);
    expect(await api.accounts()).toEqual([
      { id: 'https://q.example.com', label: 'Ada (q.example.com)', scopes: [] },
    ]);
  });
});
