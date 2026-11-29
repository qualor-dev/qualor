import { describe, expect, it } from 'vitest';
import type { QualorBinding } from '../protocol';
import type { StatusView } from './status';
import { StatusBar, type StatusBarDeps } from './status-bar';

const A = 'file:///work/a';
const B = 'file:///work/b';
const C = 'file:///work/c';

function binding(folderUri: string, over: Partial<QualorBinding> = {}): QualorBinding {
  return {
    folderUri,
    state: 'connected',
    serverUrl: 'https://q.example.com/some/path?token=secret',
    serverVersion: '1.2.0',
    project: { id: 'p1', key: folderUri.slice(-1), name: 'P' },
    branch: { id: 'b1', name: 'main', source: 'branch' },
    lastAnalysisAt: null,
    aiAvailable: false,
    gate: null,
    message: null,
    ...over,
  };
}

function setup(initial: {
  folders: string[];
  active?: string;
  clientState?: ReturnType<StatusBarDeps['clientState']>;
  gate?: ReturnType<StatusBarDeps['folderGate']>;
  stopReason?: string;
}) {
  const state = { ...initial, clientState: initial.clientState ?? 'running' };
  const shown: StatusView[] = [];
  const bar = new StatusBar({
    item: {
      render: (v) => {
        shown.push(v);
      },
      show: () => undefined,
      dispose: () => undefined,
    },
    platform: 'linux',
    folders: () => state.folders,
    activeFolder: () => state.active,
    clientState: () => state.clientState,
    stopReason: () => state.stopReason ?? 'No CLI.',
    folderGate: () => state.gate ?? { gate: null },
  });
  return { bar, state, text: (): string | undefined => shown[shown.length - 1]?.text };
}

describe('StatusBar', () => {
  it("shows the active editor's folder, whatever the others hold", () => {
    const { bar, text } = setup({ folders: [A, B], active: B });
    bar.setBinding(binding(A));
    bar.setBinding(binding(B));
    expect(text()).toBe('$(check) Qualor: b · main');
    expect(bar.shownFolder()).toBe(B);
  });

  it('shows the only folder when there is no editor', () => {
    const { bar, text } = setup({ folders: [A] });
    bar.setBinding(binding(A));
    expect(text()).toBe('$(check) Qualor: a · main');
  });

  it('shows the first folder that is not local when there are several and no editor', () => {
    const { bar, text } = setup({ folders: [A, B, C] });
    bar.setBinding(binding(A, { state: 'local', serverUrl: null }));
    bar.setBinding(binding(B, { state: 'signedOut' }));
    bar.setBinding(binding(C));
    expect(bar.shownFolder()).toBe(B);
    expect(text()).toBe('$(account) Qualor: sign in');
  });

  it('shows the first folder when none has a binding yet', () => {
    const { bar, text } = setup({ folders: [A, B] });
    expect(bar.shownFolder()).toBe(A);
    expect(text()).toBe('$(sync~spin) Qualor');
  });

  it('shows no folder at all without a workspace folder', () => {
    const { bar } = setup({ folders: [] });
    expect(bar.shownFolder()).toBeUndefined();
  });

  it('shows the folders as one, whatever the spelling of the binding URI', () => {
    const { bar, text } = setup({ folders: ['file:///c%3A/Work/A'] });
    bar.setBinding(binding('file:///c%3A/Work/A'));
    expect(text()).toBe('$(check) Qualor: A · main');
  });

  it('falls back to the folders when the active editor is in none (no active folder)', () => {
    const { bar, text } = setup({ folders: [A, B], active: undefined });
    bar.setBinding(binding(B));
    expect(bar.shownFolder()).toBe(B);
    expect(text()).toBe('$(check) Qualor: b · main');
  });

  it('prunes the binding of a removed folder, so a folder added again starts without one', () => {
    const { bar, state, text } = setup({ folders: [A, B] });
    bar.setBinding(binding(B));
    state.folders = [A];
    bar.foldersChanged();
    state.folders = [A, B];
    bar.foldersChanged();
    expect(bar.shownFolder()).toBe(A);
    expect(text()).toBe('$(sync~spin) Qualor');
    state.active = B;
    bar.update();
    expect(text()).toBe('$(sync~spin) Qualor');
  });

  it('lets a gate or a client state override the binding', () => {
    const { bar, state, text } = setup({ folders: [A] });
    bar.setBinding(binding(A));
    expect(text()).toBe('$(check) Qualor: a · main');

    state.gate = { gate: 'unconfirmed', host: 'evil.example.com' };
    bar.update();
    expect(text()).toBe('$(warning) Qualor: confirm server');
    expect(bar.current().tooltip).toContain('evil.example.com');

    state.gate = { gate: 'untrusted' };
    bar.update();
    expect(text()).toBe('$(shield) Qualor: local only');

    state.clientState = 'stopped';
    bar.update();
    expect(text()).toBe('$(error) Qualor');
    expect(bar.current().command).toBe('qualor.refresh');

    state.clientState = 'unavailable';
    bar.update();
    expect(bar.current().tooltip).toBe('No CLI.');
  });

  it('shows local only, not starting, for a loose file with no folder open', () => {
    const { bar, state, text } = setup({ folders: [], clientState: 'starting' });
    expect(text()).toBe('$(sync~spin) Qualor');
    state.clientState = 'running';
    bar.update();
    expect(text()).toBe('$(circle-outline) Qualor: local only');
    expect(bar.current().command).toBeNull();
  });

  it('says in the stopped tooltip why the analysis stopped', () => {
    const { bar } = setup({
      folders: [A],
      clientState: 'stopped',
      stopReason: "Qualor's analysis stopped after it crashed 5 times.",
    });
    expect(bar.current().tooltip).toBe(
      "Qualor's analysis stopped after it crashed 5 times. Click to restart it.",
    );
  });

  it('shows a host and no URL path or query', () => {
    const { bar } = setup({ folders: [A] });
    bar.setBinding(binding(A, { state: 'signedOut' }));
    expect(bar.current().tooltip).toBe('Sign in to q.example.com to see its issues.');
  });

  it('forgets every binding on reset', () => {
    const { bar, text } = setup({ folders: [A] });
    bar.setBinding(binding(A));
    bar.reset();
    expect(text()).toBe('$(sync~spin) Qualor');
  });
});
