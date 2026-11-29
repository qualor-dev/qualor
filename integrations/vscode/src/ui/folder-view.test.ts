import { describe, expect, it } from 'vitest';
import type { EngineStatus, QualorBinding } from '../protocol';
import { FolderView, type Shown } from './folder-view';

const A = 'file:///work/a';
const B = 'file:///work/b';

function binding(folderUri: string): QualorBinding {
  return {
    folderUri,
    state: 'connected',
    serverUrl: 'https://q.example.com/x?token=s',
    serverVersion: '1.2.0',
    project: { id: 'p1', key: 'k', name: 'P' },
    branch: { id: 'b1', name: 'main', source: 'branch' },
    lastAnalysisAt: null,
    aiAvailable: false,
    gate: null,
    message: null,
  };
}

const engines = (n: string): EngineStatus[] => [
  { engine: 'ruff', state: 'ran', reason: null, lastFile: n, durationMs: 1, at: null },
];

function setup(folders: string[], active?: string) {
  const state = {
    folders,
    active,
    client: 'running' as 'running' | 'stopped',
  };
  const view = new FolderView({
    platform: 'linux',
    folders: () => state.folders,
    activeFolder: () => state.active,
    clientState: () => state.client,
    stopReason: () => 'why',
    folderGate: () => ({ gate: null }),
  });
  return { view, state };
}

describe('FolderView', () => {
  it('the views follow the shown folder', () => {
    const { view, state } = setup([A, B], A);
    view.setBinding(binding(A));
    view.setBinding(binding(B));
    view.setEngines({ folderUri: A, engines: engines('a.py') });
    view.setEngines({ folderUri: B, engines: engines('b.py') });
    expect(view.shown().folderUri).toBe(A);
    expect(view.shown().engines?.[0]?.lastFile).toBe('a.py');
    state.active = B;
    view.update();
    expect(view.shown().binding?.folderUri).toBe(B);
    expect(view.shown().engines?.[0]?.lastFile).toBe('b.py');
  });

  it('a stopped client clears the rows', () => {
    const { view, state } = setup([A], A);
    view.setBinding(binding(A));
    view.setEngines({ folderUri: A, engines: engines('a.py') });
    state.client = 'stopped';
    view.update();
    expect(view.shown().gate).toBe('stopped');
    expect(view.shown().engines).toBeNull();
    expect(view.shown().stopReason).toBe('why');
  });

  it('tells a listener on every change, and forgets removed folders', () => {
    const { view, state } = setup([A, B], A);
    const seen: Shown[] = [];
    const sub = view.onChange((s) => seen.push(s));
    view.setEngines({ folderUri: B, engines: engines('b.py') });
    expect(seen.length).toBe(1);
    state.folders = [A];
    view.foldersChanged();
    state.folders = [A, B];
    state.active = B;
    view.foldersChanged();
    expect(view.shown().engines).toBeNull();
    sub.dispose();
    const n = seen.length;
    view.update();
    expect(seen.length).toBe(n);
    view.reset();
    expect(view.shown().binding).toBeNull();
  });
});
