import { describe, expect, it } from 'vitest';
import { STATE_KEYS } from '../constants';
import { folderKey } from '../folders';
import { ProjectPicker } from './project-picker';

const FOLDER = 'file:///work/My%20App';
const CANDIDATES = [
  { id: 'p1', key: 'app-a', name: 'App A' },
  { id: 'p2', key: 'app-b', name: 'App B' },
];

class Memory {
  readonly data = new Map<string, unknown>();
  get<T>(key: string): T | undefined {
    return this.data.get(key) as T | undefined;
  }
  update(key: string, value: unknown): Promise<void> {
    if (value === undefined) this.data.delete(key);
    else this.data.set(key, value);
    return Promise.resolve();
  }
}

function setup(pick: (ids: string[], name: string) => Promise<string | undefined>) {
  const memory = new Memory();
  const asked: string[] = [];
  const picker = new ProjectPicker({
    memory,
    platform: 'linux',
    folderName: (uri) => decodeURIComponent(uri.split('/').pop() ?? ''),
    pick: (items, name) => {
      asked.push(name);
      return pick(
        items.map((i) => i.id),
        name,
      );
    },
  });
  return { memory, picker, asked };
}

const key = STATE_KEYS.project(folderKey(FOLDER, 'linux'));

describe('ProjectPicker', () => {
  it('answers from memory without asking when the remembered project is a candidate', async () => {
    const { memory, picker, asked } = setup(() => Promise.resolve('p1'));
    memory.data.set(key, 'p2');
    expect(await picker.answer({ folderUri: FOLDER, candidates: CANDIDATES })).toEqual({
      projectId: 'p2',
    });
    expect(asked).toEqual([]);
  });

  it('asks when the remembered project is not among the candidates, and remembers the choice per folder', async () => {
    const { memory, picker, asked } = setup(() => Promise.resolve('p1'));
    memory.data.set(key, 'gone');
    expect(await picker.answer({ folderUri: FOLDER, candidates: CANDIDATES })).toEqual({
      projectId: 'p1',
    });
    expect(asked).toEqual(['My App']);
    expect([...memory.data.entries()]).toEqual([
      [`qualor.project.${folderKey(FOLDER, 'linux')}`, 'p1'],
    ]);
    // another folder is not affected
    expect(memory.data.has(STATE_KEYS.project(folderKey('file:///work/lib', 'linux')))).toBe(false);
  });

  it('answers null when the picker is dismissed, and keeps the candidates for the command', async () => {
    const { memory, picker } = setup(() => Promise.resolve(undefined));
    expect(picker.lastCandidates(FOLDER)).toBeNull();
    expect(await picker.answer({ folderUri: FOLDER, candidates: CANDIDATES })).toEqual({
      projectId: null,
    });
    expect(memory.data.size).toBe(0);
    expect(picker.lastCandidates(FOLDER)).toEqual(CANDIDATES);
  });

  it('answers null when the pick fails, and when it names no candidate', async () => {
    const failing = setup(() => Promise.reject(new Error('boom')));
    expect(await failing.picker.answer({ folderUri: FOLDER, candidates: CANDIDATES })).toEqual({
      projectId: null,
    });
    const stray = setup(() => Promise.resolve('nope'));
    expect(await stray.picker.answer({ folderUri: FOLDER, candidates: CANDIDATES })).toEqual({
      projectId: null,
    });
    expect(stray.memory.data.size).toBe(0);
  });

  it('asks one folder at a time', async () => {
    const events: string[] = [];
    const releases: Array<(id: string) => void> = [];
    const { picker } = setup((_ids, name) => {
      events.push(`start ${name}`);
      return new Promise((resolve) => {
        releases.push((id) => {
          events.push(`end ${name}`);
          resolve(id);
        });
      });
    });
    const first = picker.answer({ folderUri: 'file:///work/a', candidates: CANDIDATES });
    const second = picker.answer({ folderUri: 'file:///work/b', candidates: CANDIDATES });
    await new Promise((r) => setTimeout(r, 10));
    expect(events).toEqual(['start a']);
    releases[0]?.('p1');
    expect(await first).toEqual({ projectId: 'p1' });
    await new Promise((r) => setTimeout(r, 10));
    expect(events).toEqual(['start a', 'end a', 'start b']);
    releases[1]?.('p2');
    expect(await second).toEqual({ projectId: 'p2' });
  });

  it('forgets the kept candidates on reset', async () => {
    const { picker } = setup(() => Promise.resolve(undefined));
    await picker.answer({ folderUri: FOLDER, candidates: CANDIDATES });
    picker.reset();
    expect(picker.lastCandidates(FOLDER)).toBeNull();
  });

  it('asks again through the same queue as answer(), one picker at a time', async () => {
    const events: string[] = [];
    const releases: Array<(id: string) => void> = [];
    const { picker, memory } = setup((_ids, name) => {
      events.push(`start ${name}`);
      return new Promise((resolve) => {
        releases.push(resolve);
      });
    });
    const first = picker.answer({ folderUri: 'file:///work/a', candidates: CANDIDATES });
    await new Promise((r) => setTimeout(r, 10));
    const again = picker.pickAgain('file:///work/a');
    await new Promise((r) => setTimeout(r, 10));
    expect(events).toEqual(['start a']);
    releases[0]?.('p1');
    await first;
    await new Promise((r) => setTimeout(r, 10));
    expect(events).toEqual(['start a', 'start a']);
    releases[1]?.('p2');
    expect(await again).toBe('chosen');
    expect(memory.data.get(STATE_KEYS.project(folderKey('file:///work/a', 'linux')))).toBe('p2');
  });

  it('pickAgain says none without candidates and dismissed when the pick is dismissed', async () => {
    const { picker } = setup(() => Promise.resolve(undefined));
    expect(await picker.pickAgain(FOLDER)).toBe('none');
    await picker.answer({ folderUri: FOLDER, candidates: CANDIDATES });
    expect(await picker.pickAgain(FOLDER)).toBe('dismissed');
  });

  it('chooses and forgets per folder', async () => {
    const { memory, picker } = setup(() => Promise.resolve(undefined));
    await picker.choose(FOLDER, 'p2');
    expect(memory.data.get(key)).toBe('p2');
    await picker.forget(FOLDER);
    expect(memory.data.has(key)).toBe(false);
  });
});
