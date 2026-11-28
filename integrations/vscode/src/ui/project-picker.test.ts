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
    // No project is remembered; the dismissal is (see the describe below).
    expect(memory.data.has(key)).toBe(false);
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

  describe('a dismissal is a remembered answer', () => {
    const request = { folderUri: FOLDER, candidates: CANDIDATES };
    const dismissedKey = STATE_KEYS.dismissed(folderKey(FOLDER, 'linux'));

    it('answers null without the picker for the same candidates, in any order', async () => {
      const { picker, asked } = setup(() => Promise.resolve(undefined));
      expect(await picker.answer(request)).toEqual({ projectId: null });
      expect(await picker.answer(request)).toEqual({ projectId: null });
      expect(await picker.answer({ ...request, candidates: [...CANDIDATES].reverse() })).toEqual({
        projectId: null,
      });
      expect(asked).toEqual(['My App']);
    });

    it('asks again when the candidates change', async () => {
      const { picker, asked } = setup(() => Promise.resolve(undefined));
      await picker.answer(request);
      const more = [...CANDIDATES, { id: 'p3', key: 'app-c', name: 'App C' }];
      await picker.answer({ ...request, candidates: more });
      expect(asked).toEqual(['My App', 'My App']);
      // and the new set is remembered in turn
      await picker.answer({ ...request, candidates: more });
      expect(asked).toHaveLength(2);
    });

    it('is asked again by the command, which picks even with a remembered dismissal', async () => {
      let calls = 0;
      const { picker, asked, memory } = setup(() =>
        Promise.resolve(++calls === 1 ? undefined : 'p2'),
      );
      await picker.answer(request);
      expect(await picker.pickAgain(FOLDER)).toBe('chosen');
      expect(asked).toHaveLength(2);
      expect(memory.data.has(dismissedKey)).toBe(false);
      expect(await picker.answer(request)).toEqual({ projectId: 'p2' });
    });

    it('stays remembered when the command picker is dismissed too', async () => {
      const { picker, asked } = setup(() => Promise.resolve(undefined));
      await picker.answer(request);
      expect(await picker.pickAgain(FOLDER)).toBe('dismissed');
      await picker.answer(request);
      expect(asked).toHaveLength(2);
    });

    it('survives a new picker over the same memory (a window reload)', async () => {
      const first = setup(() => Promise.resolve(undefined));
      await first.picker.answer(request);
      const asked: string[] = [];
      const reloaded = new ProjectPicker({
        memory: first.memory,
        platform: 'linux',
        folderName: () => 'My App',
        pick: () => {
          asked.push('asked');
          return Promise.resolve(undefined);
        },
      });
      expect(await reloaded.answer(request)).toEqual({ projectId: null });
      expect(asked).toEqual([]);
    });

    it('still answers a chosen id without UI, and a choice clears the dismissal', async () => {
      const { picker, memory, asked } = setup(() => Promise.resolve(undefined));
      await picker.answer(request);
      await picker.choose(FOLDER, 'p1');
      expect(memory.data.has(dismissedKey)).toBe(false);
      expect(await picker.answer(request)).toEqual({ projectId: 'p1' });
      expect(asked).toHaveLength(1);
    });

    it('does not remember a failed pick or a stray answer', async () => {
      const failing = setup(() => Promise.reject(new Error('boom')));
      await failing.picker.answer(request);
      await failing.picker.answer(request);
      expect(failing.asked).toHaveLength(2);
      const stray = setup(() => Promise.resolve('nope'));
      await stray.picker.answer(request);
      expect(stray.memory.data.size).toBe(0);
      // The command treats a stray id the same way: dismissed for now, nothing remembered.
      expect(await stray.picker.pickAgain(FOLDER)).toBe('dismissed');
      expect(stray.memory.data.size).toBe(0);
    });
  });
});
