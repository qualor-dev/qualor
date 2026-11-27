import { describe, expect, it } from 'vitest';
import { RestartPolicy } from './restart-policy';

describe('RestartPolicy', () => {
  it('restarts up to four times in three minutes, then stops', () => {
    let t = 0;
    const p = new RestartPolicy(() => t);
    const out: string[] = [];
    for (let i = 0; i < 5; i++) {
      out.push(p.onClosed());
      t += 10_000;
    }
    expect(out).toEqual(['restart', 'restart', 'restart', 'restart', 'stop']);
  });

  it('counts only crashes inside the window, and reset clears them', () => {
    let t = 0;
    const p = new RestartPolicy(() => t);
    for (let i = 0; i < 4; i++) p.onClosed();
    t = 181_000;
    expect(p.onClosed()).toBe('restart');
    for (let i = 0; i < 3; i++) p.onClosed();
    expect(p.onClosed()).toBe('stop');
    p.reset();
    expect(p.onClosed()).toBe('restart');
  });
});
