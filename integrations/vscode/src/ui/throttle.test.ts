import { describe, expect, it } from 'vitest';
import { Throttle } from './throttle';

describe('Throttle', () => {
  it('lets a refresh through at most every 30 seconds', () => {
    let now = 1_000_000;
    const throttle = new Throttle(() => now, 30_000);
    expect(throttle.allow()).toBe(true);
    now += 29_999;
    expect(throttle.allow()).toBe(false);
    now += 1;
    expect(throttle.allow()).toBe(true);
    now += 10_000;
    expect(throttle.allow()).toBe(false);
  });

  it('lets the first one through at time zero', () => {
    expect(new Throttle(() => 0, 30_000).allow()).toBe(true);
  });
});
