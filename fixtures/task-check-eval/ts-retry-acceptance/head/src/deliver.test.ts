import { describe, expect, it, vi } from 'vitest';
import { deliver } from './deliver';

const noSleep = async (): Promise<void> => {};
const noDelay = (): number => 0;

describe('deliver', () => {
  it('retries a 503 up to three times then gives up', async () => {
    const send = vi.fn(async () => ({ status: 503 }));
    expect(await deliver(send, 'x', noSleep, noDelay)).toBe(503);
    expect(send).toHaveBeenCalledTimes(4);
  });

  it('retries a network error', async () => {
    const send = vi
      .fn<() => Promise<{ status: number }>>()
      .mockRejectedValueOnce(new Error('reset'))
      .mockResolvedValue({ status: 200 });
    expect(await deliver(send, 'x', noSleep, noDelay)).toBe(200);
    expect(send).toHaveBeenCalledTimes(2);
  });

  it('does not retry a 404', async () => {
    const send = vi.fn(async () => ({ status: 404 }));
    expect(await deliver(send, 'x', noSleep, noDelay)).toBe(404);
    expect(send).toHaveBeenCalledTimes(1);
  });
});
