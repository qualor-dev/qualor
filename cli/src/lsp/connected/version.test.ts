import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import { probeServer, serverTier } from './version';

describe('serverTier', () => {
  it.each([
    ['0.18.0', '0.18.0', 'full'],
    ['0.19.2', '0.18.0', 'full'],
    ['1.0.0', '0.18.0', 'full'],
    ['0.17.3', '0.18.0', 'limited'],
    ['0.16.0', '0.18.0', 'limited'],
    ['0.15.1', '0.18.0', 'unsupported'],
    ['0.9.0', '0.18.0', 'unsupported'],
    ['dev', '0.18.0', 'unsupported'],
    ['0.17.0', '0.17.0', 'full'],
    ['0.17.0-rc.1', '0.17.0-rc.1', 'full'],
  ])('serverTier(%s, own %s) is %s', (v, own, tier) => expect(serverTier(v, own)).toBe(tier));

  it('compares minor lines as numbers, not strings', () => {
    expect(serverTier('0.100.0', '0.18.0')).toBe('full');
    expect(serverTier('0.9.0', '0.18.0')).toBe('unsupported');
  });
});

describe('probeServer', () => {
  it('reports the version and its tier', async () => {
    const api = { version: vi.fn().mockResolvedValue('0.17.3') };
    expect(await probeServer(api, '0.18.0')).toEqual({ version: '0.17.3', tier: 'limited' });
  });

  it('treats a 404 from /system/version as a server before 0.16', async () => {
    const api = { version: vi.fn().mockRejectedValue(new ApiError(404, null, 'Not Found', null)) };
    expect(await probeServer(api, '0.18.0')).toEqual({
      version: 'before 0.16',
      tier: 'unsupported',
    });
  });

  it('throws any other failure', async () => {
    const api = { version: vi.fn().mockRejectedValue(new ApiError(503, null, 'down', null)) };
    await expect(probeServer(api, '0.18.0')).rejects.toBeInstanceOf(ApiError);
  });
});
