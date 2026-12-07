import { describe, expect, it } from 'vitest';
import { readConfig } from './config.js';

const DATABASE_URL = 'postgres://localhost/app';

describe('readConfig', () => {
  it('defaults the port to 3000', () => {
    expect(readConfig({ DATABASE_URL }).port).toBe(3000);
  });

  it('reads PORT as a number', () => {
    expect(readConfig({ DATABASE_URL, PORT: '8080' }).port).toBe(8080);
  });

  it('stops when DATABASE_URL is missing', () => {
    expect(() => readConfig({})).toThrow('DATABASE_URL');
  });
});
