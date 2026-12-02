// SPDX-License-Identifier: LicenseRef-Qualor-Enterprise
import { describe, expect, it } from 'vitest';
import { fileNamePart } from './file-key';

describe('fileNamePart', () => {
  it('lower-cases, collapses foreign runs to one dash and trims the ends', () => {
    expect(fileNamePart('My Org__Key!')).toBe('my-org-key');
    expect(fileNamePart('--a--b--')).toBe('a--b');
    expect(fileNamePart('!!!')).toBe('');
    expect(fileNamePart('')).toBe('');
  });

  it('is linear on a long run of dashes', () => {
    const start = Date.now();
    expect(fileNamePart(`${'-'.repeat(50_000)}x${'-'.repeat(50_000)}!`)).toBe('x');
    expect(fileNamePart('-'.repeat(50_000))).toBe('');
    expect(Date.now() - start).toBeLessThan(1000);
  });
});
