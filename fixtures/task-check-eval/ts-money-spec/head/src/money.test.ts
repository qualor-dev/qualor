import { describe, expect, it } from 'vitest';
import { formatCents, invoiceTotal } from './money';

describe('money', () => {
  it('adds the lines as whole cents', () => {
    expect(invoiceTotal([1999, 1], 0)).toBe(2000);
  });

  it('never lets the total go below zero', () => {
    expect(invoiceTotal([500, 300], 2000)).toBe(0);
  });

  it('formats cents with two decimals and a dot', () => {
    expect(formatCents(1250)).toBe('12.50');
    expect(formatCents(5)).toBe('0.05');
  });
});
