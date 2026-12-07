import { describe, expect, it } from 'vitest';
import { cell, toCsv } from './csv';

describe('csv', () => {
  it('prefixes formula cells with a quote', () => {
    expect(cell('=1+1')).toBe("'=1+1");
    expect(cell('@sum')).toBe("'@sum");
  });

  it('quotes cells with commas and doubles inner quotes', () => {
    expect(cell('a,b')).toBe('"a,b"');
    expect(cell('say "hi"')).toBe('"say ""hi"""');
  });

  it('writes the header first', () => {
    expect(toCsv(['name'], [['Ada']])).toBe('name\nAda');
  });
});
