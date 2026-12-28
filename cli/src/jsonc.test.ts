import { describe, expect, it } from 'vitest';
import { parseJsonc } from './jsonc';

const lenient = (text: string) => parseJsonc(text, { trailingCommas: true });

describe('parseJsonc with trailing commas', () => {
  it('takes a comma before a closing bracket, also with a comment between them', () => {
    expect(lenient('{ "a": [1, 2, ], "b": { "c": 1, // last\n }, /* end */ }')).toEqual({
      a: [1, 2],
      b: { c: 1 },
    });
  });

  it('keeps commas and brackets inside strings', () => {
    expect(lenient('{ "a": ",]", "b": "x,}", }')).toEqual({ a: ',]', b: 'x,}' });
  });

  it('still refuses a double comma', () => {
    expect(() => lenient('[1,,2]')).toThrow();
  });

  it('refuses trailing commas by default', () => {
    expect(() => parseJsonc('{ "a": 1, }')).toThrow();
  });
});
