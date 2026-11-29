import { describe, expect, it } from 'vitest';
import { plainNotice } from './plain-notice';

describe('plainNotice', () => {
  it('leaves no link a notification would render', () => {
    const out = plainNotice('Done. [Run](command:workbench.action.x) or [docs](https://e.example)');
    expect(out).not.toContain('](');
    expect(out).not.toMatch(/command:/i);
    expect(out).toBe('Done. [Run] (command :workbench.action.x) or [docs] (https://e.example)');
    expect(plainNotice('COMMAND:x and Command:y')).toBe('COMMAND :x and Command :y');
  });

  it('removes bidi overrides and invisible characters, also between ] and (', () => {
    expect(plainNotice('safe\u202Etxt.exe')).toBe('safetxt.exe');
    expect(plainNotice('[a]\u200B(command:x)')).toBe('[a] (command :x)');
    expect(plainNotice('a\u0000b\u0085c\u009Bd')).toBe('ab cd');
  });

  it('collapses whitespace and line breaks into single spaces', () => {
    expect(plainNotice('  one\r\ntwo\t three\n')).toBe('one two three');
    expect(plainNotice('[a]\n(command:x)')).toBe('[a] (command :x)');
  });

  it('keeps plain text as it is', () => {
    const text = 'Use an f-string (PEP 498): it reads better, see [1].';
    expect(plainNotice(text)).toBe(text);
  });
});
