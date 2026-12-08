import { describe, expect, it } from 'vitest';
import { isMissing, isUnreadable, NO_TEXT, skipOf, textOrNull, type NoText } from './types';

describe('reading a file as the readers return it', () => {
  it('goes by `skip`, not by which object holds it', () => {
    const missing: NoText = { skip: 'missing' };
    const binary: NoText = { skip: 'binary' };
    expect([isMissing(missing), isMissing(NO_TEXT.missing), isMissing(binary)]).toEqual([
      true,
      true,
      false,
    ]);
    expect([isUnreadable(binary), isUnreadable(NO_TEXT.too_large), isUnreadable(missing)]).toEqual([
      true,
      true,
      false,
    ]);
  });

  it('takes a text that spells a reason for text', () => {
    expect(skipOf({ text: 'missing' })).toBeNull();
    expect(isMissing({ text: 'missing' })).toBe(false);
    expect(isUnreadable({ text: 'binary' })).toBe(false);
    expect(textOrNull({ text: 'missing' })).toBe('missing');
  });

  it('reads no file asked for as neither missing nor unreadable', () => {
    expect([skipOf(undefined), isMissing(undefined), isUnreadable(undefined)]).toEqual([
      null,
      false,
      false,
    ]);
    expect(textOrNull(undefined)).toBeNull();
  });
});
