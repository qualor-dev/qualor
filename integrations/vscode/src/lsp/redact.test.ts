import { describe, expect, it } from 'vitest';
import { redactSecrets } from './redact';

describe('redactSecrets', () => {
  it('redacts every Qualor token and bearer value', () => {
    for (const k of ['pat', 'prj', 'org', 'oat', 'ort', 'oac']) {
      expect(redactSecrets(`"accessToken":"qlr_${k}_${'A1'.repeat(16)}"`)).toBe(
        `"accessToken":"qlr_${k}_***"`,
      );
    }
    expect(redactSecrets('authorization: Bearer abc.def')).toBe('authorization: Bearer ***');
    expect(redactSecrets('authorization: bearer abc.def')).toBe('authorization: Bearer ***');
    expect(redactSecrets('nothing secret')).toBe('nothing secret');
  });

  it('stops the bearer value at a quote or a backslash', () => {
    expect(redactSecrets('"Authorization":"Bearer x"')).toBe('"Authorization":"Bearer ***"');
    expect(redactSecrets('{\\"h\\":\\"Bearer abc\\"}')).toBe('{\\"h\\":\\"Bearer ***\\"}');
  });

  it('is idempotent', () => {
    const once = redactSecrets('Bearer qlr_pat_abc123 and qlr_ort_Zz9');
    expect(redactSecrets(once)).toBe(once);
    const quoted = redactSecrets('"a":"Bearer x"');
    expect(redactSecrets(quoted)).toBe(quoted);
  });
});
