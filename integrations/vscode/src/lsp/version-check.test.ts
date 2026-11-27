import { describe, expect, it } from 'vitest';
import { versionMismatch } from './version-check';

describe('versionMismatch', () => {
  it('accepts a CLI with the same major.minor, patch and prerelease aside', () => {
    expect(versionMismatch('1.2.0', '1.2.3')).toBeNull();
    expect(versionMismatch('1.2.2', '1.2.0-rc.1')).toBeNull();
  });

  it('refuses another major.minor and names both versions', () => {
    expect(versionMismatch('1.2.0', '1.1.2')).toBe(
      "Qualor's analysis stopped: qualor.cliPath runs Qualor 1.1.2, and this extension (1.2.0) needs 1.2.x.",
    );
    expect(versionMismatch('1.2.0', '2.2.0')).not.toBeNull();
  });

  it('refuses a CLI that reports no version', () => {
    expect(versionMismatch('1.2.0', undefined)).toBe(
      "Qualor's analysis stopped: qualor.cliPath runs Qualor (no version), and this extension (1.2.0) needs 1.2.x.",
    );
    expect(versionMismatch('1.2.0', 'dev')).not.toBeNull();
  });
});
