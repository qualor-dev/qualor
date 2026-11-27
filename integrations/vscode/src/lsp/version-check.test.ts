import { describe, expect, it } from 'vitest';
import { versionMismatch } from './version-check';

describe('versionMismatch', () => {
  it('accepts a CLI with the same major.minor, patch and prerelease aside', () => {
    expect(versionMismatch('0.18.0', '0.18.3')).toBeNull();
    expect(versionMismatch('0.18.2', '0.18.0-rc.1')).toBeNull();
  });

  it('refuses another major.minor and names both versions', () => {
    expect(versionMismatch('0.18.0', '0.17.2')).toBe(
      "Qualor's analysis stopped: qualor.cliPath runs Qualor 0.17.2, and this extension (0.18.0) needs 0.18.x.",
    );
    expect(versionMismatch('0.18.0', '1.18.0')).not.toBeNull();
  });

  it('refuses a CLI that reports no version', () => {
    expect(versionMismatch('0.18.0', undefined)).toBe(
      "Qualor's analysis stopped: qualor.cliPath runs Qualor (no version), and this extension (0.18.0) needs 0.18.x.",
    );
    expect(versionMismatch('0.18.0', 'dev')).not.toBeNull();
  });
});
