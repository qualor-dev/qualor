import { describe, expect, it } from 'vitest';
import { accessibleLabel } from './rows';

describe('accessibleLabel', () => {
  it('reads the label and the description', () => {
    expect(accessibleLabel({ label: 'Branch', description: 'main' })).toBe('Branch, main');
    expect(accessibleLabel({ label: 'Show Output' })).toBe('Show Output');
    expect(accessibleLabel({ label: 'Server', description: '' })).toBe('Server');
  });

  it('adds the tooltip only when it says something else', () => {
    expect(
      accessibleLabel({
        label: 'Ruff (Python)',
        description: 'not used yet',
        tooltip: 'No file of its languages has been opened yet.',
      }),
    ).toBe('Ruff (Python), not used yet, No file of its languages has been opened yet.');
    expect(
      accessibleLabel({
        label: 'Gitleaks (secrets)',
        description: 'Needs a trusted workspace.',
        tooltip: 'Needs a trusted workspace.',
      }),
    ).toBe('Gitleaks (secrets), Needs a trusted workspace.');
  });

  it('keeps the location of an issue, and of its tooltip the lines not said already', () => {
    expect(
      accessibleLabel({
        label: 'Query built from user input',
        description: 'server/src/app.ts:12',
        tooltip: 'Query built from user input\nqualor:java/sqli\nqualor',
      }),
    ).toBe('Query built from user input, server/src/app.ts:12, qualor:java/sqli, qualor');
  });
});
