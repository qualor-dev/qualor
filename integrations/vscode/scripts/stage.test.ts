import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { stagedManifest } from './stage';

const pkg = JSON.parse(readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')) as Record<
  string,
  unknown
>;

describe('stagedManifest', () => {
  it('drops workspace fields and names the extension qualor-vscode', () => {
    const out = stagedManifest(pkg);
    expect(out['name']).toBe('qualor-vscode');
    expect(out['displayName']).toBe('Qualor');
    expect(`${String(out['publisher'])}.${String(out['name'])}`).toBe('qualor.qualor-vscode');
    for (const k of ['private', 'scripts', 'devDependencies', 'dependencies']) {
      expect(out).not.toHaveProperty(k);
    }
    expect(out['contributes']).toEqual(pkg['contributes']);
  });
});
