import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '../deploy/stack';

const EXTENSION_DIR = path.join(REPO_ROOT, 'integrations', 'vscode');

describe('the Marketplace listing', () => {
  it('describes the extension for the Marketplace', () => {
    const manifest = JSON.parse(readFileSync(path.join(EXTENSION_DIR, 'package.json'), 'utf8')) as {
      description?: string;
      icon?: string;
      homepage?: string;
      bugs?: { url?: string };
      preview?: boolean;
      pricing?: string;
      keywords?: string[];
    };
    expect(manifest.icon).toBe('media/icon.png');
    const png = readFileSync(path.join(EXTENSION_DIR, 'media', 'icon.png'));
    expect(png.readUInt32BE(16)).toBe(128);
    expect(png.readUInt32BE(20)).toBe(128);
    expect(manifest.homepage).toBe('https://qualor.dev/docs/vscode');
    expect(manifest.bugs?.url).toBe('https://github.com/qualor-dev/qualor/issues');
    expect(manifest.description).not.toMatch(/security issues[^,]*as you type/i);
    expect(manifest.preview).toBe(true);
    expect(manifest.pricing).toBe('Free');
    expect(Array.isArray(manifest.keywords)).toBe(true);
    expect(manifest.keywords?.length).toBeGreaterThan(0);
  });

  it('keeps the listing to results: short, absolute links, no internals', () => {
    const readme = readFileSync(path.join(EXTENSION_DIR, 'README.md'), 'utf8');
    const lines = readme.trimEnd().split('\n');
    expect(lines.length).toBeLessThanOrEqual(40);
    expect(lines[0]).toBe('# Qualor for VS Code');
    expect(lines[1]).toBe('');
    expect(lines[2]).not.toBe('');
    expect(lines[3]).toBe('');
    const targets = [...readme.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]);
    for (const target of targets) expect(target).toMatch(/^https:\/\//);
    expect(readme).not.toMatch(
      /OpenGrep|ast-grep|language server|\bLSP\b|\bBun\b|stdio|VSIX|jsign|Authenticode/,
    );
  });
});
