import { describe, expect, it } from 'vitest';
import { installShText } from '../../cli/test/install-pins';
import { loadManifest } from '../deploy/sources';
import { OPENGREP_BUNDLED } from './opengrep-bundled';
import { VSIX_TARGETS } from './targets';

const opengrepVersion = /^OPENGREP_VERSION=(\S+)$/m.exec(installShText())?.[1];
const manifest = loadManifest();
const names = (t: keyof typeof OPENGREP_BUNDLED): string[] =>
  OPENGREP_BUNDLED[t].map((p) => p.name);

describe('the copyleft parts of the OpenGrep release binaries (OPENGREP_BUNDLED)', () => {
  it('names a source file in sources.json for every bundled copyleft part', () => {
    expect(opengrepVersion).toMatch(/^\d+\.\d+\.\d+$/);
    for (const t of VSIX_TARGETS) {
      for (const part of OPENGREP_BUNDLED[t]) {
        const where = `${t} ${part.name}`;
        expect(part.sourceFiles.length, where).toBeGreaterThan(0);
        for (const file of part.sourceFiles) {
          const entry = manifest.find((e) => e.file === file);
          expect(entry, `${where}: ${file}`).toBeDefined();
          expect(entry?.component, `${where}: ${file}`).toBe('opengrep');
          expect(entry?.componentVersion, `${where}: ${file}`).toBe(opengrepVersion);
        }
      }
    }
  });

  it('keeps linux-x64 to what ruling L2 found', () => {
    const parts = OPENGREP_BUNDLED['linux-x64'];
    expect(parts.map((p) => p.name)).toEqual(['GMP', 'GNU Readline', 'certifi']);
    expect(parts.map((p) => p.sourceFiles)).toEqual([
      ['gmp-6.3.0.tar.xz', 'gmp-6.3.0-r3.APKBUILD'],
      ['readline-7.0-10.el8.src.rpm'],
      ['certifi-2026.7.22.tar.gz'],
    ]);
  });

  it('has an entry, possibly empty, for every target', () => {
    expect(Object.keys(OPENGREP_BUNDLED).sort()).toEqual([...VSIX_TARGETS].sort());
    for (const t of VSIX_TARGETS) expect(Array.isArray(OPENGREP_BUNDLED[t]), t).toBe(true);
  });

  it('records what the Windows, macOS and Linux arm64 binaries bundle (task 4 derivation)', () => {
    expect(names('linux-arm64')).toEqual(names('linux-x64'));
    expect(OPENGREP_BUNDLED['linux-arm64'].map((p) => p.sourceFiles)).toEqual(
      OPENGREP_BUNDLED['linux-x64'].map((p) => p.sourceFiles),
    );
    for (const t of ['darwin-arm64', 'darwin-x64'] as const) {
      expect(names(t), t).toEqual(['GMP', 'certifi']);
      expect(OPENGREP_BUNDLED[t][0]?.sourceFiles, t).toEqual([
        'gmp-6.3.0.tar.xz',
        'gmp-6.3.0-homebrew.rb',
      ]);
    }
    expect(names('win32-x64')).toEqual(['GMP', 'certifi']);
    expect(OPENGREP_BUNDLED['win32-x64'][0]?.sourceFiles).toEqual([
      'gmp-6.3.0.tar.xz',
      'mingw64-x86_64-gmp-6.3.0-1-src.tar.zst',
    ]);
  });

  it('gives every part a version, a licence and a one-line how', () => {
    for (const t of VSIX_TARGETS) {
      for (const part of OPENGREP_BUNDLED[t]) {
        const where = `${t} ${part.name}`;
        expect(part.version, where).toMatch(/^\d[\w.]*$/);
        expect(part.licence, where).toMatch(/LGPL|GPL|MPL/);
        expect(part.how.trim(), where).not.toBe('');
        expect(part.how, where).not.toMatch(/\n/);
      }
    }
  });
});
