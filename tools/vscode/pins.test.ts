import { describe, expect, it } from 'vitest';
import { installShText } from '../../cli/test/install-pins';
import { parseVersion } from '../release/version';
import { OPENGREP_WINDOWS_DLLS, type PinnedEngine, editorPins } from './pins';
import {
  TARGET_FORMAT,
  VSCODE_EXTENSION_ID,
  VSIX_KINDS,
  VSIX_TARGETS,
  hostKindProblem,
  hostKinds,
  parseKinds,
  vscodeVsixName,
} from './targets';

const text = installShText();
const variable = (name: string): string => {
  const m = new RegExp(`^${name}=(\\S+)$`, 'm').exec(text);
  if (!m?.[1]) throw new Error(`install.sh has no ${name}`);
  return m[1];
};
const ENGINES: readonly PinnedEngine[] = ['opengrep', 'ruff', 'ast-grep'];
const VERSION_VAR: Record<PinnedEngine, string> = {
  opengrep: 'OPENGREP_VERSION',
  ruff: 'RUFF_VERSION',
  'ast-grep': 'AST_GREP_VERSION',
};

describe('editor engine pins', () => {
  it('reads one OpenGrep, one Ruff and one ast-grep pin per target from install.sh', () => {
    for (const t of VSIX_TARGETS) {
      const pins = editorPins(text, t);
      for (const e of ENGINES) {
        expect(pins[e].sha256, `${t} ${e}`).toMatch(/^[0-9a-f]{64}$/);
        expect(pins[e].version).toBe(variable(VERSION_VAR[e]));
        expect(new URL(pins[e].url).host).toBe('github.com');
      }
    }
  });

  it('gives linux-x64 and linux-arm64 the URLs and SHA-256 install.sh installs', () => {
    const GH = 'https://github.com';
    const arches = [
      { t: 'linux-x64', og: 'x86', rf: 'x86_64', ag: 'x86_64', suffix: 'X64' },
      { t: 'linux-arm64', og: 'aarch64', rf: 'aarch64', ag: 'aarch64', suffix: 'ARM64' },
    ] as const;
    for (const a of arches) {
      const pins = editorPins(text, a.t);
      expect(pins.opengrep.url).toBe(
        `${GH}/opengrep/opengrep/releases/download/v${variable('OPENGREP_VERSION')}/opengrep_manylinux_${a.og}`,
      );
      expect(pins.opengrep.sha256).toBe(variable(`OPENGREP_SHA256_${a.suffix}`));
      expect(pins.opengrep.member).toBeNull();
      expect(pins.ruff.url).toBe(
        `${GH}/astral-sh/ruff/releases/download/${variable('RUFF_VERSION')}/ruff-${a.rf}-unknown-linux-gnu.tar.gz`,
      );
      expect(pins.ruff.sha256).toBe(variable(`RUFF_SHA256_${a.suffix}`));
      expect(pins.ruff.member).toBe(`ruff-${a.rf}-unknown-linux-gnu/ruff`);
      expect(pins['ast-grep'].url).toBe(
        `${GH}/ast-grep/ast-grep/releases/download/${variable('AST_GREP_VERSION')}/app-${a.ag}-unknown-linux-gnu.zip`,
      );
      expect(pins['ast-grep'].sha256).toBe(variable(`AST_GREP_SHA256_${a.suffix}`));
      expect(pins['ast-grep'].member).toBe('ast-grep');
    }
  });

  it('gives win32-x64 the native opengrep-core zip and its companion DLLs', () => {
    const pins = editorPins(text, 'win32-x64');
    expect(pins.opengrep.asset).toBe('opengrep-core_windows_x86.zip');
    expect(pins.opengrep.member).toBe('opengrep-core.exe');
    expect(pins.opengrep.companions).toEqual(OPENGREP_WINDOWS_DLLS);
    expect(pins.opengrep.sha256).toBe(variable('OPENGREP_SHA256_WINDOWS_X64'));
  });

  it('gives every target its own asset and SHA-256', () => {
    for (const e of ENGINES) {
      const shas = VSIX_TARGETS.map((t) => editorPins(text, t)[e].sha256);
      expect(new Set(shas).size, e).toBe(VSIX_TARGETS.length);
      const assets = VSIX_TARGETS.map((t) => editorPins(text, t)[e].asset);
      expect(new Set(assets).size, e).toBe(VSIX_TARGETS.length);
    }
  });

  it('throws naming the variable when a pin is missing', () => {
    expect(() =>
      editorPins(text.replace(/^AST_GREP_SHA256_WINDOWS_X64=.*$/m, ''), 'win32-x64'),
    ).toThrow('tools/analyzers/install.sh has no AST_GREP_SHA256_WINDOWS_X64');
  });

  it('names the VSIX files and kinds', () => {
    expect(vscodeVsixName(parseVersion('1.2.3'), 'linux-arm64')).toBe(
      'qualor-vscode-1.2.3-linux-arm64.vsix',
    );
    expect(parseKinds('all')).toEqual([
      'win32-x64',
      'darwin-arm64',
      'darwin-x64',
      'linux-x64',
      'linux-arm64',
      'universal',
    ]);
    expect(() => parseKinds('plan9')).toThrow(
      'unknown VSIX target plan9; expected win32-x64, darwin-arm64, darwin-x64, linux-x64, linux-arm64, universal',
    );
    expect(TARGET_FORMAT['linux-arm64']).toEqual({ format: 'elf', arch: 'arm64' });
    expect(TARGET_FORMAT['win32-x64']).toEqual({ format: 'pe', arch: 'x64' });
    expect(VSCODE_EXTENSION_ID).toBe('qualor.qualor-vscode');
  });

  it('builds the darwin and linux VSIX files only off Windows', () => {
    expect(hostKindProblem('linux-arm64', 'win32')).toBe(
      'linux-arm64: build the darwin and linux VSIX files on Linux or macOS; on Windows their programs lose the executable bit',
    );
    expect(hostKindProblem('win32-x64', 'win32')).toBeNull();
    expect(hostKindProblem('universal', 'win32')).toBeNull();
    expect(hostKindProblem('linux-arm64', 'linux')).toBeNull();
    expect(hostKinds('win32')).toEqual(['win32-x64', 'universal']);
    expect(hostKinds('linux')).toEqual(VSIX_KINDS);
  });
});
