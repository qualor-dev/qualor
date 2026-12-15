import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { MAX_VSIX_UNCOMPRESSED_BYTES } from '../../cli/src/check/install-engines';
import { afterEach, describe, expect, it } from 'vitest';
import { qualorRulesPins } from '../../cli/test/install-pins';
import { editorPins } from './pins';
import { VSIX_KINDS, vscodeVsixName, type VsixKind } from './targets';
import {
  editJson,
  elfHeader,
  fakeVsix,
  FAKE_VERSION,
  machoHeader,
  peHeader,
  type FakeFiles,
  type Json,
} from './test-vsix';
import {
  pinnedManifest,
  readPins,
  readVscodeVsixes,
  sizeCheck,
  vscodeVsixProblems,
  VSIX_SIZE_LIMIT,
  VSIX_SIZE_WARNING,
} from './verify';

const pins = readPins();
const pin = qualorRulesPins().version;
const v = FAKE_VERSION;
const problems = (kind: VsixKind, edit?: (f: FakeFiles) => void): string[] =>
  vscodeVsixProblems(fakeVsix(kind, edit), { kind, version: v, pins });
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex');
const E = 'extension/';

describe('vscodeVsixProblems', () => {
  it('accepts a VSIX of each kind laid out as contracts §C10 without bin/', () => {
    for (const kind of VSIX_KINDS) expect(problems(kind), kind).toEqual([]);
  });

  it('refuses a VSIX that carries another target’s programs', () => {
    expect(
      problems('darwin-x64', (f) => {
        f.files.set(`${E}engines/opengrep`, machoHeader(0x0100000c));
      }),
    ).toContain('extension/engines/opengrep is macho/arm64, not macho/x64');
    expect(
      problems('linux-arm64', (f) => {
        f.files.set(`${E}engines/ruff`, elfHeader(0x3e));
      }),
    ).toContain('extension/engines/ruff is elf/x64, not elf/arm64');
    const found = problems('linux-x64', (f) => {
      f.files.delete(`${E}engines/ruff`);
      f.files.set(`${E}engines/ruff.exe`, peHeader(true));
    });
    expect(found).toContain(
      'extension/engines/ruff.exe is a Windows program the linux-x64 VSIX does not carry',
    );
    expect(found).toContain('no extension/engines/ruff in it');
  });

  it('refuses programs without the executable bit outside Windows', () => {
    expect(
      problems('darwin-arm64', (f) => {
        f.modes.set(`${E}engines/ruff`, 0o644);
      }),
    ).toContain(
      'extension/engines/ruff is not executable (mode 644): build the darwin and linux VSIX files on Linux or macOS',
    );
    expect(
      problems('linux-x64', (f) => {
        f.modes.delete(`${E}engines/ruff`);
      }),
    ).toContain(
      'extension/engines/ruff is not executable (no Unix mode): build the darwin and linux VSIX files on Linux or macOS',
    );
  });

  it('refuses an unsigned or unexpected Windows program', () => {
    expect(
      problems('win32-x64', (f) => {
        f.files.set(`${E}engines/ast-grep.exe`, peHeader(false));
      }),
    ).toContain('extension/engines/ast-grep.exe is not signed (no Authenticode certificate table)');
    expect(
      problems('win32-x64', (f) => {
        f.files.set(`${E}engines/libgmp-10.dll`, peHeader(false));
      }),
    ).toContain(
      'extension/engines/libgmp-10.dll is not signed (no Authenticode certificate table)',
    );
    expect(
      problems('win32-x64', (f) => {
        f.files.delete(`${E}engines/libgmp-10.dll`);
      }),
    ).toContain('no extension/engines/libgmp-10.dll in it');
    expect(
      problems('win32-x64', (f) => {
        f.files.set(`${E}engines/sonarjs/node_modules/x/a.node`, peHeader(true));
      }),
    ).toContain(
      'extension/engines/sonarjs/node_modules/x/a.node is a Windows program the win32-x64 VSIX does not carry',
    );
    expect(
      problems('win32-x64', (f) => {
        editJson(f, `${E}engines/manifest.json`, (m) => {
          m.signing = null;
        });
      }),
    ).toContain('extension/engines/manifest.json names no signer for the Windows programs');
    expect(
      problems('linux-x64', (f) => {
        editJson(f, `${E}engines/manifest.json`, (m) => {
          m.signing = 'throwaway';
        });
      }),
    ).toContain(
      'extension/engines/manifest.json names a signer, but the linux-x64 VSIX has no Windows program',
    );
  });

  it('refuses an engines manifest that is not the pins’', () => {
    expect(
      problems('win32-x64', (f) => {
        editJson(f, `${E}engines/manifest.json`, (m) => {
          m.astGrep.assetSha256 = sha256('other');
        });
      }),
    ).toContain(
      "extension/engines/manifest.json: astGrep.assetSha256 is not install.sh's AST_GREP_SHA256_WINDOWS_X64",
    );
    const staticcheck = pinnedManifest(pins, 'linux-x64', v).staticcheck.version;
    expect(
      problems('linux-x64', (f) => {
        editJson(f, `${E}engines/manifest.json`, (m) => {
          m.staticcheck.version = '1.0.0';
        });
      }),
    ).toContain(
      `extension/engines/manifest.json: staticcheck.version is not deploy/scanner/Dockerfile's ${staticcheck}`,
    );
    expect(
      problems('win32-x64', (f) => {
        f.files.set(`${E}engines/opengrep.exe`, Buffer.concat([peHeader(true), Buffer.from('x')]));
      }),
    ).toContain('extension/engines/opengrep.exe does not match extension/engines/manifest.json');
    expect(
      problems('linux-x64', (f) => {
        f.files.set(`${E}engines/sonarjs/extra.js`, Buffer.from('x'));
      }),
    ).toContain('extension/engines/sonarjs does not match extension/engines/manifest.json');
    expect(
      problems('linux-x64', (f) => {
        f.files.delete(`${E}engines/manifest.json`);
      }),
    ).toContain('extension/engines/manifest.json is missing');
  });

  it('refuses an engines folder the CLI cannot run', () => {
    const jar = 'jline-terminal-3.29.0.jar';
    expect(
      problems('linux-x64', (f) => {
        f.files.delete(`${E}engines/pmd/lib/${jar}`);
      }),
    ).toContain(`extension/engines/pmd/lib/${jar} is missing (PMD_EDITOR_JARS)`);
    expect(
      problems('linux-x64', (f) => {
        f.files.delete(`${E}engines/sonarjs/scopes.json`);
      }),
    ).toContain('extension/engines/sonarjs/scopes.json is missing');
    expect(
      problems('linux-x64', (f) => {
        f.files.delete(`${E}engines/golang/run.mjs`);
      }),
    ).toContain('extension/engines/golang/run.mjs is missing');
  });

  describe('the rules pack', () => {
    const rules = (change: (m: Json, f: FakeFiles) => void): string[] =>
      problems('linux-x64', (f) => editJson(f, `${E}rules/manifest.json`, (m) => change(m, f)));
    const qualityRule = (content: string): Record<string, unknown> => ({
      id: 'js/q',
      path: 'quality/js/cat/q.yml',
      sha256: sha256(content),
      languages: ['javascript'],
      kind: 'issue',
      severity: 'low',
      cwe: [],
      title: 'A quality rule',
      quality: 'maintainability',
      engine: 'ast-grep',
    });

    it('is the scanner’s pin', () => {
      expect(rules((m) => (m.version = '2026.11.0'))).toContain(
        `extension/rules/manifest.json is pack 2026.11.0, not install.sh's ${pin}`,
      );
      expect(rules((m) => (m.opengrep = '1.31.0'))).toContain(
        `extension/rules/manifest.json is made for OpenGrep 1.31.0, not ${qualorRulesPins().opengrep}`,
      );
      const astGrep = editorPins(pins.installSh, 'linux-x64')['ast-grep'].version;
      expect(
        rules((m, f) => {
          m.astGrep = '0.50.0';
          m.astGrepRules = [qualityRule('q')];
          f.files.set(`${E}rules/quality/js/cat/q.yml`, Buffer.from('q'));
        }),
      ).toContain(`extension/rules/manifest.json is made for ast-grep 0.50.0, not ${astGrep}`);
      expect(
        rules((m, f) => {
          m.astGrep = astGrep;
          m.astGrepRules = [qualityRule('q')];
          f.files.set(`${E}rules/quality/js/cat/q.yml`, Buffer.from('q'));
        }),
      ).toEqual([]);
    });

    it('holds the files its manifest lists and nothing else', () => {
      expect(
        problems('linux-x64', (f) => {
          f.files.set(`${E}rules/rules/js/x/a.yml`, Buffer.from('changed'));
        }),
      ).toContain('extension/rules/rules/js/x/a.yml does not match its manifest checksum');
      expect(
        problems('linux-x64', (f) => {
          f.files.set(`${E}rules/rules/js/x/b.yml`, Buffer.from('b'));
        }),
      ).toContain('extension/rules/rules/js/x/b.yml is not listed in its manifest');
      expect(
        problems('linux-x64', (f) => {
          f.files.set(`${E}rules/dotnet/engine/a.dll`, Buffer.from('b'));
        }),
      ).toContain("extension/rules/dotnet/engine/a.dll: the VSIX leaves the pack's dotnet/ out");
      expect(
        problems('linux-x64', (f) => {
          f.files.delete(`${E}rules/rules/js/x/a.yml`);
        }),
      ).toContain('extension/rules/rules/js/x/a.yml is missing');
    });
  });

  it('keeps the universal VSIX to the extension and its CLI', () => {
    expect(
      problems('universal', (f) => {
        f.files.set(`${E}engines/ruff`, Buffer.from('x'));
      }),
    ).toContain('extension/engines/ruff: the universal VSIX holds no engine and no rules pack');
    expect(
      problems('universal', (f) => {
        f.files.delete(`${E}cli/qualor.mjs`);
      }),
    ).toContain('no extension/cli/qualor.mjs in it');
    expect(
      problems('universal', (f) => {
        f.files.set(
          'extension.vsixmanifest',
          Buffer.from(
            (f.files.get('extension.vsixmanifest') ?? '')
              .toString()
              .replace('/>', ' TargetPlatform="linux-x64"/>'),
          ),
        );
      }),
    ).toContain('extension.vsixmanifest names the target linux-x64; the universal VSIX names none');
    expect(
      problems('win32-x64', (f) => {
        f.files.set(
          'extension.vsixmanifest',
          Buffer.from(
            (f.files.get('extension.vsixmanifest') ?? '')
              .toString()
              .replace(' TargetPlatform="win32-x64"', ''),
          ),
        );
      }),
    ).toContain('extension.vsixmanifest names no target, not win32-x64');
    for (const kind of ['universal', 'linux-x64'] as const) {
      expect(
        problems(kind, (f) => {
          f.files.set(`${E}bin/qualor`, Buffer.from('x'));
        }),
        kind,
      ).toContain('extension/bin/qualor: no VSIX carries bin/ (the CLI is cli/qualor.mjs)');
    }
  });

  it('refuses files outside extension/', () => {
    expect(
      problems('linux-x64', (f) => {
        f.files.set('engines/ruff', Buffer.from('x'));
      }),
    ).toContain('engines/ruff is outside extension/: VS Code does not install it');
  });

  it('refuses another extension or another version', () => {
    const manifest = (from: string, to: string) => (f: FakeFiles) => {
      f.files.set(
        'extension.vsixmanifest',
        Buffer.from((f.files.get('extension.vsixmanifest') ?? '').toString().replace(from, to)),
      );
    };
    expect(problems('universal', manifest('Id="qualor-vscode"', 'Id="qualor-dev"'))).toContain(
      'it is the extension qualor.qualor-dev, not qualor.qualor-vscode',
    );
    expect(problems('universal', manifest('Id="qualor-vscode"', 'Id="qualor"'))).toContain(
      'it is the extension qualor.qualor, not qualor.qualor-vscode',
    );
    expect(
      problems('universal', (f) =>
        editJson(f, `${E}package.json`, (p) => {
          p.name = 'qualor';
        }),
      ),
    ).toContain('extension/package.json is the extension qualor.qualor, not qualor.qualor-vscode');
    expect(problems('universal', manifest('Version="7.8.9"', 'Version="7.7.0"'))).toContain(
      'its version is 7.7.0, not 7.8.9',
    );
  });

  it('says so when it is not a zip', () => {
    expect(
      vscodeVsixProblems(Buffer.from('nope'), { kind: 'universal', version: v, pins }),
    ).toEqual(['not a zip file']);
  });

  it('refuses a VSIX whose uncompressed engines/ + rules/ size reaches MAX_VSIX_UNCOMPRESSED_BYTES', () => {
    const zip = Buffer.from(fakeVsix('linux-x64'));
    const eocd = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    const count = zip.readUInt16LE(eocd + 10);
    let at = zip.readUInt32LE(eocd + 16);
    for (let i = 0; i < count; i++) {
      const nameLen = zip.readUInt16LE(at + 28);
      const name = zip.toString('utf8', at + 46, at + 46 + nameLen);
      if (name === `${E}engines/ruff`) {
        zip.writeUInt32LE(MAX_VSIX_UNCOMPRESSED_BYTES, at + 24);
        break;
      }
      at += 46 + nameLen + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
    }
    const found = vscodeVsixProblems(zip, { kind: 'linux-x64', version: v, pins });
    expect(found.some((m) => m.includes('uncompressed'))).toBe(true);
  });
});

describe('sizeCheck', () => {
  it('passes 250 MiB exactly, fails one byte more, warns above 200 MiB', () => {
    expect(sizeCheck('a.vsix', VSIX_SIZE_LIMIT)).toEqual({
      problem: null,
      warning: 'a.vsix: 250.00 MiB, above 200 MiB of the 250 MiB limit',
    });
    expect(sizeCheck('a.vsix', VSIX_SIZE_LIMIT + 1).problem).toBe(
      'a.vsix: 250.00 MiB is over the 250 MiB limit (Open VSX refuses more than 256 MiB); move OpenGrep to a verified download (design §5.2 option 2) or shrink the bundle',
    );
    expect(sizeCheck('a.vsix', VSIX_SIZE_WARNING)).toEqual({ problem: null, warning: null });
  });
});

describe('readVscodeVsixes', () => {
  let dir = '';
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('reads the VSIX files of a dry run', () => {
    dir = mkdtempSync(path.join(tmpdir(), 'qualor-vscode-verify-'));
    const name = vscodeVsixName(v, 'universal');
    writeFileSync(path.join(dir, name), fakeVsix('universal'));
    expect(readVscodeVsixes(v, ['universal'], dir)).toMatchObject([
      { kind: 'universal', name, rules: null, signing: null },
    ]);
    expect(() => readVscodeVsixes(v, ['universal', 'win32-x64'], dir)).toThrow(
      `${path.join(dir, vscodeVsixName(v, 'win32-x64'))} is missing: run pnpm vscode:package --targets win32-x64 (after pnpm release:version)`,
    );
  });

  it('gives the rules pack and the signer of a platform VSIX, and names each problem', () => {
    dir = mkdtempSync(path.join(tmpdir(), 'qualor-vscode-verify-'));
    writeFileSync(path.join(dir, vscodeVsixName(v, 'win32-x64')), fakeVsix('win32-x64'));
    expect(readVscodeVsixes(v, ['win32-x64'], dir)).toMatchObject([
      { kind: 'win32-x64', rules: pin, signing: 'throwaway' },
    ]);
    writeFileSync(
      path.join(dir, vscodeVsixName(v, 'linux-x64')),
      fakeVsix('linux-x64', (f) => f.files.delete(`${E}readme.md`)),
    );
    expect(() => readVscodeVsixes(v, ['linux-x64'], dir)).toThrow(
      `${vscodeVsixName(v, 'linux-x64')}: no extension/readme.md in it`,
    );
  });
});
