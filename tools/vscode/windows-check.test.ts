import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { ARTIFACT_SIGNING, THROWAWAY_SUBJECT } from '../release/authenticode';
import { OPENGREP_WINDOWS_DLLS } from './pins';
import { FAKE_VERSION, fakeVsix } from './test-vsix';
import type { EnginesManifest } from './verify';
import {
  parseSignatureJson,
  signatureProblems,
  VERSION_ARGS,
  windowsCheck,
  windowsPowerShellModulePath,
  windowsPrograms,
} from './windows-check';

const release = { subject: ARTIFACT_SIGNING.subject, timestamp: true };
const valid = { status: 'Valid', subject: ARTIFACT_SIGNING.subject, timestamper: 'CN=TSA' };

function withTemp<T>(body: (dir: string) => T): T {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'windows-check-'));
  try {
    return body(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('windows-check', () => {
  it("gives Windows PowerShell its own module path, never pwsh 7's (the Cert: drive)", () => {
    const expected =
      'C:\\Program Files\\WindowsPowerShell\\Modules;C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\Modules';
    expect(
      windowsPowerShellModulePath({
        ProgramFiles: 'C:\\Program Files',
        SystemRoot: 'C:\\Windows',
        PSModulePath: 'C:\\Program Files\\PowerShell\\7\\Modules',
      }),
    ).toBe(expected);
    expect(windowsPowerShellModulePath({})).toBe(expected);
  });

  it('checks each Windows program by its version command', () => {
    withTemp((into) => {
      let manifest: EnginesManifest | undefined;
      const vsix = fakeVsix('win32-x64', (f) => {
        manifest = JSON.parse(
          (f.files.get('extension/engines/manifest.json') ?? Buffer.alloc(0)).toString('utf8'),
        ) as EnginesManifest;
      });
      const cliFile = `qualor-${FAKE_VERSION.text}-windows-x64.exe`;
      const programs = windowsPrograms({ win32Vsix: vsix, cliFile, version: FAKE_VERSION, into });
      expect(programs.map((p) => path.basename(p.file))).toEqual([
        'opengrep.exe',
        'gitleaks.exe',
        'ruff.exe',
        'ast-grep.exe',
        'staticcheck.exe',
        cliFile,
      ]);
      expect(programs.slice(0, 5).map((p) => p.args)).toEqual([
        ['--version'],
        ['version'],
        ['--version'],
        ['--version'],
        ['-version'],
      ]);
      expect(programs.slice(0, 5).map((p) => p.args)).toEqual(
        programs.slice(0, 5).map((p) => VERSION_ARGS[path.basename(p.file)]),
      );
      expect(programs.slice(0, 5).map((p) => p.expect)).toEqual([
        manifest?.opengrep.version,
        manifest?.gitleaks.version,
        manifest?.ruff.version,
        manifest?.astGrep.version,
        manifest?.staticcheck.version,
      ]);
      expect(programs[0]?.companions?.map((c) => path.basename(c))).toEqual([
        ...OPENGREP_WINDOWS_DLLS,
      ]);
      expect(programs[5]).toMatchObject({
        file: cliFile,
        args: ['version'],
        expect: `qualor ${FAKE_VERSION.text} `,
      });
    });
  });

  it("parses Get-AuthenticodeSignature's JSON", () => {
    const json =
      '{"Status":"Valid","Subject":"CN=Gurfing Oy, O=Gurfing Oy, L=Espoo, S=Uusimaa, C=FI","TimeStamper":"CN=Microsoft Public RSA Time Stamping Authority"}';
    expect(parseSignatureJson(json)).toEqual({
      status: 'Valid',
      subject: 'CN=Gurfing Oy, O=Gurfing Oy, L=Espoo, S=Uusimaa, C=FI',
      timestamper: 'CN=Microsoft Public RSA Time Stamping Authority',
    });
    expect(
      parseSignatureJson('{"Status":"Valid","Subject":"CN=A","TimeStamper":null}').timestamper,
    ).toBeNull();
  });

  it('fails a signature that is not Valid, of another subject, or without a timestamp', () => {
    expect(signatureProblems('ruff.exe', { ...valid, status: 'NotSigned' }, release)).toEqual([
      'ruff.exe: Authenticode status NotSigned, not Valid',
    ]);
    expect(signatureProblems('ruff.exe', { ...valid, subject: 'CN=Other' }, release)).toEqual([
      `ruff.exe is signed by CN=Other, not ${ARTIFACT_SIGNING.subject}`,
    ]);
    expect(signatureProblems('ruff.exe', { ...valid, timestamper: null }, release)).toEqual([
      'ruff.exe has no RFC 3161 timestamp',
    ]);
    expect(
      signatureProblems(
        'ruff.exe',
        { status: 'Valid', subject: THROWAWAY_SUBJECT, timestamper: null },
        { subject: THROWAWAY_SUBJECT, timestamp: false },
      ),
    ).toEqual([]);
  });

  it('runs only on Windows', async () => {
    await expect(
      windowsCheck({
        vsixDir: null,
        cliDir: null,
        version: FAKE_VERSION,
        throwawayCert: null,
        platform: 'linux',
      }),
    ).rejects.toThrow('pnpm vscode:windows-check runs on Windows only');
  });
});
