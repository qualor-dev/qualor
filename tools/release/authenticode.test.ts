import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '../deploy/stack';
import {
  assertSignerRunsHere,
  jreImage,
  JSIGN_SHA256,
  JSIGN_VERSION,
  jsignArgs,
  jsignUrl,
  peSecurityDirectory,
  signerContainer,
  signerKindArgument,
  signPe,
} from './authenticode';

/** A PE header: `magic` 0x20b (PE32+, data directories at 112) or 0x10b (PE32, at 96). */
function pe(magic: number, directory: { offset: number; size: number }): Uint8Array {
  const b = Buffer.alloc(0x400);
  b.write('MZ', 0, 'latin1');
  b.writeUInt32LE(0x80, 0x3c);
  b.write('PE\0\0', 0x80, 'latin1');
  const optional = 0x80 + 4 + 20;
  b.writeUInt16LE(magic, optional);
  const at = optional + (magic === 0x20b ? 112 : 96) + 4 * 8;
  b.writeUInt32LE(directory.offset, at);
  b.writeUInt32LE(directory.size, at + 4);
  return b;
}

describe('Authenticode signing', () => {
  it('pins jsign by version and SHA-256', () => {
    expect(JSIGN_SHA256).toMatch(/^[0-9a-f]{64}$/);
    expect(jsignUrl(JSIGN_VERSION)).toBe(
      `https://github.com/ebourg/jsign/releases/download/${JSIGN_VERSION}/jsign-${JSIGN_VERSION}.jar`,
    );
  });

  it('signs a release with Artifact Signing, a token from the environment and an RFC 3161 timestamp', () => {
    expect(jsignArgs('artifact-signing', ['/sign/a.exe'])).toEqual([
      '--storetype',
      'TRUSTEDSIGNING',
      '--keystore',
      'eus.codesigning.azure.net',
      '--storepass',
      'env:QUALOR_ARTIFACT_SIGNING_TOKEN',
      '--alias',
      'Qualor/qualor',
      '--alg',
      'SHA-256',
      '--tsaurl',
      'http://timestamp.acs.microsoft.com',
      '--tsmode',
      'RFC3161',
      '/sign/a.exe',
    ]);
  });

  it('signs a dry run with the throwaway keystore and no timestamp', () => {
    expect(jsignArgs('throwaway', ['/sign/a.exe'])).toEqual([
      '--storetype',
      'PKCS12',
      '--keystore',
      '/work/throwaway.p12',
      '--storepass',
      'env:QUALOR_THROWAWAY_PASSWORD',
      '--alias',
      'throwaway',
      '--alg',
      'SHA-256',
      '/sign/a.exe',
    ]);
  });

  it('reads --sign', () => {
    expect(signerKindArgument([])).toBe('throwaway');
    expect(signerKindArgument(['--sign', 'artifact-signing'])).toBe('artifact-signing');
    expect(() => signerKindArgument(['--sign', 'x'])).toThrow(
      '--sign takes artifact-signing or throwaway, not x',
    );
  });

  it("runs jsign in the scanner's own Temurin JRE", () => {
    const dockerfile = readFileSync(path.join(REPO_ROOT, 'deploy/scanner/Dockerfile'), 'utf8');
    expect(jreImage(dockerfile)).toMatch(/^eclipse-temurin:[\w.]+-jre-\w+@sha256:[0-9a-f]{64}$/);
    expect(() => jreImage('FROM node:22 AS tools\n')).toThrow(
      'deploy/scanner/Dockerfile has no jre stage',
    );
  });

  it("reads a PE file's certificate table", () => {
    expect(peSecurityDirectory(pe(0x20b, { offset: 0x1000, size: 0x200 }))).toEqual({
      offset: 0x1000,
      size: 0x200,
    });
    expect(peSecurityDirectory(pe(0x20b, { offset: 0, size: 0 }))).toEqual({ offset: 0, size: 0 });
    expect(peSecurityDirectory(pe(0x10b, { offset: 0x2000, size: 0x300 }))).toEqual({
      offset: 0x2000,
      size: 0x300,
    });
    expect(peSecurityDirectory(Buffer.from('\x7fELF\x02\x01\x01\0'.padEnd(256, '\0')))).toBeNull();
  });

  const refusal =
    '--sign artifact-signing runs where release.yml runs it (Linux, after azure/login); on Windows, sign by hand with signtool';

  it('refuses Artifact Signing on Windows', async () => {
    await expect(
      signPe({
        kind: 'artifact-signing',
        files: [],
        workDir: 'unused',
        cacheDir: 'unused',
        platform: 'win32',
      }),
    ).rejects.toThrow(refusal);
    expect(() => assertSignerRunsHere('artifact-signing', 'win32')).toThrow(refusal);
    expect(() => assertSignerRunsHere('artifact-signing', 'linux')).not.toThrow();
    expect(() => assertSignerRunsHere('throwaway', 'win32')).not.toThrow();
  });

  describe('the signing container', () => {
    const opts = {
      image: 'eclipse-temurin:21-jre',
      workDir: '/w',
      jarDir: '/j',
      signDir: '/s',
      user: '1000:1000',
      files: ['/sign/a.exe'],
      secret: 's3cret-value-123',
    };
    const names = (args: string[]): string[] =>
      args.flatMap((a, i) => (args[i - 1] === '-e' ? [a] : []));
    const jsign = (kind: 'artifact-signing' | 'throwaway'): string =>
      ['java', '-jar', `/jsign/jsign-${JSIGN_VERSION}.jar`, ...jsignArgs(kind, opts.files)].join(
        ' ',
      );

    it('passes the Artifact Signing token by name and the value only in the environment', () => {
      const { args, env } = signerContainer('artifact-signing', opts);
      expect(args.join(' ')).not.toContain(opts.secret);
      expect(names(args)).toEqual(['HOME=/tmp', 'QUALOR_ARTIFACT_SIGNING_TOKEN']);
      expect(env).toEqual({ QUALOR_ARTIFACT_SIGNING_TOKEN: opts.secret, MSYS_NO_PATHCONV: '1' });
      expect(args).not.toContain('--network');
      expect(args.at(-1)).toBe(jsign('artifact-signing'));
      expect(args).toEqual(expect.arrayContaining(['--user', '1000:1000', '/w:/work']));
    });

    it('keeps the throwaway password out of the arguments and gives only it no network', () => {
      const { args, env } = signerContainer('throwaway', opts);
      expect(args.join(' ')).not.toContain(opts.secret);
      expect(names(args)).toEqual(['HOME=/tmp', 'QUALOR_THROWAWAY_PASSWORD']);
      expect(env).toEqual({ QUALOR_THROWAWAY_PASSWORD: opts.secret, MSYS_NO_PATHCONV: '1' });
      const i = args.indexOf('--network');
      expect(args.slice(i, i + 2)).toEqual(['--network', 'none']);
      expect(args.at(-1)).toContain(jsign('throwaway'));
    });

    it('omits --user without one', () => {
      expect(signerContainer('throwaway', { ...opts, user: null }).args).not.toContain('--user');
    });
  });
});
