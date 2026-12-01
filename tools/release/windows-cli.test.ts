import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { REPO_ROOT } from '../deploy/stack';
import { FAKE_VERSION, peHeader } from '../vscode/test-vsix';
import { THROWAWAY_SUBJECT, type SigningRecord } from './authenticode';
import {
  buildWindowsCli,
  readWindowsCli,
  SIGNING_RECORD,
  WINDOWS_CLI_OUT,
  windowsCliArguments,
} from './windows-cli';

/** Not the release's version: version.test.ts finds the current one in every tracked file. */
const v = FAKE_VERSION;
const NAME = `qualor-${v.text}-windows-x64.exe`;

let from = '';
afterEach(() => rmSync(from, { recursive: true, force: true }));

/** What `pnpm release:windows-cli` leaves: the program in cli/ and its signing record beside it. */
function written(o: { signed?: boolean; recorded?: string } = {}): { file: string; data: Buffer } {
  mkdirSync(path.join(REPO_ROOT, '.tmp'), { recursive: true });
  from = mkdtempSync(path.join(REPO_ROOT, '.tmp', 'windows-cli-test-'));
  const data = Buffer.concat([peHeader(o.signed ?? true), Buffer.from('the qualor program')]);
  const file = path.join(from, 'cli', NAME);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, data);
  const record: SigningRecord = {
    signer: 'throwaway',
    subject: THROWAWAY_SUBJECT,
    files: [
      {
        file: `cli/${NAME}`,
        sha256: o.recorded ?? createHash('sha256').update(data).digest('hex'),
      },
    ],
    certificate: '-----BEGIN CERTIFICATE-----\nnot a real certificate\n-----END CERTIFICATE-----\n',
  };
  writeFileSync(path.join(from, SIGNING_RECORD), `${JSON.stringify(record, null, 2)}\n`);
  return { file, data };
}

describe('the standalone Windows CLI, built and signed before the dry run (D9)', () => {
  it('lives in .tmp/windows-cli, its signing record beside cli/', () => {
    expect(WINDOWS_CLI_OUT).toBe(path.join(REPO_ROOT, '.tmp', 'windows-cli'));
    expect(SIGNING_RECORD).toBe('signing.json');
  });

  it('reads the signed Windows CLI', () => {
    const { data } = written();
    const cli = readWindowsCli(v, from);
    expect(cli.name).toBe(NAME);
    expect(cli.data.equals(data)).toBe(true);
    expect(cli.signer).toBe('throwaway');
  });

  it('names the command when the program is missing', () => {
    written();
    rmSync(path.join(from, 'cli', NAME));
    expect(() => readWindowsCli(v, from)).toThrow(
      `${path.join(from, 'cli', NAME)} is missing: run pnpm release:windows-cli (after pnpm release:version)`,
    );
  });

  it('refuses a program with an empty certificate table', () => {
    const { file } = written({ signed: false });
    expect(() => readWindowsCli(v, from)).toThrow(
      `${file} is not signed: run pnpm release:windows-cli`,
    );
  });

  it('refuses a program that is not the one its signing record names', () => {
    const { file } = written({ recorded: 'f'.repeat(64) });
    expect(() => readWindowsCli(v, from)).toThrow(
      `${file} does not match ${path.join(from, SIGNING_RECORD)}`,
    );
  });

  it('refuses a program without a signing record, and one that is no Windows x64 program', () => {
    const { file } = written();
    rmSync(path.join(from, SIGNING_RECORD));
    expect(() => readWindowsCli(v, from)).toThrow(
      `${path.join(from, SIGNING_RECORD)} is missing: run pnpm release:windows-cli`,
    );
    writeFileSync(file, Buffer.from('#!/bin/sh\n'.padEnd(512, ' ')));
    expect(() => readWindowsCli(v, from)).toThrow(`${file} is not a Windows x64 program`);
  });
});

describe('pnpm release:windows-cli [--sign artifact-signing|throwaway]', () => {
  it('signs with the throwaway certificate unless told otherwise', () => {
    expect(windowsCliArguments([], 'linux')).toEqual({ signer: 'throwaway' });
    expect(windowsCliArguments(['--', '--sign', 'throwaway'], 'win32')).toEqual({
      signer: 'throwaway',
    });
    expect(windowsCliArguments(['--sign', 'artifact-signing'], 'linux')).toEqual({
      signer: 'artifact-signing',
    });
  });

  it('refuses Artifact Signing on Windows (PF18), and any other argument', () => {
    expect(() => windowsCliArguments(['--sign', 'artifact-signing'], 'win32')).toThrow(
      /--sign artifact-signing runs where release\.yml runs it/,
    );
    expect(() => windowsCliArguments(['--sign', 'signtool'], 'linux')).toThrow(
      /--sign takes artifact-signing or throwaway, not signtool/,
    );
    expect(() => windowsCliArguments(['--out', 'x'], 'linux')).toThrow(
      /usage: pnpm release:windows-cli/,
    );
  });

  it('refuses an output or work folder outside .tmp/ before it builds anything', async () => {
    const outside = path.join(tmpdir(), 'qualor-windows-cli');
    await expect(buildWindowsCli(v, { signer: 'throwaway', out: outside })).rejects.toThrow(
      /is not under .*\.tmp/,
    );
    await expect(
      buildWindowsCli(v, { signer: 'throwaway', workDir: path.join(REPO_ROOT, '.tmp') }),
    ).rejects.toThrow(/is not under .*\.tmp/);
  });

  it('refuses the signer, then builds, signs and writes the record, in that order', () => {
    const source = readFileSync('tools/release/windows-cli.ts', 'utf8');
    const body = source.slice(source.indexOf('export async function buildWindowsCli('));
    const at = (s: string): number => body.indexOf(s);
    expect(at('assertSignerRunsHere(o.signer)')).toBeGreaterThan(-1);
    expect(at('assertSignerRunsHere(o.signer)')).toBeLessThan(at('buildCliRelease('));
    expect(at('buildCliRelease(')).toBeLessThan(at('signPe('));
    expect(at('signPe(')).toBeLessThan(at('writeFileSync(recordFile'));
  });

  it('never runs the program on the build host (ruling R-cli)', () => {
    // release.yml builds it on Linux; check-windows runs the signed one; Smart App Control blocks
    // an unsigned or throwaway-signed fresh build on a developer's Windows machine.
    const source = readFileSync('tools/release/windows-cli.ts', 'utf8');
    const body = source.slice(source.indexOf('export async function buildWindowsCli('));
    expect(body).toContain("buildCliRelease(v, out, ['windows-x64'], { runVersion: false })");
  });
});
