import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { installShText } from '../../cli/test/install-pins';
import { REPO_ROOT } from '../deploy/stack';
import { zipFiles } from '../vscode/archive';
import { fetchPinned } from '../vscode/fetch';
import { editorPins } from '../vscode/pins';
import { peSecurityDirectory, signPe, THROWAWAY_SUBJECT } from './authenticode';

const base = path.join(REPO_ROOT, '.tmp', 'authenticode-test');
mkdirSync(base, { recursive: true });
const dir = mkdtempSync(path.join(base, 'run-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe('Authenticode signing, for real', () => {
  it('signs a Windows program with a throwaway certificate, offline', async () => {
    // QUALOR_TEST_USER (for example 1000:1000) proves a non-root container user can sign.
    const user = process.env.QUALOR_TEST_USER;
    const cacheDir = path.join(base, 'cache');
    const ruff = editorPins(installShText(), 'win32-x64').ruff;
    const zip = await fetchPinned({
      url: ruff.url,
      sha256: ruff.sha256,
      pinName: ruff.pinName,
      cacheDir,
    });
    const program = zipFiles(zip).find((f) => f.name === ruff.member);
    if (!program) throw new Error(`${ruff.asset} has no ${ruff.member}`);
    const files = path.join(dir, 'files');
    const work = path.join(dir, 'work');
    mkdirSync(files, { recursive: true });
    mkdirSync(work, { recursive: true });
    const exe = path.join(files, 'ruff.exe');
    writeFileSync(exe, program.data);
    const before = peSecurityDirectory(readFileSync(exe));
    console.log(`certificate table before: ${JSON.stringify(before)}`);
    expect(before?.size).toBe(0);

    const record = await signPe({
      kind: 'throwaway',
      files: [exe],
      workDir: work,
      cacheDir,
      ...(user ? { user } : {}),
    });

    const bytes = readFileSync(exe);
    const after = peSecurityDirectory(bytes);
    console.log(`certificate table after: ${JSON.stringify(after)}`);
    expect(after?.size).toBeGreaterThan(0);
    expect(record.signer).toBe('throwaway');
    expect(record.subject).toBe(THROWAWAY_SUBJECT);
    expect(record.certificate?.startsWith('-----BEGIN CERTIFICATE-----')).toBe(true);
    expect(record.files).toEqual([
      { file: exe, sha256: createHash('sha256').update(bytes).digest('hex') },
    ]);
    expect(existsSync(path.join(work, 'throwaway.p12'))).toBe(false);
    expect(existsSync(path.join(work, 'throwaway.cer'))).toBe(false);
  });
});
