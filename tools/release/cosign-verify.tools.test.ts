import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { verifyCosignBundle } from '../../cli/src/check/cosign-verify';
import { REPO_ROOT } from '../deploy/stack';
import { sha256sums, SUMS, SUMS_BUNDLE } from './checksums';
import { signBlobArgs } from './cosign';
import { generateKeys, removeKeys, type Keys } from './keys';
import { runTool, toWork } from './toolbox';

const dir = path.join(REPO_ROOT, '.tmp', 'release-test', randomBytes(4).toString('hex'));
const rel = path.join(dir, 'release');
const asset = path.join(rel, 'vscode', 'qualor-vscode-1.2.3-linux-x64.vsix');
let keys: Keys | undefined;
let other: Keys | undefined;

beforeAll(async () => {
  mkdirSync(path.dirname(asset), { recursive: true });
  writeFileSync(asset, 'synthetic-vsix');
  keys = generateKeys(path.join(dir, 'keys'));
  other = generateKeys(path.join(dir, 'other'));
  writeFileSync(path.join(rel, SUMS), await sha256sums(rel));
  const args = signBlobArgs(
    keys.key,
    toWork(path.join(rel, SUMS)),
    toWork(path.join(rel, SUMS_BUNDLE)),
    { offline: true },
  );
  const r = runTool('cosign', args, { env: { COSIGN_PASSWORD: keys.password } });
  expect(r.code, r.stderr).toBe(0);
});

afterAll(() => {
  if (keys) removeKeys(keys);
  if (other) removeKeys(other);
  rmSync(dir, { recursive: true, force: true });
  expect(existsSync(dir)).toBe(false);
});

describe('verifyCosignBundle against real toolbox cosign', () => {
  it('verifies a SHA256SUMS.bundle created by cosign sign-blob', () => {
    const sumsBytes = readFileSync(path.join(rel, SUMS));
    const bundleText = readFileSync(path.join(rel, SUMS_BUNDLE), 'utf8');
    const pubPem = readFileSync(path.join(keys!.hostDir, 'cosign.pub'), 'utf8');

    expect(verifyCosignBundle(sumsBytes, bundleText, pubPem)).toEqual({ ok: true });
  });

  it('rejects a real cosign bundle when verified against another public key or tampered sums', () => {
    const sumsBytes = readFileSync(path.join(rel, SUMS));
    const bundleText = readFileSync(path.join(rel, SUMS_BUNDLE), 'utf8');
    const pubPem = readFileSync(path.join(keys!.hostDir, 'cosign.pub'), 'utf8');
    const wrongPubPem = readFileSync(path.join(other!.hostDir, 'cosign.pub'), 'utf8');

    expect(verifyCosignBundle(sumsBytes, bundleText, wrongPubPem).ok).toBe(false);
    const tampered = Buffer.from(`${sumsBytes.toString('utf8')}extra\n`, 'utf8');
    expect(verifyCosignBundle(tampered, bundleText, pubPem).ok).toBe(false);
  });
});
