import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { useTempDirs } from '../../test/tmp';
import {
  COSIGN_PUBLIC_KEY_PEM,
  parseSha256Sums,
  verifyCosignBundle,
  verifySha256File,
} from './cosign-verify';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const tempDir = useTempDirs();

function makeKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }) as string;
  return { publicPem, privateKey };
}

function makeV03Bundle(
  sumsBytes: Uint8Array,
  privateKey: ReturnType<typeof makeKeyPair>['privateKey'],
) {
  const digest = createHash('sha256').update(sumsBytes).digest('base64');
  const signature = sign('sha256', sumsBytes, privateKey).toString('base64');
  return JSON.stringify({
    mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
    verificationMaterial: { publicKey: { hint: '' } },
    messageSignature: {
      messageDigest: { algorithm: 'SHA2_256', digest },
      signature,
    },
  });
}

describe('COSIGN_PUBLIC_KEY_PEM', () => {
  it('matches the repository-root cosign.pub verbatim (drift guard)', () => {
    const repoPub = readFileSync(path.join(REPO_ROOT, 'cosign.pub'), 'utf8');
    expect(COSIGN_PUBLIC_KEY_PEM.trim()).toBe(repoPub.trim());
    const key = createPublicKey(COSIGN_PUBLIC_KEY_PEM);
    expect(key.asymmetricKeyType).toBe('ec');
  });
});

describe('verifyCosignBundle', () => {
  const sampleSums = Buffer.from(`${'a'.repeat(64)}  qualor-vscode-1.2.3-linux-x64.vsix\n`, 'utf8');

  it('verifies a Sigstore bundle v0.3 signed with ECDSA P-256', () => {
    const { publicPem, privateKey } = makeKeyPair();
    const bundle = makeV03Bundle(sampleSums, privateKey);
    expect(verifyCosignBundle(sampleSums, bundle, publicPem)).toEqual({ ok: true });
  });

  it('verifies a Sigstore bundle v0.2 without messageDigest', () => {
    const { publicPem, privateKey } = makeKeyPair();
    const signature = sign('sha256', sampleSums, privateKey).toString('base64');
    const bundle = JSON.stringify({
      mediaType: 'application/vnd.dev.sigstore.bundle.v0.2+json',
      messageSignature: { signature },
    });
    expect(verifyCosignBundle(sampleSums, bundle, publicPem)).toEqual({ ok: true });
  });

  it('verifies a legacy offline cosign bundle with base64Signature', () => {
    const { publicPem, privateKey } = makeKeyPair();
    const base64Signature = sign('sha256', sampleSums, privateKey).toString('base64');
    const bundle = JSON.stringify({ base64Signature });
    expect(verifyCosignBundle(sampleSums, bundle, publicPem)).toEqual({ ok: true });
  });

  it('rejects a bundle signed by a different key', () => {
    const signer = makeKeyPair();
    const verifier = makeKeyPair();
    const bundle = makeV03Bundle(sampleSums, signer.privateKey);
    const res = verifyCosignBundle(sampleSums, bundle, verifier.publicPem);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason.length).toBeGreaterThan(0);
  });

  it('rejects tampered sumsBytes even when messageDigest inside bundle is untouched', () => {
    const { publicPem, privateKey } = makeKeyPair();
    const bundle = makeV03Bundle(sampleSums, privateKey);
    const tampered = Buffer.from(`${'b'.repeat(64)}  qualor-vscode-1.2.3-linux-x64.vsix\n`, 'utf8');
    const res = verifyCosignBundle(tampered, bundle, publicPem);
    expect(res.ok).toBe(false);
  });

  it('rejects a mismatched messageDigest even if the signature matches sumsBytes', () => {
    const { publicPem, privateKey } = makeKeyPair();
    const signature = sign('sha256', sampleSums, privateKey).toString('base64');
    const wrongDigest = createHash('sha256').update('other').digest('base64');
    const bundle = JSON.stringify({
      mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
      messageSignature: {
        messageDigest: { algorithm: 'SHA2_256', digest: wrongDigest },
        signature,
      },
    });
    const res = verifyCosignBundle(sampleSums, bundle, publicPem);
    expect(res.ok).toBe(false);
  });

  it('rejects unsupported messageDigest algorithm', () => {
    const { publicPem, privateKey } = makeKeyPair();
    const signature = sign('sha256', sampleSums, privateKey).toString('base64');
    const digest = createHash('sha256').update(sampleSums).digest('base64');
    const bundle = JSON.stringify({
      mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
      messageSignature: {
        messageDigest: { algorithm: 'SHA2_512', digest },
        signature,
      },
    });
    const res = verifyCosignBundle(sampleSums, bundle, publicPem);
    expect(res.ok).toBe(false);
  });

  it('rejects invalid JSON, non-object JSON, missing signature, and malformed signature bytes', () => {
    const { publicPem, privateKey } = makeKeyPair();
    for (const bad of [
      '{not json',
      'null',
      '[]',
      '{}',
      JSON.stringify({ mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json' }),
      JSON.stringify({ messageSignature: { signature: '' } }),
      JSON.stringify({ messageSignature: { signature: 'not!valid!base64!' } }),
      JSON.stringify({
        messageSignature: { signature: Buffer.from('bad-der').toString('base64') },
      }),
    ]) {
      const res = verifyCosignBundle(sampleSums, bad, publicPem);
      expect(res.ok, bad).toBe(false);
    }

    // Do not fall back to base64Signature if messageSignature is present and invalid.
    const validSig = sign('sha256', sampleSums, privateKey).toString('base64');
    const confused = JSON.stringify({
      messageSignature: { signature: Buffer.from('bad').toString('base64') },
      base64Signature: validSig,
    });
    expect(verifyCosignBundle(sampleSums, confused, publicPem).ok).toBe(false);
  });

  it('rejects cleanly when the public key PEM is invalid', () => {
    const { privateKey } = makeKeyPair();
    const bundle = makeV03Bundle(sampleSums, privateKey);
    const res = verifyCosignBundle(sampleSums, bundle, 'not a pem');
    expect(res.ok).toBe(false);
  });
});

describe('parseSha256Sums', () => {
  it('parses standard two-space lines, normalizes hex to lowercase, and ignores blank lines', () => {
    const h1 = 'A'.repeat(64);
    const h2 = '0123456789abcdef'.repeat(4);
    const text = `\n${h1}  qualor-vscode-1.2.3-linux-x64.vsix\r\n\r\n${h2}  vscode/other.vsix\n\n`;
    const map = parseSha256Sums(text);
    expect(map.size).toBe(2);
    expect(map.get('qualor-vscode-1.2.3-linux-x64.vsix')).toBe('a'.repeat(64));
    expect(map.get('vscode/other.vsix')).toBe(h2);
  });

  it('rejects duplicate filenames', () => {
    const h = '0'.repeat(64);
    expect(() => parseSha256Sums(`${h}  a.vsix\n${h}  a.vsix\n`)).toThrow(/duplicate/i);
  });

  it.each([
    'not-hex  a.vsix\n',
    `${'a'.repeat(63)}  a.vsix\n`,
    `${'a'.repeat(65)}  a.vsix\n`,
    `${'a'.repeat(64)} a.vsix\n`,
    `${'a'.repeat(64)}   a.vsix\n`,
    `${'a'.repeat(64)}  \n`,
    `${'a'.repeat(64)}  ../escape.vsix\n`,
    `${'a'.repeat(64)}  /abs/path.vsix\n`,
    `${'a'.repeat(64)}  win\\path.vsix\n`,
  ])('rejects malformed line %j', (line) => {
    expect(() => parseSha256Sums(line)).toThrow();
  });
});

describe('verifySha256File', () => {
  it('verifies matching and mismatched file digests via streaming read', async () => {
    const dir = tempDir();
    const file = path.join(dir, 'payload.bin');
    const data = Buffer.alloc(256 * 1024 + 7, 0x42);
    writeFileSync(file, data);
    const digest = createHash('sha256').update(data).digest('hex');

    expect(await verifySha256File(file, digest)).toBe(true);
    expect(await verifySha256File(file, digest.toUpperCase())).toBe(true);
    expect(await verifySha256File(file, '0'.repeat(64))).toBe(false);
    expect(await verifySha256File(file, 'not-a-digest')).toBe(false);

    data[data.length - 1] = 0x43;
    writeFileSync(file, data);
    expect(await verifySha256File(file, digest)).toBe(false);
  });
});
