import { createHash, createPublicKey, timingSafeEqual, verify } from 'node:crypto';
import { createReadStream } from 'node:fs';

/**
 * Qualor release signing public key (matches repository-root `cosign.pub`; guarded by unit test).
 */
export const COSIGN_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOl40MVM/K8g4RJdrtAPsaG86A3WD
SfgSWnvVqaMnx4UfIakdck+RR4YWTKMdcIa4uknOxkajxhWOGdLH0yeXLw==
-----END PUBLIC KEY-----
`;

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const HEX64_PATTERN = /^[0-9a-fA-F]{64}$/;

export type CosignVerifyResult = { ok: true } | { ok: false; reason: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function decodeStrictBase64(value: unknown): Buffer | null {
  if (typeof value !== 'string' || value.length === 0 || !BASE64_PATTERN.test(value)) return null;
  if (value.length % 4 === 1) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length > 0 ? decoded : null;
}

function verifyMessageDigest(
  messageDigest: unknown,
  sumsBytes: Uint8Array,
): { ok: true } | { ok: false; reason: string } {
  if (!isPlainObject(messageDigest)) {
    return { ok: false, reason: 'cosign bundle messageDigest must be an object' };
  }
  const algorithm = messageDigest['algorithm'];
  if (algorithm !== undefined && algorithm !== 'SHA2_256') {
    return {
      ok: false,
      reason: `unsupported cosign messageDigest algorithm: ${String(algorithm)}`,
    };
  }
  const digestBytes = decodeStrictBase64(messageDigest['digest']);
  if (digestBytes === null) {
    return { ok: false, reason: 'cosign bundle messageDigest.digest is missing or invalid' };
  }
  const actual = createHash('sha256').update(sumsBytes).digest();
  if (digestBytes.length !== actual.length || !timingSafeEqual(digestBytes, actual)) {
    return { ok: false, reason: 'SHA256SUMS digest does not match cosign bundle messageDigest' };
  }
  return { ok: true };
}

function extractBundleSignature(
  parsed: Record<string, unknown>,
  sumsBytes: Uint8Array,
): { ok: true; signature: Buffer } | { ok: false; reason: string } {
  const mediaType = parsed['mediaType'];
  if (
    mediaType !== undefined &&
    (typeof mediaType !== 'string' || !mediaType.startsWith('application/vnd.dev.sigstore.bundle'))
  ) {
    return { ok: false, reason: `unsupported cosign bundle mediaType: ${String(mediaType)}` };
  }

  const ms = parsed['messageSignature'];
  if (ms !== undefined) {
    if (!isPlainObject(ms)) {
      return { ok: false, reason: 'cosign bundle messageSignature must be an object' };
    }
    if (ms['messageDigest'] !== undefined) {
      const digestCheck = verifyMessageDigest(ms['messageDigest'], sumsBytes);
      if (!digestCheck.ok) return digestCheck;
    }
    const signature = decodeStrictBase64(ms['signature']);
    if (signature === null) {
      return {
        ok: false,
        reason: 'cosign bundle messageSignature.signature is missing or invalid',
      };
    }
    return { ok: true, signature };
  }

  const legacy = parsed['base64Signature'];
  if (legacy !== undefined) {
    const signature = decodeStrictBase64(legacy);
    if (signature === null) {
      return { ok: false, reason: 'cosign bundle base64Signature is invalid' };
    }
    return { ok: true, signature };
  }

  return { ok: false, reason: 'cosign bundle has no messageSignature or base64Signature' };
}

/**
 * Verifies a Cosign / Sigstore bundle (v0.2/v0.3 `messageSignature` or legacy `base64Signature`)
 * over `sumsBytes` against `publicKeyPem` using ECDSA/SHA-256. Never trusts keys embedded in the
 * bundle itself.
 */
export function verifyCosignBundle(
  sumsBytes: Uint8Array,
  bundleText: string,
  publicKeyPem: string = COSIGN_PUBLIC_KEY_PEM,
): CosignVerifyResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bundleText) as unknown;
  } catch {
    return { ok: false, reason: 'cosign bundle is not valid JSON' };
  }
  if (!isPlainObject(parsed)) {
    return { ok: false, reason: 'cosign bundle must be a JSON object' };
  }

  const extracted = extractBundleSignature(parsed, sumsBytes);
  if (!extracted.ok) return extracted;

  try {
    const key = createPublicKey(publicKeyPem);
    const ok = verify('sha256', sumsBytes, key, extracted.signature);
    return ok ? { ok: true } : { ok: false, reason: 'cosign signature verification failed' };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : 'cosign signature verification failed',
    };
  }
}

/**
 * Parses a `SHA256SUMS` file (`<64hex>  <filename>`) into a map from filename to lowercase
 * 64-character SHA-256 hex digest. Ignores blank lines and rejects malformed, path-escaping, or
 * duplicate entries.
 */
export function parseSha256Sums(text: string): Map<string, string> {
  const entries = new Map<string, string>();
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (line.trim() === '') continue;
    if (line.length < 67 || line.slice(64, 66) !== '  ') {
      throw new Error(`SHA256SUMS line ${i + 1} is not "<sha256>  <filename>"`);
    }
    const hex = line.slice(0, 64);
    const file = line.slice(66);
    if (!HEX64_PATTERN.test(hex) || file.length === 0 || file.trim() !== file) {
      throw new Error(`SHA256SUMS line ${i + 1} is not "<sha256>  <filename>"`);
    }
    if (file.startsWith('/') || file.includes('\\') || file.split('/').includes('..')) {
      throw new Error(`SHA256SUMS line ${i + 1}: ${file} escapes the release directory`);
    }
    if (entries.has(file)) {
      throw new Error(`SHA256SUMS line ${i + 1}: duplicate entry for ${file}`);
    }
    entries.set(file, hex.toLowerCase());
  }
  return entries;
}

/** Computes the streaming SHA-256 of `filePath` and compares it in constant time. */
export async function verifySha256File(filePath: string, expectedSha256: string): Promise<boolean> {
  if (!HEX64_PATTERN.test(expectedSha256)) return false;
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(filePath)) {
    hash.update(chunk as Buffer);
  }
  const actual = hash.digest();
  const expected = Buffer.from(expectedSha256, 'hex');
  return timingSafeEqual(actual, expected);
}
