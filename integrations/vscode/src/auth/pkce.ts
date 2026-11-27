import { createHash, randomBytes } from 'node:crypto';

const b64url = (buf: Buffer): string => buf.toString('base64url');

/** RFC 7636 code verifier: 32 random bytes, base64url, 43 characters. */
export function createVerifier(): string {
  return b64url(randomBytes(32));
}

export function challengeS256(verifier: string): string {
  return b64url(createHash('sha256').update(verifier, 'ascii').digest());
}

/** OAuth `state`: 32 random bytes, base64url. */
export function createState(): string {
  return b64url(randomBytes(32));
}
