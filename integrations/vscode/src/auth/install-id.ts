import { randomBytes } from 'node:crypto';
import { CIMD_BASE, SECRET_KEYS } from '../constants';
import type { SecretStore } from './secret-store';

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';
const ID_LENGTH = 24;
const ID_PATTERN = /^[a-z0-9]{24}$/;
// 252 = 7 * 36: values below it map onto the alphabet with no modulo bias.
const LIMIT = 252;

/** The redirect URIs of the CIMD document served by qualor.dev (contracts C3), in its order. */
export const CIMD_REDIRECT_URIS: readonly string[] = [
  'vscode://qualor.qualor-vscode/auth',
  'vscode-insiders://qualor.qualor-vscode/auth',
  'cursor://qualor.qualor-vscode/auth',
  'windsurf://qualor.qualor-vscode/auth',
  'vscodium://qualor.qualor-vscode/auth',
];

export function createInstallId(): string {
  let id = '';
  while (id.length < ID_LENGTH) {
    for (const byte of randomBytes(ID_LENGTH * 2)) {
      if (byte >= LIMIT) continue;
      id += ALPHABET[byte % ALPHABET.length];
      if (id.length === ID_LENGTH) break;
    }
  }
  return id;
}

/**
 * The per-install id: the stored one when valid, otherwise a new one. After writing it re-reads,
 * so two hosts that race end with whatever was stored last.
 * Residual window: on a fresh install two windows may both read before either writes and each use
 * its own id once; the next call returns the stored one (a stray CIMD client id is harmless).
 * No locking.
 */
export async function installId(store: SecretStore): Promise<string> {
  const existing = await store.get(SECRET_KEYS.installId);
  if (existing !== undefined && ID_PATTERN.test(existing)) return existing;
  const created = createInstallId();
  await store.store(SECRET_KEYS.installId, created);
  const stored = await store.get(SECRET_KEYS.installId);
  return stored !== undefined && ID_PATTERN.test(stored) ? stored : created;
}

export function cimdClientId(id: string): string {
  return `${CIMD_BASE}${id}.json`;
}
