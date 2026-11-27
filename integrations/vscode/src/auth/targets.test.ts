import { describe, expect, it } from 'vitest';
import type { EffectiveServer } from '../settings/settings';
import { signInTarget, signOutTarget } from './targets';

const A = 'https://a.example.com';
const B = 'https://b.example.com';

const user = (url: string): EffectiveServer => ({
  url,
  source: 'user',
  needsConfirmation: false,
  problem: null,
});
const named = (url: string, confirmed = false): EffectiveServer => ({
  url,
  source: 'workspace',
  needsConfirmation: !confirmed,
  problem: null,
});
const none: EffectiveServer = { url: null, source: null, needsConfirmation: false, problem: null };
const invalid: EffectiveServer = {
  url: null,
  source: null,
  needsConfirmation: false,
  problem: 'qualor.serverUrl is not an http(s) address.',
};

describe('signInTarget', () => {
  it("takes the active folder's server, with its confirmation state", () => {
    expect(signInTarget(user(A), [user(A), named(B)])).toEqual({
      kind: 'server',
      server: { url: A, needsConfirmation: false },
    });
    expect(signInTarget(named(B), [user(A), named(B)])).toEqual({
      kind: 'server',
      server: { url: B, needsConfirmation: true },
    });
  });

  it('asks for the address when the active folder has no server', () => {
    expect(signInTarget(none, [none, user(A)])).toEqual({ kind: 'ask' });
  });

  it("shows the active folder's invalid address instead of asking", () => {
    expect(signInTarget(invalid, [invalid])).toEqual({
      kind: 'problem',
      message: 'qualor.serverUrl is not an http(s) address.',
    });
  });

  it("without an active folder, takes the folders' one server, or offers the several", () => {
    expect(signInTarget(undefined, [user(A), none, user(A)])).toEqual({
      kind: 'server',
      server: { url: A, needsConfirmation: false },
    });
    expect(signInTarget(undefined, [user(A), named(B), user(A)])).toEqual({
      kind: 'pick',
      servers: [
        { url: A, needsConfirmation: false },
        { url: B, needsConfirmation: true },
      ],
    });
  });

  it('without an active folder and no server anywhere, asks, or shows a problem first', () => {
    expect(signInTarget(undefined, [])).toEqual({ kind: 'ask' });
    expect(signInTarget(undefined, [none, none])).toEqual({ kind: 'ask' });
    expect(signInTarget(undefined, [none, invalid])).toEqual({
      kind: 'problem',
      message: 'qualor.serverUrl is not an http(s) address.',
    });
  });
});

describe('signOutTarget', () => {
  it("takes the active folder's server when it is signed in", () => {
    expect(signOutTarget(A, [B, A])).toEqual({ kind: 'server', url: A });
  });

  it('otherwise takes the one signed-in server, or offers the several', () => {
    expect(signOutTarget(null, [B])).toEqual({ kind: 'server', url: B });
    expect(signOutTarget(A, [B])).toEqual({ kind: 'server', url: B });
    expect(signOutTarget(null, [A, B])).toEqual({ kind: 'pick', urls: [A, B] });
  });

  it('has nothing to sign out of without a session', () => {
    expect(signOutTarget(A, [])).toEqual({ kind: 'none' });
  });
});
