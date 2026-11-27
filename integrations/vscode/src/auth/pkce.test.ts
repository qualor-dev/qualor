import { describe, expect, it } from 'vitest';
import { challengeS256, createState, createVerifier } from './pkce';

describe('pkce', () => {
  it('derives the RFC 7636 appendix B challenge', () =>
    expect(challengeS256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    ));

  it('makes 43-character unreserved verifiers and url-safe states, new each time', () => {
    const verifiers = new Set<string>();
    const states = new Set<string>();
    for (let i = 0; i < 50; i += 1) {
      const verifier = createVerifier();
      const state = createState();
      expect(verifier).toMatch(/^[A-Za-z0-9\-._~]{43}$/);
      expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/);
      verifiers.add(verifier);
      states.add(state);
    }
    expect(verifiers.size).toBe(50);
    expect(states.size).toBe(50);
  });
});
