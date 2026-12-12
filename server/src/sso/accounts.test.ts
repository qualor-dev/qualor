import { describe, expect, it } from 'vitest';
import { ssoUsernameFor, type SignInClaims } from './accounts';
import { OIDC_CONFIG, SAML_CONFIG, type ConnectionConfig } from './connection-config';

const EMAIL_NAME_ID = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

const oidcConfig = (overrides: Record<string, unknown> = {}): ConnectionConfig => ({
  protocol: 'oidc',
  config: OIDC_CONFIG.parse({
    issuer: 'https://idp.example/realms/acme',
    clientId: 'qualor',
    ...overrides,
  }),
});

const samlConfig = (overrides: Record<string, unknown> = {}): ConnectionConfig => ({
  protocol: 'saml',
  config: SAML_CONFIG.parse(overrides),
});

const baseClaims = (over: Partial<SignInClaims> = {}): SignInClaims => ({
  subject: 'sub-alice',
  username: 'alice',
  email: 'alice@acme.example',
  emailVerified: true,
  displayName: 'Alice A',
  groups: [],
  ...over,
});

describe('ssoUsernameFor', () => {
  describe('OIDC', () => {
    it('returns the username claim when distinct from email, even with unverified email', () => {
      const cfg = oidcConfig();
      expect(
        ssoUsernameFor(
          baseClaims({ username: 'alice.upn', email: 'alice@acme.example', emailVerified: false }),
          cfg,
        ),
      ).toBe('alice.upn');
    });

    it('falls back to email only when emailVerified is true', () => {
      const cfg = oidcConfig();
      expect(
        ssoUsernameFor(
          baseClaims({ username: null, email: 'alice@acme.example', emailVerified: true }),
          cfg,
        ),
      ).toBe('alice@acme.example');
      expect(
        ssoUsernameFor(
          baseClaims({ username: null, email: 'alice@acme.example', emailVerified: false }),
          cfg,
        ),
      ).toBeNull();
      expect(ssoUsernameFor(baseClaims({ username: null, email: null }), cfg)).toBeNull();
    });

    it('blocks an unverified email when username claim equals email claim', () => {
      const cfg = oidcConfig({ claims: { username: 'email', email: 'email' } });
      expect(
        ssoUsernameFor(
          baseClaims({
            username: 'alice@acme.example',
            email: 'alice@acme.example',
            emailVerified: false,
          }),
          cfg,
        ),
      ).toBeNull();
      expect(
        ssoUsernameFor(
          baseClaims({
            username: 'alice@acme.example',
            email: 'alice@acme.example',
            emailVerified: true,
          }),
          cfg,
        ),
      ).toBe('alice@acme.example');
    });
  });

  describe('SAML', () => {
    it('uses username attribute when configured separately from email', () => {
      const cfg = samlConfig({
        emailVerified: false,
        claims: { username: 'uid', email: 'mail' },
      });
      expect(
        ssoUsernameFor(
          baseClaims({ username: 'alice.saml', email: 'alice@acme.example', nameId: 'nid-1' }),
          cfg,
        ),
      ).toBe('alice.saml');
    });

    it('blocks username attribute when it equals email attribute and connection emailVerified is false', () => {
      const unverified = samlConfig({
        emailVerified: false,
        claims: { username: 'mail', email: 'mail' },
      });
      expect(
        ssoUsernameFor(
          baseClaims({
            username: 'alice@acme.example',
            email: 'alice@acme.example',
            emailVerified: true,
            nameId: null,
          }),
          unverified,
        ),
      ).toBeNull();

      const verified = samlConfig({
        emailVerified: true,
        claims: { username: 'mail', email: 'mail' },
      });
      expect(
        ssoUsernameFor(
          baseClaims({
            username: 'alice@acme.example',
            email: 'alice@acme.example',
            nameId: null,
          }),
          verified,
        ),
      ).toBe('alice@acme.example');
    });

    it('falls back to NameID, never email, and gates emailAddress NameID on connection emailVerified', () => {
      const persistent = samlConfig({ emailVerified: false });
      expect(
        ssoUsernameFor(
          baseClaims({ username: null, email: 'alice@acme.example', nameId: 'persistent-1' }),
          persistent,
        ),
      ).toBe('persistent-1');
      expect(
        ssoUsernameFor(
          baseClaims({ username: null, email: 'alice@acme.example', nameId: null }),
          samlConfig({ emailVerified: true }),
        ),
      ).toBeNull();

      const emailFormatUnverified = samlConfig({
        emailVerified: false,
        nameIdFormat: EMAIL_NAME_ID,
      });
      expect(
        ssoUsernameFor(
          baseClaims({ username: null, email: null, nameId: 'alice@acme.example' }),
          emailFormatUnverified,
        ),
      ).toBeNull();

      const emailFormatVerified = samlConfig({
        emailVerified: true,
        nameIdFormat: EMAIL_NAME_ID,
      });
      expect(
        ssoUsernameFor(
          baseClaims({ username: null, email: null, nameId: 'alice@acme.example' }),
          emailFormatVerified,
        ),
      ).toBe('alice@acme.example');
    });
  });

  describe('normalization and length bounds', () => {
    const cfg = oidcConfig();

    it('strips control characters and trims surrounding whitespace', () => {
      expect(
        ssoUsernameFor(baseClaims({ username: '  \u0000alice\u001f.\u007fupn\u009f \n ' }), cfg),
      ).toBe('alice.upn');
    });

    it('returns null when empty after stripping control characters and trimming', () => {
      expect(ssoUsernameFor(baseClaims({ username: '   ' }), cfg)).toBeNull();
      expect(ssoUsernameFor(baseClaims({ username: '\u0000\n\u007f\u009f' }), cfg)).toBeNull();
      expect(ssoUsernameFor(baseClaims({ username: '' }), cfg)).toBeNull();
    });

    it('accepts up to 255 code points and returns null above 255 without truncating', () => {
      const exact = 'a'.repeat(255);
      expect(ssoUsernameFor(baseClaims({ username: `  ${exact}  ` }), cfg)).toBe(exact);
      expect(ssoUsernameFor(baseClaims({ username: 'a'.repeat(256) }), cfg)).toBeNull();

      const exactEmoji = '😀'.repeat(255);
      expect(ssoUsernameFor(baseClaims({ username: exactEmoji }), cfg)).toBe(exactEmoji);
      expect(ssoUsernameFor(baseClaims({ username: '😀'.repeat(256) }), cfg)).toBeNull();
    });
  });
});
