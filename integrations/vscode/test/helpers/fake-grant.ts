import type { TokenResult, TokenSet } from '../../src/auth/token-endpoint';

export const REFRESH_REUSE_GRACE_MS = 30_000;
const LIFETIME_MS = 3_600_000;

export class FakeClock {
  private t: number;
  constructor(start = 1_800_000_000_000) {
    this.t = start;
  }
  now = (): number => this.t;
  set(t: number): void {
    this.t = t;
  }
  advance(ms: number): void {
    this.t += ms;
  }
}

/** The server side of C1: refresh-token rotation with a 30 s grace for a token replaced just now. */
export class FakeGrant {
  revoked = false;
  requests = 0;
  private counter = 0;
  private readonly refreshTokens = new Map<string, { usedAt: number | null; clientId: string }>();
  private readonly accessTokens = new Map<string, number>();

  constructor(
    private readonly clock: { now(): number },
    private readonly clientId = 'cid',
  ) {}

  private mint(prefix: string): string {
    this.counter += 1;
    return `${prefix}${String(this.counter).padStart(32, '0')}`;
  }

  issue(): TokenSet {
    const accessToken = this.mint('qlr_oat_');
    const refreshToken = this.mint('qlr_ort_');
    const expiresAt = this.clock.now() + LIFETIME_MS;
    this.accessTokens.set(accessToken, expiresAt);
    this.refreshTokens.set(refreshToken, { usedAt: null, clientId: this.clientId });
    return { accessToken, refreshToken, expiresAt, scopes: ['api:read', 'api:write'] };
  }

  refresh(refreshToken: string, clientId: string, now: number): TokenResult {
    this.requests += 1;
    const invalid = (): TokenResult => ({
      ok: false,
      error: 'invalid_grant',
      message: 'The sign-in is no longer valid.',
    });
    if (this.revoked) return invalid();
    const entry = this.refreshTokens.get(refreshToken);
    if (!entry) return invalid();
    if (entry.usedAt === null) {
      entry.usedAt = now;
    } else if (!(now - entry.usedAt <= REFRESH_REUSE_GRACE_MS && entry.clientId === clientId)) {
      this.revoked = true;
      return invalid();
    }
    // The earlier pairs stay live.
    return { ok: true, tokens: this.issue() };
  }

  accessValid(token: string, now: number): boolean {
    const expiresAt = this.accessTokens.get(token);
    return !this.revoked && expiresAt !== undefined && expiresAt > now;
  }
}
