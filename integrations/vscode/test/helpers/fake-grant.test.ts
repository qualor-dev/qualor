import { describe, expect, it } from 'vitest';
import { FakeClock, FakeGrant } from './fake-grant';

describe('FakeGrant', () => {
  it('keeps both pairs live when a token is reused at +30 s by the same client', () => {
    const clock = new FakeClock();
    const grant = new FakeGrant(clock, 'cid');
    const p0 = grant.issue();
    const a = grant.refresh(p0.refreshToken, 'cid', clock.now());
    clock.advance(30_000);
    const b = grant.refresh(p0.refreshToken, 'cid', clock.now());
    expect(a.ok && b.ok).toBe(true);
    if (!a.ok || !b.ok) return;
    expect(grant.revoked).toBe(false);
    expect(grant.accessValid(a.tokens.accessToken, clock.now())).toBe(true);
    expect(grant.accessValid(b.tokens.accessToken, clock.now())).toBe(true);
    expect(grant.accessValid(p0.accessToken, clock.now())).toBe(true);
  });

  it('revokes the grant when a token is reused at +31 s', () => {
    const clock = new FakeClock();
    const grant = new FakeGrant(clock, 'cid');
    const p0 = grant.issue();
    const a = grant.refresh(p0.refreshToken, 'cid', clock.now());
    clock.advance(31_000);
    const b = grant.refresh(p0.refreshToken, 'cid', clock.now());
    expect(b).toMatchObject({ ok: false, error: 'invalid_grant' });
    expect(grant.revoked).toBe(true);
    if (a.ok) expect(grant.accessValid(a.tokens.accessToken, clock.now())).toBe(false);
  });

  it('revokes the grant when another client reuses a token inside the grace', () => {
    const clock = new FakeClock();
    const grant = new FakeGrant(clock, 'cid');
    const p0 = grant.issue();
    grant.refresh(p0.refreshToken, 'cid', clock.now());
    const b = grant.refresh(p0.refreshToken, 'someone-else', clock.now());
    expect(b).toMatchObject({ ok: false, error: 'invalid_grant' });
    expect(grant.revoked).toBe(true);
  });
});
