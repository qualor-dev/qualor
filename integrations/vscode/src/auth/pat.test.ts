import { afterEach, describe, expect, it } from 'vitest';
import { startFakeQualor, type FakeQualor } from '../../test/helpers/fake-qualor';
import { serverHttp } from '../http';
import { MIN_SERVER_VERSION, patFormatProblem, validatePersonalToken } from './pat';

const PAT = `qlr_pat_${'a'.repeat(32)}`;
let fake: FakeQualor | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

const httpFor = (url: string) => serverHttp(url, { caFile: null, userAgent: 'test' });

describe('personal token', () => {
  it('accepts only qlr_pat_ tokens', () => {
    expect(patFormatProblem(PAT)).toBeNull();
    expect(patFormatProblem(`qlr_prj_${'a'.repeat(32)}`)).toBe(
      'This is a project analysis token. Create a personal access token in Qualor: your account, Tokens.',
    );
    expect(patFormatProblem('abc')).toBe('This is not a Qualor personal access token.');
    expect(patFormatProblem(`qlr_pat_${'a'.repeat(31)}`)).toBe(
      'This is not a Qualor personal access token.',
    );
  });

  it('checks the server version and the user', async () => {
    fake = await startFakeQualor({ version: '0.18.0' });
    fake.addPersonalToken(PAT, { id: 'u1', username: 'ada', displayName: 'Ada L.' });
    const res = await validatePersonalToken(fake.url, PAT, httpFor(fake.url));
    expect(res).toEqual({
      ok: true,
      account: { id: 'u1', label: 'Ada L.' },
      serverVersion: '0.18.0',
    });
    expect(fake.requests.map((r) => [r.path, r.authorized])).toEqual([
      ['/api/v0/system/version', true],
      ['/api/v0/auth/me', true],
    ]);
  });

  it('labels the account by username when there is no display name', async () => {
    fake = await startFakeQualor();
    fake.addPersonalToken(PAT, { id: 'u2', username: 'grace', displayName: null });
    const res = await validatePersonalToken(fake.url, PAT, httpFor(fake.url));
    expect(res).toMatchObject({ ok: true, account: { label: 'grace' } });
  });

  it('refuses servers older than 0.16', async () => {
    expect(MIN_SERVER_VERSION).toBe('0.16.0');
    fake = await startFakeQualor({ version: '0.15.2' });
    fake.addPersonalToken(PAT, { id: 'u1', username: 'ada', displayName: null });
    const res = await validatePersonalToken(fake.url, PAT, httpFor(fake.url));
    expect(res).toEqual({
      ok: false,
      message: 'Connected mode needs Qualor server 0.16 or later. This server runs 0.15.2.',
    });
    expect(fake.requests.map((r) => r.path)).toEqual(['/api/v0/system/version']);
  });

  it('accepts 0.16.0 with a prerelease tag', async () => {
    fake = await startFakeQualor({ version: '0.16.0-rc.1' });
    fake.addPersonalToken(PAT, { id: 'u1', username: 'ada', displayName: null });
    expect((await validatePersonalToken(fake.url, PAT, httpFor(fake.url))).ok).toBe(true);
  });

  it('says when the server refuses the token', async () => {
    fake = await startFakeQualor();
    const res = await validatePersonalToken(fake.url, PAT, httpFor(fake.url));
    expect(res).toEqual({ ok: false, message: 'The server refused this token.' });
  });

  it('says when no Qualor server answers', async () => {
    const http = () => Promise.resolve({ status: 404, headers: {}, body: '' });
    const res = await validatePersonalToken('https://q.example.com', PAT, http);
    expect(res).toEqual({ ok: false, message: 'No Qualor server answered at q.example.com.' });
  });

  it('says when the second request refuses the token', async () => {
    const http = (req: { url: string }) =>
      Promise.resolve(
        req.url.endsWith('/system/version')
          ? { status: 200, headers: {}, body: JSON.stringify({ version: '0.18.0' }) }
          : { status: 401, headers: {}, body: '' },
      );
    const res = await validatePersonalToken('https://q.example.com', PAT, http);
    expect(res).toEqual({ ok: false, message: 'The server refused this token.' });
  });
});
