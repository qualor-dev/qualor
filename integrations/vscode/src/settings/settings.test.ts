import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { QualorSettings } from '../protocol';
import { effectiveServer, toLspSettings, usedServers, type RawSettings } from './settings';

const pkg = JSON.parse(readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8')) as {
  contributes: { configuration: { properties: Record<string, { default: unknown }> } };
};
const DEFAULT = pkg.contributes.configuration.properties['qualor.securityRulesWhileTyping']
  ?.default as boolean;

const A = 'https://a.example.com';
const B = 'https://b.example.com';
const open = { trusted: true, confirmed: new Set<string>() };

const ALL_ON = {
  qualor: true,
  quality: true,
  sonarjs: true,
  gitleaks: true,
  ruff: true,
  pmd: true,
  staticcheck: true,
  govet: true,
};

function raw(
  serverUrl: Partial<RawSettings['serverUrl']>,
  extra: Partial<Omit<RawSettings, 'serverUrl'>> = {},
): RawSettings {
  return {
    serverUrl: { user: undefined, workspace: undefined, folder: undefined, ...serverUrl },
    projectKey: '',
    caFile: '',
    localAnalysis: ALL_ON,
    securityRulesWhileTyping: DEFAULT,
    ...extra,
  };
}

describe('effectiveServer', () => {
  it('uses the user server without confirmation', () => {
    expect(effectiveServer(raw({ user: A }).serverUrl, open)).toEqual({
      url: A,
      source: 'user',
      needsConfirmation: false,
      problem: null,
    });
  });

  it('has no server when nothing is set', () => {
    expect(effectiveServer(raw({}).serverUrl, open)).toEqual({
      url: null,
      source: null,
      needsConfirmation: false,
      problem: null,
    });
  });

  it('needs no confirmation when the workspace names the user server', () => {
    const result = effectiveServer(
      raw({ user: 'https://q.example.com', workspace: 'https://Q.example.com/' }).serverUrl,
      open,
    );
    expect(result.needsConfirmation).toBe(false);
    expect(result.url).toBe('https://q.example.com');
  });

  it('needs confirmation for a workspace server that differs from the user one', () => {
    const result = effectiveServer(raw({ user: A, workspace: B }).serverUrl, open);
    expect(result).toMatchObject({ url: B, source: 'workspace', needsConfirmation: true });
  });

  it('needs confirmation for a workspace server when the user set none', () => {
    const result = effectiveServer(raw({ workspace: B }).serverUrl, open);
    expect(result).toMatchObject({ url: B, source: 'workspace', needsConfirmation: true });
  });

  it('does not ask again for a confirmed workspace server', () => {
    const result = effectiveServer(raw({ user: A, workspace: B }).serverUrl, {
      trusted: true,
      confirmed: new Set([B]),
    });
    expect(result).toMatchObject({ url: B, source: 'workspace', needsConfirmation: false });
  });

  it('treats a folder setting as a workspace setting and lets it win', () => {
    const result = effectiveServer(raw({ user: A, workspace: A, folder: B }).serverUrl, open);
    expect(result).toMatchObject({ url: B, source: 'workspace', needsConfirmation: true });
  });

  it('ignores workspace and folder servers in an untrusted workspace', () => {
    const result = effectiveServer(raw({ user: A, workspace: B, folder: B }).serverUrl, {
      trusted: false,
      confirmed: new Set([B]),
    });
    expect(result).toEqual({ url: A, source: 'user', needsConfirmation: false, problem: null });
  });

  it('reports an invalid server address', () => {
    for (const bad of [
      { user: 'nope' },
      { user: A, workspace: 'ftp://x' },
      { user: A, folder: 'x' },
    ]) {
      expect(effectiveServer(raw(bad).serverUrl, open)).toMatchObject({
        url: null,
        problem: 'qualor.serverUrl is not an http(s) address.',
      });
    }
  });

  it('lets a valid workspace server override an invalid user value', () => {
    expect(effectiveServer(raw({ user: 'nope', workspace: B }).serverUrl, open)).toEqual({
      url: B,
      source: 'workspace',
      needsConfirmation: true,
      problem: null,
    });
    expect(
      effectiveServer(raw({ user: 'nope', workspace: B }).serverUrl, {
        trusted: true,
        confirmed: new Set([B]),
      }).needsConfirmation,
    ).toBe(false);
  });

  it('never falls back to a lower source when the value in effect is invalid', () => {
    const problem = 'qualor.serverUrl is not an http(s) address.';
    for (const bad of [
      { user: A, workspace: 'nope' },
      { user: A, workspace: B, folder: 'nope' },
    ]) {
      expect(effectiveServer(raw(bad).serverUrl, open)).toEqual({
        url: null,
        source: null,
        needsConfirmation: false,
        problem,
      });
    }
  });

  it('has no server in an untrusted workspace that only names a workspace server', () => {
    expect(
      effectiveServer(raw({ workspace: B }).serverUrl, { trusted: false, confirmed: new Set([B]) }),
    ).toEqual({ url: null, source: null, needsConfirmation: false, problem: null });
  });

  it('treats an empty value as unset', () => {
    expect(effectiveServer(raw({ user: A, workspace: '  ' }).serverUrl, open).url).toBe(A);
  });
});

describe('toLspSettings', () => {
  it('gives the LSP no server for an untrusted workspace', () => {
    expect(
      toLspSettings(raw({ user: A }), { trusted: false, confirmed: new Set() }).serverUrl,
    ).toBeNull();
  });

  it('passes the engine switches, the quality rules among them, in an untrusted workspace too', () => {
    const untrusted = { trusted: false, confirmed: new Set<string>() };
    expect(toLspSettings(raw({}), untrusted).localAnalysis).toEqual({
      qualor: true,
      quality: true,
      sonarjs: true,
      gitleaks: true,
      ruff: true,
      pmd: true,
      staticcheck: true,
      govet: true,
    });
    expect(
      toLspSettings(
        raw(
          {},
          {
            localAnalysis: {
              qualor: true,
              quality: false,
              sonarjs: true,
              gitleaks: true,
              ruff: true,
              pmd: true,
              staticcheck: true,
              govet: true,
            },
          },
        ),
        untrusted,
      ).localAnalysis.quality,
    ).toBe(false);
    expect(
      toLspSettings(raw({}, { localAnalysis: { ...ALL_ON, pmd: false, govet: false } }), open)
        .localAnalysis,
    ).toMatchObject({ pmd: false, staticcheck: true, govet: false });
  });

  it('gives the LSP no server until a workspace server is confirmed', () => {
    expect(toLspSettings(raw({ user: A, workspace: B }), open).serverUrl).toBeNull();
    expect(
      toLspSettings(raw({ user: A, workspace: B }), { trusted: true, confirmed: new Set([B]) })
        .serverUrl,
    ).toBe(B);
  });

  it('passes the project key, CA file and engine switches as QualorSettings', () =>
    expect(toLspSettings(raw({ user: A }), open)).toEqual({
      serverUrl: A,
      projectKey: null,
      caFile: null,
      localAnalysis: ALL_ON,
      securityRulesWhileTyping: DEFAULT,
    }));

  it('turns a whitespace-only project key and CA file into null', () => {
    const settings = toLspSettings(raw({}, { projectKey: '  ', caFile: ' ' }), open);
    expect(settings).toMatchObject({ projectKey: null, caFile: null });
  });

  it('keeps non-empty project key and CA file', () => {
    const settings = toLspSettings(raw({}, { projectKey: 'p', caFile: '/ca.pem' }), open);
    expect(settings).toMatchObject({ projectKey: 'p', caFile: '/ca.pem' });
  });
});

describe('usedServers', () => {
  it('returns the non-null servers', () => {
    const one = { serverUrl: A } as QualorSettings;
    const none = { serverUrl: null } as QualorSettings;
    expect(usedServers([one, none, { serverUrl: B } as QualorSettings, one])).toEqual(
      new Set([A, B]),
    );
  });
});
