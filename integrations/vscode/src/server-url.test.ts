import { describe, expect, it } from 'vitest';
import { normalizeServerUrl, serverHost, serverOrigin } from './server-url';

describe('server URL', () => {
  it('normalises a server URL', () => {
    expect(normalizeServerUrl(' https://Q.Example.com/ ')).toBe('https://q.example.com');
    expect(normalizeServerUrl('https://q.example.com:443/qualor//')).toBe(
      'https://q.example.com/qualor',
    );
    expect(normalizeServerUrl('http://127.0.0.1:9000')).toBe('http://127.0.0.1:9000');
    expect(normalizeServerUrl('http://localhost:9000/')).toBe('http://localhost:9000');
  });

  it('refuses what is not a plain http(s) server address', () => {
    for (const bad of [
      '',
      'q.example.com',
      'ftp://q',
      'https://u:p@q',
      'https://q/?a=1',
      'https://q/#x',
      'javascript:alert(1)',
    ]) {
      expect(normalizeServerUrl(bad), bad).toBeNull();
    }
  });

  it('refuses plain http except to this computer', () => {
    expect(normalizeServerUrl('http://q.example.com')).toBeNull();
    expect(normalizeServerUrl('http://10.0.0.5:9000')).toBeNull();
  });

  it('gives the origin and the host', () => {
    expect(serverOrigin('https://q.example.com:8443/qualor')).toBe('https://q.example.com:8443');
    expect(serverHost('https://q.example.com:8443/qualor')).toBe('q.example.com:8443');
  });
});
