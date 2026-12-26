import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { TEST_CA_PEM, TEST_SERVER_CERT_PEM } from '../../test/tls';
import { useTempDirs } from '../../test/tmp';
import { CliError } from '../errors';
import { trustedDownloadCa } from './download-ca';

const tempDir = useTempDirs();

describe('trustedDownloadCa', () => {
  it('adds the file of --ca-file, resolved against the working directory, to the defaults', () => {
    const cwd = tempDir();
    writeFileSync(path.join(cwd, 'ca.pem'), TEST_CA_PEM);
    const ca = trustedDownloadCa({ caFile: 'ca.pem', env: {}, cwd });
    expect(ca?.at(-1)).toBe(TEST_CA_PEM);
    expect(ca?.length).toBeGreaterThan(1);
  });

  it('prefers --ca-file to QUALOR_CA_FILE', () => {
    const cwd = tempDir();
    writeFileSync(path.join(cwd, 'flag.pem'), TEST_CA_PEM);
    writeFileSync(path.join(cwd, 'env.pem'), TEST_SERVER_CERT_PEM);
    const env = { QUALOR_CA_FILE: 'env.pem' };
    expect(trustedDownloadCa({ caFile: 'flag.pem', env, cwd })?.at(-1)).toBe(TEST_CA_PEM);
    expect(trustedDownloadCa({ env, cwd })?.at(-1)).toBe(TEST_SERVER_CERT_PEM);
  });

  it('is undefined when neither is set, and for a blank variable', () => {
    const cwd = tempDir();
    expect(trustedDownloadCa({ env: {}, cwd })).toBeUndefined();
    expect(trustedDownloadCa({ env: { QUALOR_CA_FILE: '' }, cwd })).toBeUndefined();
  });

  it('refuses a file that cannot be read', () => {
    const cwd = tempDir();
    expect(() => trustedDownloadCa({ caFile: 'missing.pem', env: {}, cwd })).toThrow(CliError);
    expect(() => trustedDownloadCa({ caFile: 'missing.pem', env: {}, cwd })).toThrow('missing.pem');
  });
});
