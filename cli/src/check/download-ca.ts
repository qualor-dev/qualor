import path from 'node:path';
import { caBundle, readCaFile } from '../server/http';

/**
 * The CA certificates for downloading the engine bundle: the default ones plus the file of
 * `--ca-file`, else `QUALOR_CA_FILE`. Never `server.caFile` of `qualor.yml`: a checkout must not
 * choose whom a download of executables trusts.
 */
export function trustedDownloadCa(o: {
  caFile?: string;
  env: Readonly<Record<string, string | undefined>>;
  cwd: string;
}): string[] | undefined {
  const fromEnv = o.env['QUALOR_CA_FILE']?.trim();
  const raw = o.caFile ?? (fromEnv === '' ? undefined : fromEnv);
  if (raw === undefined) return undefined;
  return caBundle(readCaFile(path.resolve(o.cwd, raw), raw));
}
