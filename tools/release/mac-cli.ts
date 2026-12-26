import path from 'node:path';
import { REPO_ROOT } from '../deploy/stack';
import { buildCliRelease } from './cli';
import { currentVersion } from './version';

/**
 * `pnpm release:mac-cli`: the two macOS programs, built and signed as the release does it, in
 * .tmp/mac-cli/cli/. nightly.yml starts them on real Macs.
 */
buildCliRelease(currentVersion(), path.join(REPO_ROOT, '.tmp', 'mac-cli'), [
  'darwin-arm64',
  'darwin-x64',
])
  .then((files) => process.stdout.write(`${files.join('\n')}\n`))
  .catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
