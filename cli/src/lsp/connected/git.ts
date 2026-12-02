import { createGit } from '../../git/git';
import { BRANCH_CHECK_MS } from './limits';
import { compareCodeUnits } from '@qualor/shared';

export interface GitProbe {
  branch(root: string): Promise<string | null>;
  remote(root: string): Promise<string | null>;
}

/**
 * Reads the local branch and the remote of a folder with a bounded `git` child process. It never
 * reads `process.env`: the caller passes the environment (`io.env`). Any failure is null.
 */
export function gitProbe(env: Readonly<Record<string, string | undefined>>): GitProbe {
  const run = async (root: string, args: readonly string[]): Promise<string | null> => {
    try {
      const res = await createGit(root, env, { timeoutMs: BRANCH_CHECK_MS })(args);
      const out = res.stdout.trim();
      return res.code === 0 && out !== '' ? out : null;
    } catch {
      return null;
    }
  };
  return {
    branch: (root) => run(root, ['symbolic-ref', '--short', '-q', 'HEAD']),
    async remote(root) {
      const list = await run(root, ['remote']);
      if (list === null) return null;
      const names = list
        .split(/\r?\n/)
        .map((n) => n.trim())
        .filter((n) => n !== '')
        .sort(compareCodeUnits);
      const name = names.includes('origin') ? 'origin' : names[0];
      return name === undefined ? null : run(root, ['config', '--get', `remote.${name}.url`]);
    },
  };
}

const SCP = /^([^@/\\\s:]+)@([^@/\\\s:]+):(?!\/\/)(\S+)$/;

/**
 * The remote for `GET /projects/by-repository`: http(s) loses its userinfo; ssh:// and the scp
 * form `user@host:path` lose a password and keep the user; anything else (file://, a path) is
 * null. Credentials never leave this function.
 */
export function remoteForLookup(url: string): string | null {
  const text = url.trim();
  if (SCP.test(text)) return text;
  let parsed: URL;
  try {
    parsed = new URL(text);
  } catch {
    return null;
  }
  if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
    parsed.username = '';
    parsed.password = '';
    return parsed.href;
  }
  if (parsed.protocol === 'ssh:') {
    parsed.password = '';
    return parsed.href;
  }
  return null;
}
