import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { resolveBinary } from '../src/analyzers/binary';
import { writeTree } from './tmp';

const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');

/** A synthetic OpenGrep rule file: the loader checks bytes, not YAML. */
export const SECURITY_RULE = 'rules/python/sql/sql-injection.yml';

export interface QualityRuleSpec {
  /** The YAML the pack ships (`quality/<lang>/<category>/<name>.yml`). */
  text: string;
  /** Its ast-grep language. */
  language: string;
  quality?: 'reliability' | 'maintainability' | 'security';
  /** Its manifest CWE list (default none). */
  cwe?: string[];
  title?: string;
}

/**
 * A rules pack of our own test rules, never the qualor-rules pack's (it is not MIT and is never
 * copied here): OpenGrep rules under rules/ (`security`, path to YAML; their language is the path's)
 * and ast-grep rules under quality/ (`quality`), each listed with its SHA-256 in manifest.json.
 * `quality` omitted: a pack without `astGrep` and `astGrepRules` (older than 0.18-7).
 */
export function writeQualityPack(
  dir: string,
  o: {
    security?: Record<string, string>;
    quality?: Record<string, QualityRuleSpec>;
    astGrep?: string;
    version?: string;
  } = {},
): string {
  const security = o.security ?? { [SECURITY_RULE]: 'rules: []\n' };
  writeTree(dir, security);
  const rules = Object.entries(security).map(([p, text]) => {
    const [, lang, , file] = p.split('/');
    return {
      id: `${lang}/${file!.replace(/\.yml$/, '')}`,
      path: p,
      sha256: sha256(text),
      languages: lang === 'js' ? ['javascript', 'typescript'] : [lang],
      kind: 'issue',
      severity: 'high',
      cwe: ['CWE-89'],
      title: 'A synthetic security rule',
    };
  });
  const manifest: Record<string, unknown> = {
    version: o.version ?? '2026.12.0',
    opengrep: '1.30.0',
    rules,
  };
  if (o.quality !== undefined) {
    writeTree(dir, Object.fromEntries(Object.entries(o.quality).map(([p, r]) => [p, r.text])));
    manifest['astGrep'] = o.astGrep ?? '0.51.3';
    manifest['astGrepRules'] = Object.entries(o.quality).map(([p, r]) => {
      const [, lang, , file] = p.split('/');
      return {
        id: `${lang}/${file!.replace(/\.yml$/, '')}`,
        path: p,
        sha256: sha256(r.text),
        languages: [r.language],
        kind: 'issue',
        severity: 'medium',
        cwe: r.cwe ?? [],
        title: r.title ?? 'A synthetic quality rule',
        quality: r.quality ?? 'reliability',
        engine: 'ast-grep',
      };
    });
  }
  writeTree(dir, { 'manifest.json': JSON.stringify(manifest, null, 2) });
  return dir;
}

/**
 * A tool for the real tests: the binary `variable` names, else the one on PATH, when its
 * `--version` prints `expected`; else null (missing, another version, or blocked from running).
 */
function testBinary(variable: string, name: string, expected: string): string | null {
  const named = process.env[variable];
  const bin =
    named !== undefined && named !== ''
      ? path.resolve(named)
      : resolveBinary(name, { root: process.cwd(), env: process.env });
  if (bin === null) return null;
  const r = spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: 120_000 });
  return r.status === 0 && (r.stdout ?? '').trim() === expected ? bin : null;
}

/** ast-grep 0.51.3 for the real tests: QUALOR_TEST_AST_GREP, else PATH. */
export function testAstGrep(): string | null {
  return testBinary('QUALOR_TEST_AST_GREP', 'ast-grep', 'ast-grep 0.51.3');
}

/** OpenGrep 1.30.0 for the real tests: QUALOR_TEST_OPENGREP, else PATH. */
export function testOpengrep(): string | null {
  return testBinary('QUALOR_TEST_OPENGREP', 'opengrep', '1.30.0');
}
