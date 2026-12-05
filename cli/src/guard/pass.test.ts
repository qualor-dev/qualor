import type { Report } from '@qualor/shared';
import { describe, expect, it, vi } from 'vitest';
import { testParsers } from '../../test/parsers';
import type { Settings } from '../config/settings';
import type { Git } from '../git/git';
import { guardConfigs } from './config';
import { guardFinding } from './findings';
import { guardFindings, maskGuardFindings, runGuardPass, type GuardSides } from './pass';
import type { GuardChange, TextSkip } from './types';

type Scm = Report['scm'];

function scm(over: Partial<Scm> = {}): Scm {
  return {
    provider: 'none',
    revision: 'a'.repeat(40),
    branch: 'feature',
    mainBranch: 'main',
    mergeRequest: null,
    baseline: { revision: 'b'.repeat(40), kind: 'merge_base', status: 'ok' },
    renames: [],
    ...over,
  } as Scm;
}

const MR = { id: '7', targetBranch: 'main', sourceBranch: 'feature' };

function input(over: { scm: Scm; serverVersion?: string | null }) {
  // The git, the settings and the files are never read by a pass that skips before building sides.
  return {
    git: undefined as unknown as Git,
    root: '/nowhere',
    scm: over.scm,
    settings: undefined as unknown as Settings,
    env: {},
    files: [],
    ranEngines: new Set<string>(),
    serverVersion: over.serverVersion ?? null,
  };
}

describe('runGuardPass', () => {
  it('a branch scan has no guard engine', async () => {
    expect(await runGuardPass(input({ scm: scm() }))).toBeNull();
  });

  it('a merge request scan without a merge base reports guard skipped with the reason', async () => {
    const pass = await runGuardPass(
      input({
        scm: scm({
          mergeRequest: MR,
          baseline: { revision: null, kind: 'none', status: 'unavailable' },
        }),
      }),
    );
    expect(pass).toMatchObject({
      engine: {
        id: 'guard',
        kind: 'builtin',
        status: 'skipped',
        reason: "no merge base: the target branch's history is not in this checkout",
      },
      findings: [],
    });
  });

  it('an 0.18 server gets guard skipped and no findings', async () => {
    const pass = await runGuardPass(
      input({ scm: scm({ mergeRequest: MR }), serverVersion: '0.18.1' }),
    );
    expect(pass).toMatchObject({
      engine: { id: 'guard', status: 'skipped', reason: 'the server is older than 0.19' },
      findings: [],
      warnings: [],
    });
  });
});

const COMMENT = '// eslint-disable-next-line no-console';

function sides(
  over: Partial<GuardSides> & {
    base?: Record<string, string | TextSkip>;
    head?: Record<string, string | TextSkip>;
  },
): GuardSides {
  const read =
    (files: Record<string, string | TextSkip> | undefined) => (paths: readonly string[]) =>
      Promise.resolve(
        new Map(
          paths.map((p) => [p, files?.[p] ?? ('missing' as const)] as [string, string | TextSkip]),
        ),
      );
  const { configs } = guardConfigs({ baseText: null, headText: null, baseReadable: true, env: {} });
  const baseTexts = read(over.base);
  const headTexts = read(over.head);
  return {
    changes: [],
    configs,
    configPath: 'qualor.yml',
    headFiles: new Set<string>(),
    ranEngines: new Set<string>(),
    texts: (side, paths) => (side === 'base' ? baseTexts(paths) : headTexts(paths)),
    hunks: () => Promise.resolve(new Map()),
    headTracked: () => Promise.resolve([]),
    isBinaryAtHead: () => false,
    gitignores: () => Promise.resolve({ base: new Map(), head: new Map() }),
    analyzerFiles: new Map(),
    detectLanguage: (p) =>
      p.endsWith('.ts')
        ? { language: 'typescript', grammar: 'typescript' }
        : { language: null, grammar: null },
    reportEdits: true,
    ...over,
  };
}

describe('guardFindings', () => {
  it('a renamed file whose suppression comment moved with it gives no suppression-added finding', async () => {
    const change: GuardChange = { status: 'R', path: 'src/b.ts', from: 'src/a.ts' };
    const text = `${COMMENT}\nconsole.log(1);\n`;
    const result = await guardFindings(
      sides({
        changes: [change],
        headFiles: new Set(['src/b.ts']),
        base: { 'src/a.ts': text },
        head: { 'src/b.ts': `const x = 1;\n${text}// @ts-ignore\n` },
      }),
      await testParsers(),
    );
    // Read at the head path the base would be missing, and the moved comment would count as new.
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.message).toContain('@ts-ignore');
    expect(result.findings[0]?.message).not.toContain('eslint-disable');
    expect(result.warnings).toEqual([]);
  });

  it('an added suppression comment gives one finding in a changed file', async () => {
    const change: GuardChange = { status: 'M', path: 'src/a.ts', from: null };
    const result = await guardFindings(
      sides({
        changes: [change],
        headFiles: new Set(['src/a.ts']),
        base: { 'src/a.ts': 'console.log(1);\n' },
        head: { 'src/a.ts': `${COMMENT}\nconsole.log(1);\n` },
      }),
      await testParsers(),
    );
    expect(result.findings).toMatchObject([
      { ruleId: 'suppression-added', location: { path: 'src/a.ts', startLine: 1 } },
    ]);
  });

  it('lists tracked files and .gitignore files only when the change can take files out of the scan', async () => {
    const headTracked = vi.fn(() => Promise.resolve([]));
    const gitignores = vi.fn(() => Promise.resolve({ base: new Map(), head: new Map() }));
    const parsers = await testParsers();
    await guardFindings(
      sides({
        changes: [{ status: 'M', path: 'src/a.ts', from: null }],
        headFiles: new Set(['src/a.ts']),
        base: { 'src/a.ts': 'a\n' },
        head: { 'src/a.ts': 'b\n' },
        headTracked,
        gitignores,
      }),
      parsers,
    );
    expect(headTracked).not.toHaveBeenCalled();
    expect(gitignores).not.toHaveBeenCalled();
    await guardFindings(
      sides({
        changes: [{ status: 'M', path: 'lib/.gitignore', from: null }],
        base: { 'lib/.gitignore': 'a\n' },
        head: { 'lib/.gitignore': 'a\nb\n' },
        headTracked,
        gitignores,
      }),
      parsers,
    );
    expect(headTracked).toHaveBeenCalledTimes(1);
    expect(gitignores).toHaveBeenCalledTimes(1);
  });

  it('a changed binary file under __tests__ gives no warning', async () => {
    const result = await guardFindings(
      sides({
        changes: [{ status: 'M', path: 'src/__tests__/logo.png', from: null }],
        base: { 'src/__tests__/logo.png': 'binary' },
        head: { 'src/__tests__/logo.png': 'binary' },
      }),
      await testParsers(),
    );
    expect(result.warnings).toEqual([]);
  });

  it('a file the pass cannot read gives GUARD_FILE_SKIPPED with the path and the side', async () => {
    const result = await guardFindings(
      sides({
        changes: [{ status: 'M', path: 'src/a.ts', from: null }],
        headFiles: new Set(['src/a.ts']),
        base: { 'src/a.ts': 'too_large' },
        head: { 'src/a.ts': 'x\n' },
      }),
      await testParsers(),
    );
    expect(result.warnings).toEqual([
      {
        code: 'GUARD_FILE_SKIPPED',
        message: 'test protection skipped src/a.ts at the merge base: over 2 MiB',
        count: 1,
      },
    ]);
  });
});

describe('maskGuardFindings', () => {
  const secret = 'Zx9Qe4Lr8Tn2Vb7Mk';
  const finding = guardFinding({
    ruleId: 'suppression-added',
    path: 'src/a.ts',
    line: 1,
    message: `This change adds a comment that hides findings: \`// nolint ${secret}\`.`,
    names: [secret],
    knownPaths: new Set(['src/a.ts']),
  });

  it("masks the scan's secret texts in a message", () => {
    const [out] = maskGuardFindings([finding], { texts: [secret], unknown: false });
    expect(out?.message).not.toContain(secret);
    expect(out?.message).toContain('«redacted»');
    expect(out?.lineHash).toBe(finding.lineHash);
  });

  it('uses the rule short description when the secrets are unknown', () => {
    const [out] = maskGuardFindings([finding], { texts: [], unknown: true });
    expect(out?.message).toBe(
      'A new comment, annotation or attribute hides findings or takes lines out of coverage.',
    );
  });
});
