import type { Report } from '@qualor/shared';
import { describe, expect, it, vi } from 'vitest';
import { commitAll, gitSync, initRepo, settingsFor, GIT_TEST_ENV } from '../../test/git';
import { testParsers } from '../../test/parsers';
import { useTempDirs, writeTree } from '../../test/tmp';
import type { Settings } from '../config/settings';
import type { ScopeFile } from '../discovery/discover';
import { createGit, type Git } from '../git/git';
import { guardConfigs } from './config';
import { guardFinding, guardIdentity } from './findings';
import { removalHunks } from './git';
import {
  allGuardFindings,
  guardFindings,
  maskGuardFindings,
  runGuardPass,
  type GuardSides,
} from './pass';
import type { GuardChange, TextSkip } from './types';

const tmp = useTempDirs();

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

describe('rules left out of 0.19 (Rulings PF21, PF30)', () => {
  const before = [
    "it('adds', () => {",
    '  expect(1 + 1).toBe(2);',
    '  expect(2 + 2).toBe(4);',
    '});',
    "it('subtracts', () => {",
    '  expect(2 - 1).toBe(1);',
    '});',
    '',
  ].join('\n');
  const after = ["it('adds', () => {", '  expect(1 + 1).toBe(2);', '});', ''].join('\n');

  it("a left-out rule is neither in the engine's rules nor among its findings", async () => {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, { 'src/a.spec.ts': before });
    const base = commitAll(repo, 'base');
    // The change removes the test "subtracts" and one assertion of "adds".
    writeTree(repo, { 'src/a.spec.ts': after });
    const pass = await runGuardPass({
      git: createGit(repo, GIT_TEST_ENV),
      root: repo,
      scm: scm({
        mergeRequest: MR,
        baseline: { revision: base, kind: 'merge_base', status: 'ok' },
      }),
      settings: settingsFor(repo),
      env: {},
      files: [{ path: 'src/a.spec.ts' }] as ScopeFile[],
      ranEngines: new Set<string>(),
      serverVersion: null,
      parsers: await testParsers(),
    });
    expect(pass?.engine.status).toBe('ok');
    expect(pass?.engine.rules.map((r) => r.id)).toEqual([
      'test-skipped',
      'suppression-added',
      'analysis-config-changed',
    ]);
    expect(pass?.findings).toEqual([]);
    // The code of the left-out rules still runs, for a later release.
    const both = sides({
      changes: [{ status: 'M', path: 'src/a.spec.ts', from: null }],
      headFiles: new Set(['src/a.spec.ts']),
      base: { 'src/a.spec.ts': before },
      head: { 'src/a.spec.ts': after },
    });
    const all = await allGuardFindings(both, await testParsers());
    expect(all.findings.map((f) => f.ruleId).sort()).toEqual([
      'assertions-removed',
      'test-removed',
    ]);
    expect((await guardFindings(both, await testParsers())).findings).toEqual([]);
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

const SPEC = [
  "it('adds', () => {",
  '  expect(1 + 1).toBe(2);',
  '});',
  "it('subtracts', () => {",
  '  expect(2 - 1).toBe(1);',
  '});',
  '',
].join('\n');

// test-removed is left out of 0.19 (Rulings PF21, PF30). Its code stays for a later release, so
// these tests read every computed finding.
describe('a test file that leaves protection (Rulings P47, P49)', () => {
  async function testRemoved(over: Parameters<typeof sides>[0]) {
    const result = await allGuardFindings(sides(over), await testParsers());
    return result.findings.filter((f) => f.ruleId === 'test-removed');
  }

  it('a test file renamed to .bak is reported as removing its tests', async () => {
    const found = await testRemoved({
      changes: [{ status: 'R', path: 'src/a.spec.ts.bak', from: 'src/a.spec.ts' }],
      base: { 'src/a.spec.ts': SPEC },
      head: { 'src/a.spec.ts.bak': SPEC },
    });
    expect(found).toEqual([
      expect.objectContaining({
        location: null,
        message:
          'This change renames the test file `src/a.spec.ts` to `src/a.spec.ts.bak`, which is not read as a test file: it held 2 tests.',
        lineHash: guardIdentity('test-removed', 'src/a.spec.ts', [
          'renamed-to:src/a.spec.ts.bak',
          'adds',
          'subtracts',
        ]),
      }),
    ]);
  });

  it('a test file renamed to a name that is not a test is reported', async () => {
    const found = await testRemoved({
      changes: [{ status: 'R', path: 'src/a.ts', from: 'src/a.spec.ts' }],
      headFiles: new Set(['src/a.ts']),
      base: { 'src/a.spec.ts': SPEC },
      head: { 'src/a.ts': SPEC },
    });
    expect(found).toEqual([
      expect.objectContaining({
        location: null,
        message:
          'This change renames the test file `src/a.spec.ts` to `src/a.ts`, which is not read as a test file: it held 2 tests.',
        lineHash: guardIdentity('test-removed', 'src/a.spec.ts', [
          'renamed-to:src/a.ts',
          'adds',
          'subtracts',
        ]),
      }),
    ]);
  });

  it('a file moved out of __tests__ is reported', async () => {
    const one = "it('only', () => {\n  expect(1).toBe(1);\n});\n";
    const found = await testRemoved({
      changes: [{ status: 'R', path: 'src/a.ts', from: 'src/__tests__/a.ts' }],
      headFiles: new Set(['src/a.ts']),
      base: { 'src/__tests__/a.ts': one },
      head: { 'src/a.ts': one },
    });
    expect(found.map((f) => [f.message, f.location])).toEqual([
      [
        'This change renames the test file `src/__tests__/a.ts` to `src/a.ts`, which is not read as a test file: it held the test “only”.',
        null,
      ],
    ]);
  });

  it('a test file renamed to another test file and edited stays silent', async () => {
    const result = await allGuardFindings(
      sides({
        changes: [{ status: 'R', path: 'src/b.spec.ts', from: 'src/a.spec.ts' }],
        headFiles: new Set(['src/b.spec.ts']),
        base: { 'src/a.spec.ts': SPEC },
        head: { 'src/b.spec.ts': SPEC.replace('expect(2 - 1).toBe(1);', 'expect(3 - 1).toBe(2);') },
      }),
      await testParsers(),
    );
    expect(result).toEqual({ findings: [], warnings: [] });
  });

  it('a renamed-out file whose tests moved into another changed test file reports only the rest', async () => {
    const found = await testRemoved({
      changes: [
        { status: 'R', path: 'src/a.ts', from: 'src/a.spec.ts' },
        { status: 'M', path: 'src/b.spec.ts', from: null },
      ],
      headFiles: new Set(['src/a.ts', 'src/b.spec.ts']),
      base: { 'src/a.spec.ts': SPEC, 'src/b.spec.ts': "it('b', () => {});\n" },
      head: {
        'src/a.ts': SPEC,
        'src/b.spec.ts': "it('b', () => {});\nit('adds', () => {\n  expect(1 + 1).toBe(2);\n});\n",
      },
    });
    expect(found).toEqual([
      expect.objectContaining({
        location: null,
        message:
          'This change renames the test file `src/a.spec.ts` to `src/a.ts`, which is not read as a test file, removing the test “subtracts”.',
        lineHash: guardIdentity('test-removed', 'src/a.spec.ts', [
          'renamed-to:src/a.ts',
          'subtracts',
        ]),
      }),
    ]);
  });

  it('a test file replaced by a symbolic link or a submodule (T) is reported', async () => {
    const found = await testRemoved({
      changes: [{ status: 'T', path: 'src/a.spec.ts', from: null }],
      base: { 'src/a.spec.ts': SPEC },
    });
    expect(found).toEqual([
      expect.objectContaining({
        location: null,
        message:
          'This change replaces the test file `src/a.spec.ts` with a symbolic link or a submodule: it held 2 tests.',
        lineHash: guardIdentity('test-removed', 'src/a.spec.ts', [
          'type-changed',
          'adds',
          'subtracts',
        ]),
      }),
    ]);
  });

  it('a symbolic link replaced by a regular test file (T) adds tests and reports nothing', async () => {
    const result = await allGuardFindings(
      sides({
        changes: [{ status: 'T', path: 'src/a.spec.ts', from: null }],
        headFiles: new Set(['src/a.spec.ts']),
        head: { 'src/a.spec.ts': SPEC },
      }),
      await testParsers(),
    );
    expect(result).toEqual({ findings: [], warnings: [] });
  });

  it('a Ruby test file renamed within Ruby stays silent; renamed out of Ruby it is reported', async () => {
    const rb = "describe 'x' do\n  it 'works' do\n    expect(1).to eq(1)\n  end\nend\n";
    expect(
      await testRemoved({
        changes: [{ status: 'R', path: 'spec/b_spec.rb', from: 'spec/a_spec.rb' }],
        base: { 'spec/a_spec.rb': rb },
        head: { 'spec/b_spec.rb': rb },
      }),
    ).toEqual([]);
    const found = await testRemoved({
      changes: [{ status: 'R', path: '__tests__/a.rb.bak', from: '__tests__/a.rb' }],
      base: { '__tests__/a.rb': rb },
      head: { '__tests__/a.rb.bak': rb },
    });
    expect(found).toEqual([
      expect.objectContaining({
        location: null,
        message:
          'This change renames the test file `__tests__/a.rb` to `__tests__/a.rb.bak`, which is not read as a test file.',
        lineHash: guardIdentity('test-removed', '__tests__/a.rb', [
          'renamed-to:__tests__/a.rb.bak',
        ]),
      }),
    ]);
  });

  it('a renamed-out file whose base does not parse names no tests and warns about the base path', async () => {
    const result = await allGuardFindings(
      sides({
        changes: [{ status: 'R', path: 'src/a.ts', from: 'src/a.spec.ts' }],
        base: { 'src/a.spec.ts': "it('broken', () => {\n" },
        head: { 'src/a.ts': "it('broken', () => {\n" },
      }),
      await testParsers(),
    );
    expect(result.findings.map((f) => f.message)).toEqual([
      'This change renames the test file `src/a.spec.ts` to `src/a.ts`, which is not read as a test file.',
    ]);
    expect(result.warnings).toEqual([
      expect.objectContaining({
        code: 'GUARD_PARSE_ERROR',
        message: expect.stringContaining('src/a.spec.ts') as string,
      }),
    ]);
  });

  it('a renamed-out helper that held no test reports nothing', async () => {
    expect(
      await testRemoved({
        changes: [{ status: 'R', path: 'src/util.ts', from: 'src/__tests__/util.ts' }],
        base: { 'src/__tests__/util.ts': 'export const one = 1;\n' },
        head: { 'src/util.ts': 'export const one = 1;\n' },
      }),
    ).toEqual([]);
  });
});

// test-removed is left out of 0.19 (Rulings PF21, PF30). Its code stays for a later release, so
// these tests read every computed finding.
describe('a test file made unreadable (Ruling P45)', () => {
  it.each([
    ['binary', 'binary'],
    ['too_large', 'over 2 MiB'],
    ['not_utf8', 'not UTF-8'],
  ] as const)(
    'a %s head of a test file whose base had tests gives test-removed and keeps the warning',
    async (skip, words) => {
      const result = await allGuardFindings(
        sides({
          changes: [{ status: 'M', path: 'src/a.spec.ts', from: null }],
          headFiles: new Set(['src/a.spec.ts']),
          base: { 'src/a.spec.ts': SPEC },
          head: { 'src/a.spec.ts': skip },
        }),
        await testParsers(),
      );
      expect(result.findings).toEqual([
        expect.objectContaining({
          ruleId: 'test-removed',
          location: null,
          message: `This change makes \`src/a.spec.ts\` unreadable for test protection (${words}): its 2 tests can no longer be checked.`,
          lineHash: guardIdentity('test-removed', 'src/a.spec.ts', [
            `unreadable:${words}`,
            'adds',
            'subtracts',
          ]),
        }),
      ]);
      expect(result.warnings).toEqual([
        {
          code: 'GUARD_FILE_SKIPPED',
          message: `test protection skipped src/a.spec.ts at the head: ${words}`,
          count: 1,
        },
      ]);
    },
  );

  it('a renamed test file made unreadable names its one test', async () => {
    const one = "it('only', () => {\n  expect(1).toBe(1);\n});\n";
    const result = await allGuardFindings(
      sides({
        changes: [{ status: 'R', path: 'src/b.spec.ts', from: 'src/a.spec.ts' }],
        base: { 'src/a.spec.ts': one },
        head: { 'src/b.spec.ts': 'binary' },
      }),
      await testParsers(),
    );
    expect(result.findings.map((f) => f.message)).toEqual([
      'This change makes `src/b.spec.ts` unreadable for test protection (binary): its test “only” can no longer be checked.',
    ]);
  });

  it('a test file already unreadable at the merge base gives no finding', async () => {
    const result = await allGuardFindings(
      sides({
        changes: [{ status: 'M', path: 'src/a.spec.ts', from: null }],
        headFiles: new Set(['src/a.spec.ts']),
        base: { 'src/a.spec.ts': 'binary' },
        head: { 'src/a.spec.ts': 'binary' },
      }),
      await testParsers(),
    );
    expect(result.findings).toEqual([]);
    expect(result.warnings.map((w) => w.code)).toEqual([
      'GUARD_FILE_SKIPPED',
      'GUARD_FILE_SKIPPED',
    ]);
  });

  it('a test file whose parse times out is not said to have syntax errors', async () => {
    const parsers = await testParsers();
    const timingOut = { ...parsers, parse: () => null, delete: () => undefined };
    const result = await allGuardFindings(
      sides({
        changes: [{ status: 'M', path: 'src/a.spec.ts', from: null }],
        base: { 'src/a.spec.ts': SPEC },
        head: { 'src/a.spec.ts': SPEC.replace("it('subtracts'", "it('minus'") },
      }),
      timingOut,
    );
    expect(result).toEqual({
      findings: [],
      warnings: [
        {
          code: 'GUARD_PARSE_ERROR',
          message: 'test protection skipped src/a.spec.ts: it took too long to parse',
          count: 1,
        },
      ],
    });
  });

  it('a head with syntax errors keeps R7: a warning and no finding', async () => {
    const result = await allGuardFindings(
      sides({
        changes: [{ status: 'M', path: 'src/a.spec.ts', from: null }],
        headFiles: new Set(['src/a.spec.ts']),
        base: { 'src/a.spec.ts': SPEC },
        head: { 'src/a.spec.ts': "it('broken', () => {\n" },
      }),
      await testParsers(),
    );
    expect(result.findings).toEqual([]);
    expect(result.warnings.map((w) => w.code)).toEqual(['GUARD_PARSE_ERROR']);
  });
});

describe('suppressions in prose, moved between files or copied (Rulings PF17, PF20)', () => {
  const rows = (...lines: string[]): string => `${lines.join('\n')}\n`;
  /** The paths each call of `texts` asked for. */
  const asked = (texts: ReturnType<typeof vi.fn>): unknown[] =>
    texts.mock.calls.flatMap((call) => call[1] as string[]);

  it.each([
    'docs/guide.md',
    'docs/page.mdx',
    'README.markdown',
    'docs/index.rst',
    'docs/manual.adoc',
    'docs/book.asciidoc',
    'NOTES.txt',
    'docs/SHOUT.MD',
  ])('a marker documented in %s is not reported', async (file) => {
    const result = await guardFindings(
      sides({
        changes: [{ status: 'M', path: file, from: null }],
        headFiles: new Set([file]),
        base: { [file]: rows('Skipping a check') },
        head: { [file]: rows('Skipping a check', '', 'End the line with `# nosec` to skip it.') },
      }),
      await testParsers(),
    );
    expect(result.findings).toEqual([]);
  });

  it('a Terraform file, which has no grammar, is still read line by line', async () => {
    const result = await guardFindings(
      sides({
        changes: [{ status: 'M', path: 'infra/main.tf', from: null }],
        headFiles: new Set(['infra/main.tf']),
        base: { 'infra/main.tf': rows('resource "demo_bucket" "logs" {}') },
        head: {
          'infra/main.tf': rows('#trivy:ignore:demo-check', 'resource "demo_bucket" "logs" {}'),
        },
      }),
      await testParsers(),
    );
    expect(result.findings).toMatchObject([
      { ruleId: 'suppression-added', location: { path: 'infra/main.tf', startLine: 1 } },
    ]);
  });

  it('an annotation moved from a deleted file into an added file is not new; a new one there is', async () => {
    const result = await guardFindings(
      sides({
        changes: [
          { status: 'D', path: 'src/Old.java', from: null },
          { status: 'A', path: 'src/Fresh.java', from: null },
        ],
        headFiles: new Set(['src/Fresh.java']),
        base: {
          'src/Old.java': rows(
            'class Old {',
            '  @SuppressWarnings("unchecked")',
            '  void read() {}',
            '}',
          ),
        },
        head: {
          'src/Fresh.java': rows(
            'class Fresh {',
            '  @SuppressWarnings("unchecked")',
            '  void read() {}',
            '',
            '  @SuppressWarnings("rawtypes")',
            '  void write() {}',
            '}',
          ),
        },
      }),
      await testParsers(),
    );
    expect(result.findings).toEqual([
      expect.objectContaining({
        ruleId: 'suppression-added',
        message:
          'This change adds an annotation that hides findings: `@SuppressWarnings("rawtypes")`.',
        location: { path: 'src/Fresh.java', startLine: 5 },
      }),
    ]);
  });

  /**
   * The files reported when the change deletes src/old.ts, keeps src/a.ts and src/c.ts, and adds
   * src/b.ts and src/d.ts.
   */
  async function fourFiles(deleted: readonly string[], head: Record<string, string>) {
    const result = await guardFindings(
      sides({
        changes: [
          { status: 'D', path: 'src/old.ts', from: null },
          { status: 'M', path: 'src/c.ts', from: null },
          { status: 'A', path: 'src/d.ts', from: null },
          { status: 'M', path: 'src/a.ts', from: null },
          { status: 'A', path: 'src/b.ts', from: null },
        ],
        headFiles: new Set(['src/a.ts', 'src/b.ts', 'src/c.ts', 'src/d.ts']),
        base: {
          'src/old.ts': rows(...deleted),
          'src/a.ts': rows('a();'),
          'src/c.ts': rows('c();'),
        },
        head,
      }),
      await testParsers(),
    );
    return result.findings.map((f) => f.location?.path).sort();
  }

  it.each([
    [1, ['src/a.ts', 'src/c.ts', 'src/d.ts']],
    [2, ['src/a.ts', 'src/c.ts']],
    [3, ['src/c.ts']],
  ])(
    '%i deleted copies offset the added files first, then the others, each in path order (Rulings PF31, PF32)',
    async (copies, reported) => {
      const marker = '// @ts-ignore';
      // Each copy moves with its code, which a file the change keeps needs (Ruling PF32).
      const deleted = Array.from({ length: copies }, () => [marker, 'moved();']).flat();
      const head = {
        'src/a.ts': rows('a();', marker, 'moved();'),
        'src/b.ts': rows(marker, 'moved();'),
        'src/c.ts': rows('c();', marker, 'moved();'),
        'src/d.ts': rows(marker, 'moved();'),
      };
      // The copies go to src/b.ts and src/d.ts (added), then to src/a.ts and src/c.ts.
      expect(await fourFiles(deleted, head)).toEqual(reported);
    },
  );

  it('deleted copies over other code offset only the files the change adds (Ruling PF32)', async () => {
    const marker = '// @ts-ignore';
    const deleted = Array.from({ length: 3 }, (_, i) => [marker, `f${i}();`]).flat();
    const head = {
      'src/a.ts': rows(marker, 'a();'),
      'src/b.ts': rows(marker, 'b();'),
      'src/c.ts': rows(marker, 'c();'),
      'src/d.ts': rows(marker, 'd();'),
    };
    expect(await fourFiles(deleted, head)).toEqual(['src/a.ts', 'src/c.ts']);
  });

  it('reads a deleted file only when a file gains markers', async () => {
    const over = sides({
      changes: [
        { status: 'D', path: 'src/old.ts', from: null },
        { status: 'A', path: 'src/plain.ts', from: null },
        { status: 'M', path: 'src/c.ts', from: null },
      ],
      headFiles: new Set(['src/plain.ts', 'src/c.ts']),
      base: { 'src/old.ts': rows('// @ts-ignore', 'f();'), 'src/c.ts': rows('g();') },
      head: { 'src/plain.ts': rows('h();'), 'src/c.ts': rows('g();', 'k();') },
    });
    const texts = vi.fn(over.texts);
    const result = await guardFindings({ ...over, texts }, await testParsers());
    expect(result.findings).toEqual([]);
    expect(asked(texts)).not.toContain('src/old.ts');
  });

  it('a copy of a marker the file already had is reported on the line the change added', async () => {
    const marker = '// eslint-disable-next-line no-console';
    const before = rows('const total = sum(prices);', marker, 'console.log(total);');
    // The change inserts lines 2 and 3; the older copy moves down to line 4.
    const after = rows(
      'const total = sum(prices);',
      marker,
      'console.log(prices.length);',
      marker,
      'console.log(total);',
    );
    const inserted = [{ oldStart: 1, oldCount: 0, newStart: 2, newCount: 2 }];
    const hunks = vi.fn((paths: readonly string[]) =>
      Promise.resolve(new Map(paths.map((p) => [p, inserted]))),
    );
    const result = await guardFindings(
      sides({
        changes: [
          { status: 'M', path: 'src/a.ts', from: null },
          { status: 'M', path: 'src/b.ts', from: null },
          { status: 'R', path: 'src/d.ts', from: 'src/c.ts' },
        ],
        headFiles: new Set(['src/a.ts', 'src/b.ts', 'src/d.ts']),
        base: { 'src/a.ts': before, 'src/b.ts': rows('f();'), 'src/c.ts': before },
        head: { 'src/a.ts': after, 'src/b.ts': rows('// NOSONAR', 'f();'), 'src/d.ts': after },
        hunks,
      }),
      await testParsers(),
    );
    expect(result.findings.map((f) => [f.location?.path, f.location?.startLine])).toEqual([
      ['src/a.ts', 2],
      ['src/b.ts', 1],
      ['src/d.ts', 2],
    ]);
    // The diff is read once, only for the files whose new marker the merge base already held.
    expect(hunks.mock.calls).toEqual([[['src/a.ts', 'src/d.ts', 'src/c.ts']]]);
  });
});

describe('gitleaks:allow in prose files (Ruling PF25)', () => {
  const rows = (...lines: string[]): string => `${lines.join('\n')}\n`;
  const allow = 'Mark a sample line with gitleaks:allow to keep it out of the secret scan.';
  const prose = (file: string, added: string) =>
    sides({
      changes: [{ status: 'M', path: file, from: null }],
      headFiles: new Set([file]),
      base: { [file]: rows('Sample settings') },
      head: { [file]: rows('Sample settings', '', added) },
    });

  it.each(['docs/setup.md', 'notes/sample.txt'])(
    '%s gaining gitleaks:allow is reported',
    async (file) => {
      const result = await guardFindings(prose(file, allow), await testParsers());
      expect(result.findings).toEqual([
        expect.objectContaining({
          ruleId: 'suppression-added',
          message:
            'This change adds a comment that hides findings: `gitleaks:allow to keep it out of the secret scan.`.',
          location: { path: file, startLine: 3 },
        }),
      ]);
    },
  );

  it.each([
    ['docs/setup.md', '#trivy:ignore:<id>'],
    ['docs/setup.md', '# nosec'],
    ['docs/setup.md', '/* eslint-disable */'],
    ['notes/sample.txt', '#trivy:ignore:<id>'],
    ['notes/sample.txt', '# nosec'],
    ['notes/sample.txt', '/* eslint-disable */'],
  ])('%s gaining `%s` is not reported', async (file, marker) => {
    const added = `Write \`${marker}\` on the line before.`;
    const result = await guardFindings(prose(file, added), await testParsers());
    expect(result.findings).toEqual([]);
  });

  it('a prose file moved by delete and add keeps the offset for gitleaks:allow; a new one there is reported', async () => {
    const result = await guardFindings(
      sides({
        changes: [
          { status: 'D', path: 'docs/old-setup.md', from: null },
          { status: 'A', path: 'guide/setup.md', from: null },
        ],
        headFiles: new Set(['guide/setup.md']),
        base: { 'docs/old-setup.md': rows('Sample settings', allow) },
        head: {
          'guide/setup.md': rows(
            'Sample settings, reworded',
            allow,
            '',
            'A second sample, also gitleaks:allow',
          ),
        },
      }),
      await testParsers(),
    );
    expect(result.findings).toEqual([
      expect.objectContaining({
        ruleId: 'suppression-added',
        message: 'This change adds a comment that hides findings: `gitleaks:allow`.',
        location: { path: 'guide/setup.md', startLine: 4 },
      }),
    ]);
  });
});

describe('markers edited in place or moved into an existing file (Rulings PF29, PF31, PF32, PF33)', () => {
  const rows = (...lines: string[]): string => `${lines.join('\n')}\n`;

  /** Sides of modified files, each a base and a head text, with `-U0` hunks from git itself. */
  function edited(files: Record<string, readonly string[]>): GuardSides {
    const root = tmp();
    initRepo(root);
    const side = (i: 0 | 1) =>
      Object.fromEntries(Object.entries(files).map(([p, texts]) => [p, texts[i] ?? '']));
    writeTree(root, side(0));
    const base = commitAll(root, 'base');
    writeTree(root, side(1));
    const head = commitAll(root, 'head');
    const git = createGit(root, GIT_TEST_ENV);
    return sides({
      changes: Object.keys(files).map((p) => ({ status: 'M' as const, path: p, from: null })),
      headFiles: new Set(Object.keys(files)),
      base: side(0),
      head: side(1),
      hunks: (paths) => removalHunks(git, base, head, paths),
    });
  }
  const found = async (files: Record<string, readonly string[]>) =>
    (await guardFindings(edited(files), await testParsers())).findings.map((f) => [
      f.location?.path,
      f.location?.startLine,
    ]);

  const go = (comment: string) =>
    rows('package demo', '', 'func run() {', `\t_ = load() ${comment}`, '}');
  const ts = (comment: string) =>
    rows('export function run(): void {', `  ${comment}`, "  console.log('x');", '}');
  const java = (annotation: string) =>
    rows('class Demo {', `  ${annotation}`, '  void run() {}', '}');

  it('a nolint narrowed in place hides nothing new', async () => {
    const file = [go('//nolint:golint,staticcheck // why'), go('//nolint:staticcheck // why')];
    expect(await found({ 'demo/run.go': file })).toEqual([]);
  });

  it('a nolint widened in place is new', async () => {
    const file = [go('//nolint:staticcheck'), go('//nolint:golint,staticcheck')];
    expect(await found({ 'demo/run.go': file })).toEqual([['demo/run.go', 4]]);
  });

  it('an ESLint comment whose reason changed hides nothing new', async () => {
    const file = [
      ts('// eslint-disable-next-line no-console -- old reason'),
      ts('// eslint-disable-next-line no-console -- new reason'),
    ];
    expect(await found({ 'src/run.ts': file })).toEqual([]);
  });

  it('a bare nolint given a rule list is narrower; a rule list made bare is new', async () => {
    expect(await found({ 'demo/run.go': [go('//nolint'), go('//nolint:errcheck')] })).toEqual([]);
    expect(await found({ 'demo/run.go': [go('//nolint:errcheck'), go('//nolint')] })).toEqual([
      ['demo/run.go', 4],
    ]);
  });

  it('nolint:all hides every linter: narrowed to one it hides nothing new; widened to it, it is new (Ruling PF33)', async () => {
    const file = (from: string, to: string) => ({ 'demo/run.go': [go(from), go(to)] });
    expect(await found(file('//nolint:all', '//nolint:errcheck'))).toEqual([]);
    expect(await found(file('//nolint:errcheck', '//nolint:all'))).toEqual([['demo/run.go', 4]]);
  });

  it('a Java annotation that names fewer warnings is not new; one that names more is', async () => {
    const both = java('@SuppressWarnings({"unchecked", "rawtypes"})');
    const one = java('@SuppressWarnings("unchecked")');
    expect(await found({ 'src/Demo.java': [both, one] })).toEqual([]);
    expect(await found({ 'src/Demo.java': [one, both] })).toEqual([['src/Demo.java', 2]]);
  });

  it('a C# pragma that disables fewer warnings is not new', async () => {
    const file = [
      rows('#pragma warning disable CS0618, CS1998', 'class Demo {}'),
      rows('#pragma warning disable CS0618', 'class Demo {}'),
    ];
    expect(await found({ 'src/Demo.cs': file })).toEqual([]);
  });

  it('an ESLint comment turned into a wider directive is new', async () => {
    const file = [
      ts('// eslint-disable-next-line no-console'),
      ts('/* eslint-disable no-console */'),
    ];
    expect(await found({ 'src/run.ts': file })).toEqual([['src/run.ts', 2]]);
  });

  it('a @ts-expect-error whose words changed hides nothing new', async () => {
    const file = [ts('// @ts-expect-error old words'), ts('// @ts-expect-error new words')];
    expect(await found({ 'src/run.ts': file })).toEqual([]);
  });

  it('a narrower marker added far from the removed one is new', async () => {
    const before = rows(
      'package demo',
      '',
      'func run() {',
      '\t_ = load() //nolint:errcheck,gosec',
      '\ta()',
      '\tb()',
      '\tc()',
      '\td()',
      '\t_ = save()',
      '}',
    );
    const after = rows(
      'package demo',
      '',
      'func run() {',
      '\t_ = load()',
      '\ta()',
      '\tb()',
      '\tc()',
      '\td()',
      '\t_ = save() //nolint:errcheck',
      '}',
    );
    expect(await found({ 'demo/run.go': [before, after] })).toEqual([['demo/run.go', 9]]);
  });

  it('an annotation narrowed while the line after it is edited too hides nothing new', async () => {
    const before = java('@SuppressWarnings({"unchecked", "rawtypes"})');
    const after = rows(
      'class Demo {',
      '  @SuppressWarnings("unchecked")',
      '  void run(int times) {}',
      '}',
    );
    expect(await found({ 'src/Demo.java': [before, after] })).toEqual([]);
  });

  it('a narrower marker on another line of the same hunk is new (Ruling PF32)', async () => {
    const before = rows(
      'export function run(): void {',
      '  // eslint-disable-next-line no-console, no-alert',
      "  console.log('a');",
      "  alert('b');",
      '  done();',
      '}',
    );
    // Git gives one hunk for lines 2 to 5: the narrower marker sits two lines below the old one.
    const after = rows(
      'export function run(): void {',
      '  const left = count();',
      '  const right = total();',
      '  // eslint-disable-next-line no-console',
      '  console.log(left, right);',
      '}',
    );
    expect(await found({ 'src/run.ts': [before, after] })).toEqual([['src/run.ts', 4]]);
  });

  it('an edited coverage comment, whose rules are not read, is new', async () => {
    const file = [
      ts('/* istanbul ignore next: slow path */'),
      ts('/* istanbul ignore next: covered elsewhere */'),
    ];
    expect(await found({ 'src/run.ts': file })).toEqual([['src/run.ts', 2]]);
  });

  it('a marker moved with its method from a deleted file into a modified file is not new; another is', async () => {
    const attribute = '[SuppressMessage("Design", "CA1062", Justification = "checked")]';
    const result = await guardFindings(
      sides({
        changes: [
          { status: 'D', path: 'src/Old.cs', from: null },
          { status: 'M', path: 'src/Keep.cs', from: null },
          { status: 'M', path: 'src/Other.cs', from: null },
        ],
        headFiles: new Set(['src/Keep.cs', 'src/Other.cs']),
        base: {
          'src/Old.cs': rows('class Old {', `  ${attribute}`, '  void Run(object o) {}', '}'),
          'src/Keep.cs': rows('class Keep {', '}'),
          'src/Other.cs': rows('class Other {', '}'),
        },
        head: {
          'src/Keep.cs': rows('class Keep {', `  ${attribute}`, '  void Run(object o) {}', '}'),
          'src/Other.cs': rows(
            'class Other {',
            '  [SuppressMessage("Design", "CA1031", Justification = "checked")]',
            '  void Run() {}',
            '}',
          ),
        },
      }),
      await testParsers(),
    );
    expect(result.findings.map((f) => [f.location?.path, f.location?.startLine])).toEqual([
      ['src/Other.cs', 2],
    ]);
  });

  it('a marker moved between two files the change keeps is new', async () => {
    const result = await guardFindings(
      sides({
        changes: [
          { status: 'M', path: 'src/from.ts', from: null },
          { status: 'M', path: 'src/to.ts', from: null },
        ],
        headFiles: new Set(['src/from.ts', 'src/to.ts']),
        base: { 'src/from.ts': rows('// @ts-ignore', 'f();'), 'src/to.ts': rows('g();') },
        head: { 'src/from.ts': rows('f();'), 'src/to.ts': rows('// @ts-ignore', 'g();') },
      }),
      await testParsers(),
    );
    expect(result.findings.map((f) => f.location?.path)).toEqual(['src/to.ts']);
  });

  /** Where the issues point when the change deletes, keeps (base and head texts) and adds files. */
  async function moved(o: {
    deleted: Record<string, string>;
    kept?: Record<string, readonly string[]>;
    added?: Record<string, string>;
  }) {
    const kept = Object.entries(o.kept ?? {});
    const added = o.added ?? {};
    const result = await guardFindings(
      sides({
        changes: [
          ...Object.keys(o.deleted).map((path) => ({ status: 'D' as const, path, from: null })),
          ...kept.map(([path]) => ({ status: 'M' as const, path, from: null })),
          ...Object.keys(added).map((path) => ({ status: 'A' as const, path, from: null })),
        ],
        headFiles: new Set([...kept.map(([path]) => path), ...Object.keys(added)]),
        base: {
          ...o.deleted,
          ...Object.fromEntries(kept.map(([p, texts]) => [p, texts[0] ?? ''])),
        },
        head: { ...added, ...Object.fromEntries(kept.map(([p, texts]) => [p, texts[1] ?? ''])) },
      }),
      await testParsers(),
    );
    return result.findings.map((f) => [f.location?.path, f.location?.startLine]);
  }

  const fn = (name: string, ...body: string[]) =>
    rows(`export function ${name}(): void {`, ...body, '}');
  const disable = '  // eslint-disable-next-line no-console';

  it("a deleted file's marker over other code in a kept file is new (Ruling PF32)", async () => {
    const reported = await moved({
      deleted: { 'src/old.ts': fn('old', disable, "  console.log('old');") },
      kept: { 'src/keep.ts': [fn('keep'), fn('keep', disable, '  console.log(token);')] },
    });
    expect(reported).toEqual([['src/keep.ts', 2]]);
  });

  it("a file the change adds still takes a deleted file's marker by its text alone", async () => {
    const reported = await moved({
      deleted: { 'src/old.ts': fn('old', disable, "  console.log('old');") },
      added: { 'src/fresh.ts': fn('fresh', disable, '  console.log(token);') },
    });
    expect(reported).toEqual([]);
  });

  it('an annotation moved with its method into a kept file is not new', async () => {
    const annotated = ['  @SuppressWarnings("unchecked")', '  void read() {}'];
    const reported = await moved({
      deleted: { 'src/Old.java': rows('class Old {', ...annotated, '}') },
      kept: {
        'src/Keep.java': [rows('class Keep {', '}'), rows('class Keep {', ...annotated, '}')],
      },
    });
    expect(reported).toEqual([]);
  });

  it('a trailing comment brings its code: moved with its line it is not new, on other code it is (Ruling PF32)', async () => {
    const deleted = { 'demo/old.go': go('//nolint:errcheck') };
    const keep = (line: string) => ({
      'demo/keep.go': [
        rows('package demo', '', 'func keep() {', '}'),
        rows('package demo', '', 'func keep() {', line, '}'),
      ],
    });
    expect(await moved({ deleted, kept: keep('\t_ = load() //nolint:errcheck') })).toEqual([]);
    expect(await moved({ deleted, kept: keep('\t_ = save() //nolint:errcheck') })).toEqual([
      ['demo/keep.go', 4],
    ]);
  });

  it('an attribute over two lines moved into a kept file needs the method under it (Ruling PF32)', async () => {
    const wrapped = ['  [SuppressMessage("Design", "CA1031",', '    Justification = "logged")]'];
    const deleted = { 'src/Old.cs': rows('class Old {', ...wrapped, '  void Run() {}', '}') };
    const keep = (method: string) => ({
      'src/Keep.cs': [rows('class Keep {', '}'), rows('class Keep {', ...wrapped, method, '}')],
    });
    expect(await moved({ deleted, kept: keep('  void Run() {}') })).toEqual([]);
    expect(await moved({ deleted, kept: keep('  void Other() {}') })).toEqual([['src/Keep.cs', 2]]);
  });

  /** A C# class with the lines given as its body, before and after the change. */
  const csClass = (name: string, ...body: string[]) => rows(`static class ${name} {`, ...body, '}');

  it('an attribute moved with its method into a kept file is not new when the method became private (Ruling PF33)', async () => {
    const attribute = '  [SuppressMessage("Design", "CA1031", Justification = "logged")]';
    const reported = await moved({
      deleted: { 'src/Old.cs': csClass('Old', attribute, '  internal static void Foo(int a) {}') },
      kept: {
        'src/Keep.cs': [
          csClass('Keep'),
          csClass('Keep', attribute, '  private static void Foo(int a) {}'),
        ],
      },
    });
    expect(reported).toEqual([]);
  });

  it('a range marker moved with its next line into a kept file is new (Ruling PF33)', async () => {
    const range = ['/* eslint-disable no-console */', "import { log } from './log';"];
    const reported = await moved({
      deleted: { 'src/old.ts': rows(...range, 'log(1);') },
      kept: { 'src/keep.ts': [rows(range[1] ?? '', 'log(2);'), rows(...range, 'log(2);')] },
    });
    expect(reported).toEqual([['src/keep.ts', 1]]);
  });

  it.each([
    ['a comment line', (code: string) => [disable, '  // remove with the next release', code]],
    ['a brace', (code: string) => [disable, '  {', `  ${code}`, '  }']],
  ])(
    'a line marker over %s is read through to the code under it (Ruling PF33)',
    async (_shape, body) => {
      const deleted = { 'src/old.ts': fn('old', ...body('  console.log(load());')) };
      const keep = (code: string) => ({ 'src/keep.ts': [fn('keep'), fn('keep', ...body(code))] });
      expect(await moved({ deleted, kept: keep('  console.log(load());') })).toEqual([]);
      expect(await moved({ deleted, kept: keep('  console.log(token);') })).toEqual([
        ['src/keep.ts', 2],
      ]);
    },
  );

  it('a stack of two attributes moved with its method into a kept file is not new; over another method it is (Ruling PF33)', async () => {
    const stack = [
      '  [SuppressMessage("Design", "CA1031")]',
      '  [SuppressMessage("Style", "IDE0060")]',
    ];
    const deleted = {
      'src/Old.cs': csClass('Old', ...stack, '  internal static void Foo(int a) {}'),
    };
    const keep = (method: string) => ({
      'src/Keep.cs': [csClass('Keep'), csClass('Keep', ...stack, method)],
    });
    expect(await moved({ deleted, kept: keep('  private static void Foo(int a) {}') })).toEqual([]);
    expect(await moved({ deleted, kept: keep('  private static void Bar(string b) {}') })).toEqual([
      ['src/Keep.cs', 2],
    ]);
  });

  it('a SuppressMessage with a Scope and a Target moved into a kept file is new (Ruling PF33)', async () => {
    const using = 'using System.Diagnostics.CodeAnalysis;';
    const global =
      '[assembly: SuppressMessage("Design", "CA1031", Scope = "member", Target = "~M:Demo.Worker.Run")]';
    const reported = await moved({
      deleted: { 'src/OldSuppressions.cs': rows(using, '', global) },
      kept: { 'src/Suppressions.cs': [rows(using), rows(using, '', global)] },
    });
    expect(reported).toEqual([['src/Suppressions.cs', 3]]);
  });

  it('a gitleaks:allow moved into a kept prose file needs the words before it, comments included (Ruling PF33)', async () => {
    const line = (value: string) => `Run demo # with ${value} gitleaks:allow`;
    const deleted = { 'docs/old.md': rows('# Old', '', line('DEMO-KEY-1')) };
    const keep = (value: string) => ({
      'docs/keep.md': [rows('# Keep'), rows('# Keep', '', line(value))],
    });
    expect(await moved({ deleted, kept: keep('DEMO-KEY-1') })).toEqual([]);
    expect(await moved({ deleted, kept: keep('OTHER-VALUE-XYZ') })).toEqual([['docs/keep.md', 3]]);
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

describe('a type change is read from its git modes (Rulings P55, P56)', () => {
  it('a link replaced by a regular file with a new suppression marker reports the marker', async () => {
    const result = await guardFindings(
      sides({
        changes: [{ status: 'T', path: 'app/x.ts', from: null, headRegular: true }],
        headFiles: new Set(['app/x.ts']),
        head: { 'app/x.ts': `${COMMENT}\nconsole.log(1);\n` },
      }),
      await testParsers(),
    );
    expect(result.findings).toEqual([
      expect.objectContaining({
        ruleId: 'suppression-added',
        location: expect.objectContaining({ path: 'app/x.ts' }),
      }),
    ]);
  });

  it('a test file replaced by a link on a checkout without symlink support gives no finding in 0.19', async () => {
    const repo = tmp();
    initRepo(repo);
    gitSync(repo, 'config', 'core.symlinks', 'false');
    writeTree(repo, { 'src/a.spec.ts': SPEC, 'target.ts': 'x\n' });
    const base = commitAll(repo, 'base');
    // The head makes the test file a link. Git for Windows writes a link as a regular file that
    // holds the link's target.
    const blob = gitSync(repo, 'rev-parse', ':target.ts');
    gitSync(repo, 'update-index', '--cacheinfo', `120000,${blob},src/a.spec.ts`);
    writeTree(repo, { 'src/a.spec.ts': '../target.ts' });
    const root = repo;
    const settings = settingsFor(root);
    const pass = await runGuardPass({
      git: createGit(root, GIT_TEST_ENV),
      root,
      scm: scm({
        mergeRequest: MR,
        baseline: { revision: base, kind: 'merge_base', status: 'ok' },
      }),
      settings,
      env: {},
      files: [{ path: 'src/a.spec.ts' }, { path: 'target.ts' }] as ScopeFile[],
      ranEngines: new Set<string>(),
      serverVersion: null,
      parsers: await testParsers(),
    });
    expect(pass?.engine.status).toBe('ok');
    expect(pass?.warnings).toEqual([]);
    // The tests it held are test-removed's, which 0.19 leaves out (Rulings PF21, PF30). The modes
    // are read in git.test.ts, and the finding's text in "a test file that leaves protection".
    expect(pass?.findings).toEqual([]);
  });
});
