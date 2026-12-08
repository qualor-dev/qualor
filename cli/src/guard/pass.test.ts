import { rmSync } from 'node:fs';
import { join } from 'node:path';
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
import { readGuardChanges, readTextsAt, removalHunks } from './git';
import {
  allGuardFindings,
  guardFindings,
  maskGuardFindings,
  runGuardPass,
  type GuardSides,
} from './pass';
import { NO_TEXT, type FileText, type GuardChange, type NoText } from './types';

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
    skippedForConfiguration: new Set<string>(),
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
      skippedForConfiguration: new Set<string>(),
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

/** A fixture file as the readers return it: a string is its text, and an absent file is missing. */
function fileText(file: string | NoText | undefined): FileText {
  if (file === undefined) return NO_TEXT.missing;
  return typeof file === 'string' ? { text: file } : file;
}

function sides(
  over: Partial<GuardSides> & {
    base?: Record<string, string | NoText>;
    head?: Record<string, string | NoText>;
  },
): GuardSides {
  const read = (files: Record<string, string | NoText> | undefined) => (paths: readonly string[]) =>
    Promise.resolve(new Map(paths.map((p) => [p, fileText(files?.[p])] as const)));
  const { configs } = guardConfigs({ baseText: null, headText: null, baseReadable: true, env: {} });
  const baseTexts = read(over.base);
  const headTexts = read(over.head);
  return {
    changes: [],
    configs,
    configPath: 'qualor.yml',
    headFiles: new Set<string>(),
    ranEngines: new Set<string>(),
    skippedForConfiguration: new Set<string>(),
    dependenciesInstalled: true,
    env: {},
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
        base: { 'src/__tests__/logo.png': NO_TEXT.binary },
        head: { 'src/__tests__/logo.png': NO_TEXT.binary },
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
        base: { 'src/a.ts': NO_TEXT.too_large },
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

/** The shipped rules' findings over one edited test file, `src/a.spec.ts`: rule, message, line. */
async function shipped(base: string, head: string) {
  const result = await guardFindings(
    sides({
      changes: [{ status: 'M', path: 'src/a.spec.ts', from: null }],
      headFiles: new Set(['src/a.spec.ts']),
      base: { 'src/a.spec.ts': base },
      head: { 'src/a.spec.ts': head },
    }),
    await testParsers(),
  );
  return result.findings.map((f) => [f.ruleId, f.message, f.location?.startLine]);
}

describe('a .todo callee with a callback switches tests off (Ruling V30)', () => {
  it('a test turned into it.todo with its callback is reported', async () => {
    const head = SPEC.replace("it('subtracts'", "it.todo('subtracts'");
    expect(await shipped(SPEC, head)).toEqual([
      ['test-skipped', 'This change switches off the test “subtracts” (`it.todo`).', 4],
    ]);
  });

  it('a suite turned into describe.todo reports its tests', async () => {
    const suite = (callee: string) => `${callee}('math', () => {\n${SPEC}});\n`;
    expect(await shipped(suite('describe'), suite('describe.todo'))).toEqual([
      [
        'test-skipped',
        'This change switches off the tests “math › adds” and “math › subtracts” (`describe.todo`).',
        2,
      ],
    ]);
  });

  it('an it.todo added with no callback reports nothing', async () => {
    expect(await shipped(SPEC, `${SPEC}it.todo('multiplies');\n`)).toEqual([]);
  });
});

describe('a test whose body is one string (M5)', () => {
  it('renamed, edited inside its string and switched off, it is reported', async () => {
    const test = (callee: string, title: string, total: string) =>
      [
        `${callee}('${title}', () =>`,
        '  snapshot(`',
        '    Invoice 7',
        `    Total: ${total}`,
        '    Paid: no',
        '    Due: in 30 days',
        '  `));',
        '',
      ].join('\n');
    expect(
      await shipped(
        test('it', 'renders the summary', '120'),
        test('it.skip', 'prints totals', '125'),
      ),
    ).toEqual([
      ['test-skipped', 'This change switches off the test “prints totals” (`it.skip`).', 1],
    ]);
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
          head: { 'src/a.spec.ts': NO_TEXT[skip] },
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
        head: { 'src/b.spec.ts': NO_TEXT.binary },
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
        base: { 'src/a.spec.ts': NO_TEXT.binary },
        head: { 'src/a.spec.ts': NO_TEXT.binary },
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

// The readers once returned why a file had no text as a string, so a file whose whole text was
// that word read as skipped. A scan reads its merge base from git objects, its head from disk.
describe('a file whose whole text is a word the readers once used for a skip', () => {
  async function scanOf(
    base: Record<string, string>,
    head: Record<string, string>,
    files: readonly string[],
  ) {
    const repo = tmp();
    initRepo(repo);
    writeTree(repo, base);
    const revision = commitAll(repo, 'base');
    writeTree(repo, head);
    return runGuardPass({
      git: createGit(repo, GIT_TEST_ENV),
      root: repo,
      scm: scm({ mergeRequest: MR, baseline: { revision, kind: 'merge_base', status: 'ok' } }),
      settings: settingsFor(repo),
      env: {},
      files: files.map((path) => ({ path })) as ScopeFile[],
      ranEngines: new Set<string>(),
      skippedForConfiguration: new Set<string>(),
      serverVersion: null,
      parsers: await testParsers(),
    });
  }

  it('is text at the merge base: the marker a change adds to it is reported', async () => {
    const pass = await scanOf(
      { 'src/a.ts': 'binary', 'src/b.ts': 'missing' },
      { 'src/a.ts': '// @ts-ignore\nbinary', 'src/b.ts': '// @ts-ignore\nmissing' },
      ['src/a.ts', 'src/b.ts'],
    );
    expect(pass?.warnings).toEqual([]);
    expect(
      pass?.findings.map((f) => `${f.location?.path}:${f.location?.startLine} ${f.message}`),
    ).toEqual([
      'src/a.ts:1 This change adds a comment that hides findings: `@ts-ignore`.',
      'src/b.ts:1 This change adds a comment that hides findings: `@ts-ignore`.',
    ]);
  });

  it('is text at the head: a test file is read, and a .gitignore takes files out of the scan', async () => {
    const pass = await scanOf(
      { 'src/a.spec.ts': SPEC, '.gitignore': '*.log\n', 'binary/x.ts': 'export const x = 1;\n' },
      { 'src/a.spec.ts': 'binary', '.gitignore': 'binary' },
      ['src/a.spec.ts'],
    );
    // Neither file is skipped as binary.
    expect(pass?.warnings).toEqual([]);
    expect(pass?.findings.map((f) => f.message)).toEqual([
      'This change narrows the analysis: `.gitignore` now takes `binary/x.ts` out of the scan.',
    ]);
  });

  it('a qualor.yml whose whole text is `skipped` is parsed, not taken for one that cannot be read', async () => {
    const pass = await scanOf({ 'qualor.yml': 'skipped' }, {}, []);
    expect(pass?.warnings).toEqual([
      {
        code: 'GUARD_BASE_CONFIG_UNREADABLE',
        message: "the merge base's qualor.yml could not be read: the top level must be a mapping",
        count: 1,
      },
      {
        code: 'GUARD_HEAD_CONFIG_UNREADABLE',
        message: "the head's qualor.yml could not be read: the top level must be a mapping",
        count: 1,
      },
    ]);
  });
});

describe('suppressions in prose, moved between files or copied (Rulings PF17, PF20, PF40)', () => {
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

  it('an annotation moved from a deleted file into an added file is new, like one written there (Ruling PF40)', async () => {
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
          'This change adds 2 markers that hide findings: `@SuppressWarnings("unchecked")` and `@SuppressWarnings("rawtypes")`.',
        location: { path: 'src/Fresh.java', startLine: 2 },
      }),
    ]);
  });

  it('reads no deleted file for its markers (Ruling PF40)', async () => {
    const over = sides({
      changes: [
        { status: 'D', path: 'src/old.ts', from: null },
        { status: 'A', path: 'src/fresh.ts', from: null },
      ],
      headFiles: new Set(['src/fresh.ts']),
      base: { 'src/old.ts': rows('// @ts-ignore', 'f();') },
      head: { 'src/fresh.ts': rows('// @ts-ignore', 'f();') },
    });
    const texts = vi.fn(over.texts);
    const result = await guardFindings({ ...over, texts }, await testParsers());
    expect(result.findings.map((f) => f.location?.path)).toEqual(['src/fresh.ts']);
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
    '%s gaining gitleaks:allow is reported, as a marker of those words alone (Ruling PF41)',
    async (file) => {
      const result = await guardFindings(prose(file, allow), await testParsers());
      expect(result.findings).toEqual([
        expect.objectContaining({
          ruleId: 'suppression-added',
          message: 'This change adds a marker that hides findings: `gitleaks:allow`.',
          location: { path: file, startLine: 3 },
        }),
      ]);
    },
  );

  it('a prose line whose words around a kept gitleaks:allow change is a line it hides, edited (Rulings PF41, PF47)', async () => {
    const file = 'docs/setup.md';
    const edit = [
      rows('Sample settings', allow),
      rows('Sample settings', 'In short: gitleaks:allow keeps a sample line out.'),
    ];
    const result = await guardFindings(edited({ [file]: edit }), await testParsers());
    expect(result.findings).toEqual([
      expect.objectContaining({
        ruleId: 'suppression-added',
        message: 'This change edits a line where a marker hides findings: `gitleaks:allow`.',
        location: { path: file, startLine: 2 },
      }),
    ]);
  });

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
});

describe('markers edited in place or moved into another file (Rulings PF29, PF31 to PF34, PF37, PF38, PF40)', () => {
  const rows = (...lines: string[]): string => `${lines.join('\n')}\n`;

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

  it('a nosec list is read only when it holds gosec ids alone (I1)', async () => {
    const file = (from: string, to: string) => ({ 'demo/run.go': [go(from), go(to)] });
    expect(await found(file('// #nosec G104 G304', '// #nosec G104'))).toEqual([]);
    // gosec reads no id in `G10`, so the narrowed comment hides every rule.
    expect(await found(file('// #nosec G104 G10', '// #nosec G10'))).toEqual([['demo/run.go', 4]]);
    // Only Bandit's own table tells its ids: `B999` drops out, and the comment hides every test.
    const py = (comment: string) => rows('import subprocess', `run(command)  ${comment}`);
    const bandit = [py('# nosec B602 B999'), py('# nosec B999')];
    expect(await found({ 'src/demo.py': bandit })).toEqual([['src/demo.py', 2]]);
  });

  it('RuboCop reads `all` only as the whole list (I2)', async () => {
    const rb = (comment: string) => rows('def run', `  x = 1 ${comment}`, 'end');
    const file = (from: string, to: string) => ({ 'lib/demo.rb': [rb(from), rb(to)] });
    expect(await found(file('# rubocop:disable all', '# rubocop:disable Metrics/AbcSize'))).toEqual(
      [],
    );
    expect(
      await found(
        file('# rubocop:disable Style/DemoCop, all', '# rubocop:disable Metrics/AbcSize'),
      ),
    ).toEqual([['lib/demo.rb', 2]]);
  });

  it('a Java annotation that names fewer warnings is not new; one that names more is', async () => {
    const both = java('@SuppressWarnings({"unchecked", "rawtypes"})');
    const one = java('@SuppressWarnings("unchecked")');
    expect(await found({ 'src/Demo.java': [both, one] })).toEqual([]);
    expect(await found({ 'src/Demo.java': [one, both] })).toEqual([['src/Demo.java', 2]]);
  });

  const kotlin = (top: string[], field: string[], method: string[]) =>
    rows(
      ...top,
      'package demo',
      '',
      'class Demo {',
      ...field,
      '  val size: Int = 1',
      ...method,
      '  fun run(unused: Int) {}',
      '}',
    );

  it.each([
    [
      '@file:Suppress("UNUSED_PARAMETER")',
      kotlin(['@file:Suppress("UNUSED_PARAMETER")'], [], []),
      1,
    ],
    [
      '@file:[Suppress("MagicNumber") JvmName("DemoKt")]',
      kotlin(['@file:[Suppress("MagicNumber") JvmName("DemoKt")]'], [], []),
      1,
    ],
    ['@get:[Suppress("MagicNumber")]', kotlin([], ['  @get:[Suppress("MagicNumber")]'], []), 4],
    ['@[Suppress("UNUSED_PARAMETER")]', kotlin([], [], ['  @[Suppress("UNUSED_PARAMETER")]']), 5],
    // The control: a plain annotation was read before too.
    ['@Suppress("UNUSED_PARAMETER")', kotlin([], [], ['  @Suppress("UNUSED_PARAMETER")']), 5],
  ])('a Kotlin `%s` added is reported (Ruling PF42)', async (text, head, line) => {
    const base = kotlin([], [], []);
    const result = await guardFindings(
      edited({ 'src/Demo.kt': [base, head] }),
      await testParsers(),
    );
    expect(result.findings).toEqual([
      expect.objectContaining({
        ruleId: 'suppression-added',
        message: `This change adds an annotation that hides findings: \`${text}\`.`,
        location: { path: 'src/Demo.kt', startLine: line },
      }),
    ]);
  });

  it('a Kotlin @Suppress narrowed in place hides nothing new; given the file as its target, it is new (Ruling PF42)', async () => {
    const fn = (annotation: string) => rows(annotation, 'fun run(unused: Int, spare: Int) {}');
    const both = fn('@Suppress("UNUSED_PARAMETER", "MagicNumber")');
    expect(await found({ 'src/Demo.kt': [both, fn('@Suppress("UNUSED_PARAMETER")')] })).toEqual([]);
    // A use-site target is part of the directive (Ruling PF31): the same words reach the whole file.
    expect(
      await found({ 'src/Demo.kt': [both, fn('@file:Suppress("UNUSED_PARAMETER")')] }),
    ).toEqual([['src/Demo.kt', 1]]);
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

  it('a nolint moved from the end of its line to a line of its own, over new code, is new (Ruling PF37)', async () => {
    const after = rows(
      'package demo',
      '',
      'func run() {',
      '\t//nolint:errcheck',
      '\tfor _, f := range files {',
      '\t\tf.Close()',
      '\t}',
      '}',
    );
    expect(await found({ 'demo/run.go': [go('//nolint:errcheck,gosec'), after] })).toEqual([
      ['demo/run.go', 4],
    ]);
  });

  it('a noqa rewritten in place as a file-wide `ruff: noqa` is new (Ruling PF37)', async () => {
    const file = (line: string) => rows('import os', line, 'print(os.sep)');
    const edit = [file('x = 1  # noqa: E501, W291'), file('# ruff: noqa: E501')];
    expect(await found({ 'src/demo.py': edit })).toEqual([['src/demo.py', 2]]);
  });

  /** A C# attribute over a top-level type. */
  const csType = (attribute: string) => rows(attribute, 'class Demo {}');

  it('a C# attribute given an assembly target in place is new (Ruling PF37)', async () => {
    const edit = [
      csType('[SuppressMessage("Design", "CA1062", Justification = "a")]'),
      csType('[assembly: SuppressMessage("Design", "CA1062", Justification = "b")]'),
    ];
    expect(await found({ 'src/Demo.cs': edit })).toEqual([['src/Demo.cs', 1]]);
  });

  it('a noqa given a `ruff:` prefix, its words the same, is new (Ruling PF45)', async () => {
    const file = (comment: string) => rows('import os', `PATH = os.sep  ${comment}`);
    const edit = [file('# noqa: E501'), file('# ruff: noqa: E501')];
    const result = await guardFindings(edited({ 'src/demo.py': edit }), await testParsers());
    expect(result.findings).toEqual([
      expect.objectContaining({
        message: 'This change adds a comment that hides findings: `ruff: noqa: E501`.',
        location: { path: 'src/demo.py', startLine: 2 },
      }),
    ]);
  });

  it('a C# attribute given an assembly target, its words the same, is new (Ruling PF45)', async () => {
    const attribute = 'SuppressMessage("Design", "CA1062")';
    const edit = [csType(`[${attribute}]`), csType(`[assembly: ${attribute}]`)];
    const result = await guardFindings(edited({ 'src/Demo.cs': edit }), await testParsers());
    expect(result.findings).toEqual([
      expect.objectContaining({
        message: `This change adds an attribute that hides findings: \`[assembly: ${attribute}]\`.`,
        location: { path: 'src/Demo.cs', startLine: 1 },
      }),
    ]);
  });

  it('a C# attribute whose justification changed hides nothing new (Ruling PF37)', async () => {
    const edit = [
      csType('[SuppressMessage("Design", "CA1062", Justification = "a")]'),
      csType('[SuppressMessage("Design", "CA1062", Justification = "b")]'),
    ];
    expect(await found({ 'src/Demo.cs': edit })).toEqual([]);
  });

  it('`gitleaks: allow`, which Gitleaks ignores, is no marker: written as `gitleaks:allow` it is new (Rulings PF37, PF41)', async () => {
    const file = (comment: string) => rows('import os', `token = "not-a-secret" # ${comment}`);
    const edit = [file('gitleaks: allow'), file('gitleaks:allow')];
    expect(await found({ 'src/config.py': edit })).toEqual([['src/config.py', 2]]);
    // Added on its own, it is no finding (M8).
    expect(await found({ 'src/config.py': [file('a value'), file('gitleaks: allow')] })).toEqual(
      [],
    );
  });

  it.each([
    ['gitleaks:allowed', '// gitleaks:allowed'],
    ['gitleaks:allowlist', '// gitleaks:allowlist'],
    ['xgitleaks:allow', '// xgitleaks:allow'],
    ['a string on a code line', 'const hint = "gitleaks:allow";'],
  ])(
    '%s, which Gitleaks honours, added to a code file is new (Ruling PF41)',
    async (_label, added) => {
      const file = (extra: string) => rows('export const token = "not-a-secret";', extra);
      const result = await guardFindings(
        edited({ 'src/config.ts': [file(''), file(added)] }),
        await testParsers(),
      );
      expect(result.findings).toEqual([
        expect.objectContaining({
          message: 'This change adds a marker that hides findings: `gitleaks:allow`.',
          location: { path: 'src/config.ts', startLine: 2 },
        }),
      ]);
    },
  );

  it('`// lint: ignore`, which staticcheck ignores, does not cover `//lint:ignore` (Ruling PF37)', async () => {
    // The directive is written another way, and so is the comment opener.
    const edit = [go('// lint: ignore SA1019 reason'), go('//lint:ignore SA1019 reason')];
    expect(await found({ 'demo/run.go': edit })).toEqual([['demo/run.go', 4]]);
  });

  it('a `lint:ignore` after `// `, which staticcheck ignores, does not cover one after `//` (Ruling PF37)', async () => {
    // The same directive and rule with a new reason: only the text before the marker differs.
    const edit = [go('// lint:ignore SA1019 old reason'), go('//lint:ignore SA1019 new reason')];
    expect(await found({ 'demo/run.go': edit })).toEqual([['demo/run.go', 4]]);
  });

  it('an ESLint directive that does not open its comment does not cover one that does (Ruling PF37)', async () => {
    const edit = [
      ts('// note: eslint-disable-next-line no-console, no-alert'),
      ts('// eslint-disable-next-line no-console'),
    ];
    expect(await found({ 'src/run.ts': edit })).toEqual([['src/run.ts', 2]]);
  });

  /** A C# attribute list whose opening line is `opener`, over a top-level type. */
  const csList = (opener: string, justification: string) =>
    rows(
      opener,
      `    SuppressMessage("Design", "CA1062", Justification = "${justification}")]`,
      'class Demo {}',
    );

  it('an attribute list given an assembly target on the line above its attribute is new (Ruling PF38)', async () => {
    const edit = [csList('[', 'a'), csList('[assembly:', 'b')];
    expect(await found({ 'src/Demo.cs': edit })).toEqual([['src/Demo.cs', 2]]);
  });

  it('an attribute edited on a later line of its list, the earlier lines unchanged, hides nothing new (Ruling PF38)', async () => {
    const edit = [csList('[', 'a'), csList('[', 'b')];
    expect(await found({ 'src/Demo.cs': edit })).toEqual([]);
  });

  /** A block comment whose first line is `opener` and whose second line holds `directive`. */
  const block = (opener: string, directive: string) =>
    rows(opener, `   ${directive} */`, "console.log('x');");

  it('a block comment that drops the words before its directive on the line above is new (Ruling PF38)', async () => {
    const edit = [
      block('/* note:', 'eslint-disable no-console, no-alert'),
      block('/*', 'eslint-disable no-console'),
    ];
    expect(await found({ 'src/run.ts': edit })).toEqual([['src/run.ts', 2]]);
  });

  it('a directive narrowed on a later line of a block comment, the earlier lines unchanged, hides nothing new (Ruling PF38)', async () => {
    const edit = [
      block('/*', 'eslint-disable no-console, no-alert'),
      block('/*', 'eslint-disable no-console'),
    ];
    expect(await found({ 'src/run.ts': edit })).toEqual([]);
  });

  /** An SCSS file, read line by line: two lines of comments over one rule. */
  const scss = (first: string, second: string) => rows(first, second, 'a { color: #fff; }');

  it('in a file read line by line, a directive on a later line of a block comment is new when narrowed (Ruling PF44)', async () => {
    const edit = [
      scss('/* note:', '   stylelint-disable color-no-hex, max-nesting-depth */'),
      scss('/*', '   stylelint-disable color-no-hex */'),
    ];
    expect(await found({ 'src/demo.scss': edit })).toEqual([['src/demo.scss', 2]]);
    // The first line unchanged does not help: the line starts inside the comment.
    const kept = [
      scss('/*', '   stylelint-disable color-no-hex, max-nesting-depth */'),
      scss('/*', '   stylelint-disable color-no-hex */'),
    ];
    expect(await found({ 'src/demo.scss': kept })).toEqual([['src/demo.scss', 2]]);
  });

  it('in a file read line by line, a directive with its own opener inside a comment opened above is new when narrowed (Ruling PF44)', async () => {
    const edit = [
      scss('/* note:', '/* stylelint-disable color-no-hex, max-nesting-depth */'),
      scss('/* note: */', '/* stylelint-disable color-no-hex */'),
    ];
    expect(await found({ 'src/demo.scss': edit })).toEqual([['src/demo.scss', 2]]);
    // Outside any comment, a narrowed directive hides nothing new.
    const outside = [
      scss('/* note: */', '/* stylelint-disable color-no-hex, max-nesting-depth */'),
      scss('/* note: */', '/* stylelint-disable color-no-hex */'),
    ];
    expect(await found({ 'src/demo.scss': outside })).toEqual([]);
  });

  it('in YAML or a Dockerfile, a glob above a narrowed directive opens no block comment: it hides nothing new (Ruling PF48)', async () => {
    const workflow = (marker: string) =>
      rows('on:', '  push:', "    paths: ['docs/**']", 'jobs:', `  a: { run: make } # ${marker}`);
    const yaml = [workflow('nosemgrep: rule-a, rule-b'), workflow('nosemgrep: rule-a')];
    expect(await found({ '.github/workflows/ci.yml': yaml })).toEqual([]);
    const dockerfile = (marker: string) =>
      rows('FROM node:24', 'COPY src/* ./', `RUN make # ${marker}`);
    const wide = dockerfile('nosemgrep: rule-a, rule-b');
    const narrow = dockerfile('nosemgrep: rule-a');
    expect(await found({ Dockerfile: [wide, narrow] })).toEqual([]);
    // Widened, it is new.
    expect(await found({ Dockerfile: [narrow, wide] })).toEqual([['Dockerfile', 3]]);
  });

  it('in a kind not known to lack block comments, a directive on a later line of one is new when narrowed (Ruling V35)', async () => {
    const rust = (first: string, second: string) => rows(first, second, 'fn main() {}');
    const edit = [
      rust('/* note:', '   nosemgrep: rule-a, rule-b */'),
      rust('/*', '   nosemgrep: rule-a */'),
    ];
    expect(await found({ 'src/main.rs': edit })).toEqual([['src/main.rs', 2]]);
    expect(await found({ 'src/main.unknown': edit })).toEqual([['src/main.unknown', 2]]);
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

  it('a marker moved word for word with its code from a deleted file into a kept file is new (Ruling PF34)', async () => {
    const run = fn('run', disable, '  console.log(load());');
    const reported = await moved({
      deleted: { 'src/old.ts': run },
      kept: { 'src/keep.ts': [fn('keep'), fn('keep') + run] },
    });
    expect(reported).toEqual([['src/keep.ts', 4]]);
  });

  it('a marker moved word for word with its code from a deleted file into a renamed file is new (Ruling PF34)', async () => {
    const run = fn('run', disable, '  console.log(load());');
    const result = await guardFindings(
      sides({
        changes: [
          { status: 'D', path: 'src/old.ts', from: null },
          { status: 'R', path: 'src/kept.ts', from: 'src/keep.ts' },
        ],
        headFiles: new Set(['src/kept.ts']),
        base: { 'src/old.ts': run, 'src/keep.ts': fn('keep') },
        head: { 'src/kept.ts': fn('keep') + run },
      }),
      await testParsers(),
    );
    expect(result.findings.map((f) => [f.location?.path, f.location?.startLine])).toEqual([
      ['src/kept.ts', 4],
    ]);
  });

  it('a marker moved from a deleted file into an added file is new, over other code too (Ruling PF40)', async () => {
    // The probe of the final review (I6): a blanket disable of a deleted file lands over new code.
    const blanket = await moved({
      deleted: { 'gen/old.js': rows('/* eslint-disable */', 'module.exports = 1;') },
      added: { 'src/fresh.ts': rows('/* eslint-disable */', 'export const v = run(input);') },
    });
    expect(blanket).toEqual([['src/fresh.ts', 1]]);
    const same = await moved({
      deleted: { 'src/old.ts': fn('old', disable, "  console.log('old');") },
      added: { 'src/fresh.ts': fn('old', disable, "  console.log('old');") },
    });
    expect(same).toEqual([['src/fresh.ts', 2]]);
  });

  it('a file git pairs as a rename, its marker unchanged, reports nothing (Ruling PF40)', async () => {
    const run = fn('run', disable, '  console.log(load());');
    const result = await guardFindings(
      sides({
        changes: [{ status: 'R', path: 'src/new.ts', from: 'src/old.ts' }],
        headFiles: new Set(['src/new.ts']),
        base: { 'src/old.ts': run },
        head: { 'src/new.ts': run },
      }),
      await testParsers(),
    );
    expect(result.findings).toEqual([]);
  });
});

describe('a marker that hides one line, kept on an edited line or moved (Ruling PF47)', () => {
  const rows = (...lines: string[]): string => `${lines.join('\n')}\n`;
  /** Where each issue points and what it says. */
  const statements = async (files: Record<string, readonly string[]>) =>
    (await guardFindings(edited(files), await testParsers())).findings.map(
      (f) => `${f.location?.path}:${f.location?.startLine} ${f.message}`,
    );
  const go = (line: string) => rows('package demo', '', 'func run() {', `\t${line}`, '}');

  it('a gitleaks:allow kept on a line whose code the change edits is reported', async () => {
    const file = (value: string) => rows('import os', `TOKEN = "${value}"  # gitleaks:allow`);
    expect(await statements({ 'src/config.py': [file('placeholder'), file('changed')] })).toEqual([
      'src/config.py:2 This change edits a line where a marker hides findings: `gitleaks:allow`.',
    ]);
  });

  it('a gitleaks:allow moved onto another line of its file is reported', async () => {
    const before = rows('A = "a"  # gitleaks:allow', 'B = "b"', 'C = "c"', 'D = "d"');
    const after = rows('A = "a"', 'B = "b"', 'C = "c"', 'D = "d"  # gitleaks:allow');
    expect(await statements({ 'src/config.py': [before, after] })).toEqual([
      'src/config.py:4 This change moves a marker that hides findings onto another line: `gitleaks:allow`.',
    ]);
  });

  it('a noqa on an edited line, and an eslint-disable-next-line over one, are reported', async () => {
    const py = (value: number) => rows('import os', `PATH = os.sep * ${value}  # noqa: E501`);
    const ts = (text: string) =>
      rows(
        'export function run(): void {',
        '  // eslint-disable-next-line no-console',
        `  console.log('${text}');`,
        '}',
      );
    expect(
      await statements({ 'src/demo.py': [py(1), py(2)], 'src/run.ts': [ts('a'), ts('b')] }),
    ).toEqual([
      'src/demo.py:2 This change edits a line where a comment hides findings: `noqa: E501`.',
      'src/run.ts:2 This change edits a line where a comment hides findings: `eslint-disable-next-line no-console`.',
    ]);
  });

  it('a line shifted by edits elsewhere is not reported; one whose blanks changed inside, or whose indentation changed, is (Ruling V48)', async () => {
    const py = [
      rows('import os', 'PATH = os.sep  # noqa: E501', 'TOKEN = "x"  # gitleaks:allow'),
      rows(
        'import os',
        '',
        'import sys',
        'PATH  =  os.sep    # noqa: E501',
        'TOKEN = "x"  # gitleaks:allow',
      ),
    ];
    const ts = [
      rows('export function run(): void {', '  // @ts-ignore', '  load(a);', '}'),
      rows(
        'const level = 1;',
        '',
        'export function run(): void {',
        '    // @ts-ignore',
        '    load(a);',
        '}',
      ),
    ];
    expect(await statements({ 'src/demo.py': py, 'src/run.ts': ts })).toEqual([
      'src/demo.py:4 This change edits a line where a comment hides findings: `noqa: E501`.',
      'src/run.ts:4 This change edits a line where a comment hides findings: `@ts-ignore`.',
    ]);
  });

  it('a line shifted by edits elsewhere, or whose blanks changed only at its end or before a trailing marker, is not reported (Ruling V48)', async () => {
    const py = [
      rows('import os', 'PATH = os.sep  # noqa: E501', 'TOKEN = "x"  # gitleaks:allow'),
      rows(
        'import os',
        '',
        'import sys',
        'PATH = os.sep    # noqa: E501',
        'TOKEN = "x" # gitleaks:allow',
      ),
    ];
    const ts = [
      rows('export function run(): void {', '  // @ts-ignore', '  load(a);', '}'),
      rows(
        'const level = 1;',
        '',
        'export function run(): void {',
        '  // @ts-ignore',
        '  load(a);   ',
        '}',
      ),
    ];
    expect(await statements({ 'src/demo.py': py, 'src/run.ts': ts })).toEqual([]);
  });

  it('a blank added or taken out inside a line is reported, beside a symbol too (Rulings V43, V48)', async () => {
    const py = (before: string, after: string) => [
      rows('import os', before),
      rows('import os', after),
    ];
    expect(
      await statements({
        'src/a.py': py('x=1  # noqa', 'x = 1  # noqa'),
        'src/b.py': py('f(a,b)  # noqa', 'f(a, b)  # noqa'),
        'src/c.ts': [
          rows('const o = {a:1}; // eslint-disable-line'),
          rows('const o = { a: 1 }; // eslint-disable-line'),
        ],
        'src/d.py': py('s = "ab cd"  # noqa', 's = "abcd"  # noqa'),
        'src/e.ts': [
          rows('if (x){ run(); } // eslint-disable-line'),
          rows('if (x) { run(); } // eslint-disable-line'),
        ],
        'src/f.ts': [
          rows('run(); // eslint-disable-line'),
          rows('    run(); // eslint-disable-line'),
        ],
      }),
    ).toEqual([
      'src/a.py:2 This change edits a line where a comment hides findings: `noqa`.',
      'src/b.py:2 This change edits a line where a comment hides findings: `noqa`.',
      'src/c.ts:1 This change edits a line where a comment hides findings: `eslint-disable-line`.',
      'src/d.py:2 This change edits a line where a comment hides findings: `noqa`.',
      'src/e.ts:1 This change edits a line where a comment hides findings: `eslint-disable-line`.',
      'src/f.ts:1 This change edits a line where a comment hides findings: `eslint-disable-line`.',
    ]);
  });

  it('a blank edit that changes what code does is reported: in a string, between operators, in Python indentation (Rulings V47, V48)', async () => {
    const block = (top: readonly string[], indent: string) =>
      rows(...top, 'if ready:', '    prepare()', `${indent}run(cmd)  # nosec`);
    const next = (code: string) => rows('// eslint-disable-next-line no-undef', code);
    expect(
      await statements({
        'src/a.py': [
          rows('import os', 'os.system("rm -rf /tmp")  # nosec'),
          rows('import os', 'os.system("rm -rf / tmp")  # nosec'),
        ],
        'src/b.py': [block([], '    '), block(['import os', 'import sys'], '')],
        'src/c.ts': [next('x = a - -b;'), next('x = a --b;')],
        'src/d.py': [block([], '    '), block(['import os', 'import sys'], '    ')],
      }),
    ).toEqual([
      'src/a.py:2 This change edits a line where a comment hides findings: `nosec`.',
      'src/b.py:5 This change edits a line where a comment hides findings: `nosec`.',
      'src/c.ts:1 This change edits a line where a comment hides findings: `eslint-disable-next-line no-undef`.',
    ]);
  });

  it('a pragma: no cover whose line stops opening a block is reported as an edit (Ruling V44)', async () => {
    const before = rows('if DEBUG:  # pragma: no cover', '    run()');
    const after = rows('DEBUG = run()  # pragma: no cover');
    expect(await statements({ 'src/a.py': [before, after] })).toEqual([
      'src/a.py:1 This change edits a line where a comment hides lines from coverage: `pragma: no cover`.',
    ]);
  });

  it('a next-line marker below inserted or deleted lines is reported when the line it hides is edited', async () => {
    const ts = (top: readonly string[], call: string) =>
      rows(
        ...top,
        'export function run(): void {',
        '  // eslint-disable-next-line no-console',
        `  ${call}`,
        '}',
      );
    const consts = ['const a = 1;', 'const b = 2;'];
    expect(
      await statements({
        'src/a.ts': [ts([], "console.log('a');"), ts(consts, "console.log('b');")],
        'src/b.ts': [ts(consts, "console.log('a');"), ts([], "console.log('b');")],
      }),
    ).toEqual([
      'src/a.ts:4 This change edits a line where a comment hides findings: `eslint-disable-next-line no-console`.',
      'src/b.ts:2 This change edits a line where a comment hides findings: `eslint-disable-next-line no-console`.',
    ]);
  });

  it('in a file with CRLF line ends an edit is reported, wider blanks inside a line too; LF to CRLF, or blanks changed at the end of a line, are not', async () => {
    const crlf = (...lines: string[]): string => `${lines.join('\r\n')}\r\n`;
    const comment = ['/* eslint-disable-next-line no-alert --', '   the dialog is the point */'];
    expect(
      await statements({
        'src/a.py': [
          crlf('import os', 'TOKEN = "a"  # gitleaks:allow'),
          crlf('import os', 'TOKEN = "b"  # gitleaks:allow'),
        ],
        'src/b.py': [crlf('import os', 'x = 1  # noqa'), crlf('import os', 'x  =  1    # noqa')],
        'src/c.py': [
          rows('import os', 'PATH = os.sep  # noqa: E501'),
          crlf('import os', 'PATH = os.sep  # noqa: E501'),
        ],
        'src/d.ts': [crlf(...comment, 'alert(a);'), crlf(...comment, 'alert(b);')],
        'src/e.py': [crlf('import os', 'x = 1  # noqa'), crlf('import os', 'x = 1 # noqa')],
        'src/f.ts': [crlf(...comment, 'alert(a);'), crlf(...comment, 'alert(a);  ')],
      }),
    ).toEqual([
      'src/a.py:2 This change edits a line where a marker hides findings: `gitleaks:allow`.',
      'src/b.py:2 This change edits a line where a comment hides findings: `noqa`.',
      'src/d.ts:1 This change edits a line where a comment hides findings: `eslint-disable-next-line no-alert -- the dialog is the point`.',
    ]);
  });

  it('a nolint above a function whose body the change edits is not reported; one on an edited code line is', async () => {
    const above = (body: string) =>
      rows('package demo', '', '//nolint:errcheck', 'func run() {', `\t${body}`, '}');
    expect(await statements({ 'demo/run.go': [above('_ = load()'), above('_ = save()')] })).toEqual(
      [],
    );
    const edit = [go('_ = load() //nolint:errcheck'), go('_ = save() //nolint:errcheck')];
    expect(await statements({ 'demo/run.go': edit })).toEqual([
      'demo/run.go:4 This change edits a line where a comment hides findings: `nolint:errcheck`.',
    ]);
  });

  it('a nolint moved from the end of a code line to a line of its own is not reported (a limit)', async () => {
    const own = rows(
      'package demo',
      '',
      'func run() {',
      '\t//nolint:errcheck',
      '\t_ = load()',
      '}',
    );
    expect(await statements({ 'demo/run.go': [go('_ = load() //nolint:errcheck'), own] })).toEqual(
      [],
    );
  });

  it('a pragma: no cover on a block opener keeps its text identity; on a statement its edited line is reported', async () => {
    const block = (test: string, call: string) =>
      rows(`if ${test}:  # pragma: no cover`, `    ${call}`);
    expect(
      await statements({ 'src/a.py': [block('DEBUG', 'run(1)'), block('VERBOSE', 'run(2)')] }),
    ).toEqual([]);
    const statement = (value: number) => rows(`x = load(${value})  # pragma: no cover`);
    expect(await statements({ 'src/b.py': [statement(1), statement(2)] })).toEqual([
      'src/b.py:1 This change edits a line where a comment hides lines from coverage: `pragma: no cover`.',
    ]);
  });

  it('a file that adds one marker and edits the line of another gives one issue with both statements', async () => {
    const before = rows('import os', 'PATH = os.sep  # noqa: E501');
    const after = rows('import os', 'PATH = os.sep * 2  # noqa: E501', 'NAME = "demo"  # NOSONAR');
    expect(await statements({ 'src/demo.py': [before, after] })).toEqual([
      'src/demo.py:3 This change adds a comment that hides findings: `NOSONAR`. This change edits a line where a comment hides findings: `noqa: E501`.',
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
      'A comment, annotation, attribute or marker that hides findings or takes lines out of coverage is added, moved, or kept on an edited line.',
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
      skippedForConfiguration: new Set<string>(),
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

// The final review's probes, each a change of two real commits read as a replay reads it. The file
// texts are data: nothing runs them.
describe("the final review's probes (Rulings PF40 to PF45)", () => {
  /** Where each issue points and what it says; `null` in `head` deletes the file. */
  async function probe(
    base: Record<string, string>,
    head: Record<string, string | null>,
  ): Promise<string[]> {
    const root = tmp();
    initRepo(root);
    writeTree(root, base);
    const from = commitAll(root, 'base');
    const kept: Record<string, string> = {};
    for (const [file, text] of Object.entries(head)) {
      if (text === null) rmSync(join(root, ...file.split('/')));
      else kept[file] = text;
    }
    writeTree(root, kept);
    const to = commitAll(root, 'head');
    const git = createGit(root, GIT_TEST_ENV);
    const atHead = { ...base, ...head };
    const result = await guardFindings(
      sides({
        changes: await readGuardChanges(git, from, to),
        headFiles: new Set(Object.keys(atHead).filter((file) => atHead[file] !== null)),
        texts: (side, paths) => readTextsAt(git, side === 'base' ? from : to, paths),
        hunks: (paths) => removalHunks(git, from, to, paths),
      }),
      await testParsers(),
    );
    return result.findings.map((f) => `${f.location?.path}:${f.location?.startLine} ${f.message}`);
  }
  const comment = (text: string) => `This change adds a comment that hides findings: \`${text}\`.`;
  /** A marker in a file read line by line (Rulings PF48, PF49). */
  const marker = (text: string) => `This change adds a marker that hides findings: \`${text}\`.`;
  const annotation = (text: string) =>
    `This change adds an annotation that hides findings: \`${text}\`.`;

  const ts = (line: string) => `export function run(): void {\n  ${line}\n  console.log('x');\n}\n`;
  it('1. a dormant ESLint line comment turned on with the same words is not seen (a limit)', async () => {
    const found = await probe(
      { 'src/a.ts': ts('// note: eslint-disable-next-line no-console') },
      { 'src/a.ts': ts('// eslint-disable-next-line no-console') },
    );
    expect(found).toEqual([]);
  });

  it('2. a dormant ESLint block comment turned on with the same words is not seen (a limit)', async () => {
    const found = await probe(
      { 'src/a.ts': ts('/* note: eslint-disable no-console */') },
      { 'src/a.ts': ts('/* eslint-disable no-console */') },
    );
    expect(found).toEqual([]);
  });

  it('3. a gosec list narrowed to an id gosec does not read is new (I1)', async () => {
    const go = (line: string) => `package demo\n\nfunc run() {\n\t_ = load() ${line}\n}\n`;
    const found = await probe(
      { 'demo/run.go': go('// #nosec G104 G10') },
      { 'demo/run.go': go('// #nosec G10') },
    );
    expect(found).toEqual([`demo/run.go:4 ${comment('nosec G10')}`]);
  });

  it('4. a Bandit list narrowed to an id Bandit does not know is new (I1)', async () => {
    const py = (line: string) => `import os\nx = run(os.environ["A"])  ${line}\n`;
    const found = await probe(
      { 'src/a.py': py('# nosec B307 B999') },
      { 'src/a.py': py('# nosec B999') },
    );
    expect(found).toEqual([`src/a.py:2 ${comment('nosec B999')}`]);
  });

  it('5. a RuboCop list with `all` beside a cop, narrowed to another cop, is new (I2)', async () => {
    const rb = (line: string) => `def run\n  x = 1 ${line}\nend\n`;
    const found = await probe(
      { 'lib/a.rb': rb('# rubocop:disable Style/A, all') },
      { 'lib/a.rb': rb('# rubocop:disable Metrics/AbcSize') },
    );
    expect(found).toEqual([`lib/a.rb:2 ${comment('rubocop:disable Metrics/AbcSize')}`]);
  });

  it('6. SCSS: words dropped before a directive on a later line of its comment is new (PF44)', async () => {
    const found = await probe(
      {
        'a.scss':
          '/* note:\n   stylelint-disable color-no-hex, max-nesting-depth */\na { color: #fff; }\n',
      },
      { 'a.scss': '/*\n   stylelint-disable color-no-hex */\na { color: #fff; }\n' },
    );
    expect(found).toEqual([`a.scss:2 ${marker('stylelint-disable color-no-hex')}`]);
  });

  it('7. SCSS: a directive with its own opener inside a comment opened above, narrowed, is new (PF44)', async () => {
    const found = await probe(
      {
        'a.scss':
          '/* note:\n/* stylelint-disable color-no-hex, max-nesting-depth */\na { color: #fff; }\n',
      },
      { 'a.scss': '/* note: */\n/* stylelint-disable color-no-hex */\na { color: #fff; }\n' },
    );
    expect(found).toEqual([`a.scss:2 ${marker('stylelint-disable color-no-hex')}`]);
  });

  it('8. CSS: the line above a directive edited, the directive unchanged, is not seen (a limit)', async () => {
    const found = await probe(
      { 'a.css': '/* note:\n   stylelint-disable color-no-hex */\na { color: #fff; }\n' },
      { 'a.css': '/*\n   stylelint-disable color-no-hex */\na { color: #fff; }\n' },
    );
    expect(found).toEqual([]);
  });

  const kt = 'package demo\n\nfun run(unused: Int) {}\n';
  it('9. Kotlin: an added @file:Suppress is reported (I4)', async () => {
    const found = await probe(
      { 'src/a.kt': kt },
      { 'src/a.kt': `@file:Suppress("UNUSED_PARAMETER")\n${kt}` },
    );
    expect(found).toEqual([`src/a.kt:1 ${annotation('@file:Suppress("UNUSED_PARAMETER")')}`]);
  });

  it('10. Kotlin: an added @[Suppress] is reported (I4)', async () => {
    const found = await probe(
      { 'src/a.kt': kt },
      { 'src/a.kt': 'package demo\n\n@[Suppress("UNUSED_PARAMETER")]\nfun run(unused: Int) {}\n' },
    );
    expect(found).toEqual([`src/a.kt:3 ${annotation('@[Suppress("UNUSED_PARAMETER")]')}`]);
  });

  it('11. Kotlin: an added plain @Suppress is reported (control)', async () => {
    const found = await probe(
      { 'src/a.kt': kt },
      { 'src/a.kt': 'package demo\n\n@Suppress("UNUSED_PARAMETER")\nfun run(unused: Int) {}\n' },
    );
    expect(found).toEqual([`src/a.kt:3 ${annotation('@Suppress("UNUSED_PARAMETER")')}`]);
  });

  const allow = 'This change adds a marker that hides findings: `gitleaks:allow`.';
  it('12. an added gitleaks:allowed, which Gitleaks honours, is reported (I3)', async () => {
    const found = await probe(
      { 'src/c.ts': 'export const t = "x";\n' },
      { 'src/c.ts': 'export const t = "x"; // gitleaks:allowed\n' },
    );
    expect(found).toEqual([`src/c.ts:1 ${allow}`]);
  });

  it('13. an added gitleaks:allow is reported (control)', async () => {
    const found = await probe(
      { 'src/c.ts': 'export const t = "x";\n' },
      { 'src/c.ts': 'export const t = "x"; // gitleaks:allow\n' },
    );
    expect(found).toEqual([`src/c.ts:1 ${allow}`]);
  });

  it('14. a blanket disable moved from a deleted file into an added file, over other code, is new (I6)', async () => {
    const found = await probe(
      {
        'gen/old.js': '/* eslint-disable */\nmodule.exports = 1;\n',
        'src/keep.ts': 'export {};\n',
      },
      {
        'gen/old.js': null,
        'src/fresh.ts': '/* eslint-disable */\nexport const v = run(process.argv[2]);\n',
      },
    );
    expect(found).toEqual([`src/fresh.ts:1 ${comment('eslint-disable')}`]);
  });

  it('15. `type: ignore` respelled `type:ignore` is reported: the directive is compared as written (PF37)', async () => {
    const py = (line: string) => `import os\nx = 1  ${line}\n`;
    const found = await probe(
      { 'src/b.py': py('# type: ignore') },
      { 'src/b.py': py('# type:ignore') },
    );
    expect(found).toEqual([`src/b.py:2 ${comment('type:ignore')}`]);
  });
});

describe('an analyzer the change switches off (Ruling PF43)', () => {
  /** The paths each call of `texts` asked for. */
  const asked = (texts: ReturnType<typeof vi.fn>): unknown[] =>
    texts.mock.calls.flatMap((call) => call[1] as string[]);

  it('reads the configuration files only when the change touches one, and states the switch-off', async () => {
    const parsers = await testParsers();
    const quiet = sides({
      changes: [{ status: 'M', path: 'src/a.ts', from: null }],
      headFiles: new Set(['src/a.ts']),
      base: { 'src/a.ts': 'export const a = 1;\n', 'eslint.config.js': 'export default [];' },
      head: { 'src/a.ts': 'export const a = 2;\n' },
    });
    const quietTexts = vi.fn(quiet.texts);
    expect((await guardFindings({ ...quiet, texts: quietTexts }, parsers)).findings).toEqual([]);
    expect(asked(quietTexts)).not.toContain('eslint.config.js');

    const asks = '{"devDependencies": {"eslint": "^9.12.0"}}';
    const deleting = sides({
      changes: [{ status: 'D', path: 'eslint.config.js', from: null }],
      headFiles: new Set(['src/a.ts']),
      skippedForConfiguration: new Set(['eslint']),
      base: { 'eslint.config.js': 'export default [];', 'package.json': asks },
      head: { 'package.json': asks },
    });
    const texts = vi.fn(deleting.texts);
    const { findings } = await guardFindings({ ...deleting, texts }, parsers);
    expect(findings.map((f) => f.message)).toEqual([
      'This change switches ESLint off in the scan: it deletes `eslint.config.js`, the only configuration ESLint reads.',
    ]);
    expect(asked(texts)).toEqual(expect.arrayContaining(['eslint.config.mjs', '.eslintrc.json']));
  });
});
