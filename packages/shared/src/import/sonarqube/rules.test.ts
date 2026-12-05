import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import phpstanIdentifiers from '../../../rules/phpstan-identifiers.json' with { type: 'json' };
import ruffKeys from '../../../rules/ruff-keys.json' with { type: 'json' };
import sonaranalyzerDefaultKeys from '../../../rules/sonaranalyzer-csharp-default-keys.json' with { type: 'json' };
import sonaranalyzerKeys from '../../../rules/sonaranalyzer-csharp-keys.json' with { type: 'json' };
import sonarjsDefaultKeys from '../../../rules/sonarjs-default-keys.json' with { type: 'json' };
import sonarjsKeys from '../../../rules/sonarjs-keys.json' with { type: 'json' };
import raw from '../../../rules/sonarqube.json' with { type: 'json' };
import {
  PHPSTAN_NO_DEPENDENCY_IDS,
  PHPSTAN_UNKNOWN_SYMBOL_IDS,
  phpstanNotFinding,
} from '../../rules/phpstan';
import rubocopKeys from '../../../rules/rubocop-keys.json' with { type: 'json' };
import { FINDSECBUGS_PATTERNS } from '../../rules/findsecbugs';
import { GOSEC_RULES, GOVET_ANALYZERS, STATICCHECK_CHECKS } from '../../rules/golang';
import { engineOf, loadSonarMapping, SONAR_MAPPING } from './rules';

/** Rulings A9-5 and A9-20: the six curated php rows (php:S4143 dropped in review). */
const PHP_ROWS = ['php:S1172', 'php:S2014', 'php:S3699', 'php:S5708', 'php:S836', 'php:S930'];

const table = (patch: Record<string, unknown>) =>
  loadSonarMapping({ ...structuredClone(raw), ...patch });

describe('the SonarQube mapping table (import-sonarqube.md §6)', () => {
  it('loads the shipped table', () => {
    expect(SONAR_MAPPING.language('ts')).toEqual({
      language: 'typescript',
      engines: ['eslint', 'sonarjs', 'qualor'],
    });
    expect(SONAR_MAPPING.language('java')?.engines).toEqual(['pmd', 'spotbugs', 'qualor']);
  });

  it('knows no language it does not list', () => {
    expect(SONAR_MAPPING.language('abap')).toBeNull();
  });

  it('maps py to the python profile, governed by ruff (plan 8C)', () => {
    expect(SONAR_MAPPING.language('py')).toEqual({
      language: 'python',
      engines: ['ruff', 'qualor'],
    });
  });

  it('maps the swift language and the statuses of SwiftLint issues SonarQube imported (plan 8F)', () => {
    expect(SONAR_MAPPING.language('swift')).toEqual({ language: 'swift', engines: ['swiftlint'] });
    expect(SONAR_MAPPING.targets('external_swiftlint:force_cast')).toEqual([
      { key: 'swiftlint:force_cast', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
    expect(SONAR_MAPPING.targets('swift:S1481')).toEqual([]); // SonarSource's own Swift rules: unmapped
  });

  it('maps the go language, and the statuses of go vet issues SonarQube imported (plan 9C)', () => {
    expect(SONAR_MAPPING.language('go')).toEqual({
      language: 'go',
      engines: ['staticcheck', 'govet', 'gosec', 'qualor'],
    });
    expect(SONAR_MAPPING.targets('external_govet:printf')).toEqual([
      { key: 'govet:printf', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
    // golangci-lint's SonarQube keys are linter names, not checks: never mapped.
    expect(SONAR_MAPPING.targets('external_golangci-lint:govet')).toEqual([]);
    expect(SONAR_MAPPING.targets('go:S1656')).toEqual([
      { key: 'staticcheck:SA4018', relation: 'equivalent', reviewed: true, source: 'table' },
    ]);
    // Same idea, different scope (staticcheck leaves float operands and shifts alone): overlap.
    expect(SONAR_MAPPING.targets('go:S1764')).toEqual([
      { key: 'staticcheck:SA4000', relation: 'overlap', reviewed: true, source: 'table' },
    ]);
    expect(SONAR_MAPPING.targets('go:S9999')).toEqual([]);
  });

  it('names only rule ids the pinned Go tools have in every go row, all reviewed, with our own short reasons (plan 9C)', () => {
    const known = (key: string) => {
      const [engine, id = ''] = key.split(':');
      if (engine === 'staticcheck') return STATICCHECK_CHECKS.has(id);
      if (engine === 'govet') return GOVET_ANALYZERS.has(id);
      if (engine === 'gosec') return GOSEC_RULES.has(id);
      return false;
    };
    const rows = raw.rules.filter((r) => r.sonar.some((s) => s.startsWith('go:')));
    expect(rows.length).toBe(18);
    // Ruling G9-16: S1125 (scope disjoint from S1002) is not mapped at all.
    expect(SONAR_MAPPING.targets('go:S1125')).toEqual([]);
    for (const row of rows) {
      expect(
        row.sonar.every((s) => s.startsWith('go:')),
        row.sonar.join(),
      ).toBe(true);
      expect(row.reviewed, row.sonar.join()).toBe(true);
      for (const q of row.qualor) expect(known(q), q).toBe(true);
      // The table schema caps every reason at 120 characters (the "holds no SonarSource text" test).
      expect(row.reason.length, row.sonar.join()).toBeLessThanOrEqual(120);
    }
    // Only a row whose SonarQube rule's public description matches the target's scope is
    // equivalent (ruling B9-11's rule, applied to Go).
    expect(rows.filter((r) => r.relation === 'equivalent').map((r) => r.sonar.join())).toEqual([
      'go:S1656',
    ]);
  });

  it('maps the c and cpp languages and their curated keys, reviewed as overlap (plan 9D, ruling C1)', () => {
    for (const l of ['c', 'cpp'] as const) {
      expect(SONAR_MAPPING.language(l)).toEqual({
        language: l,
        engines: ['cppcheck', 'clang-tidy'],
      });
    }
    for (const key of ['c:S2259', 'cpp:S2259']) {
      expect(SONAR_MAPPING.targets(key).map((t) => t.key)).toEqual([
        'cppcheck:nullPointer',
        'cppcheck:nullPointerRedundantCheck',
        'clang-tidy:clang-analyzer-core.NullDereference',
      ]);
      expect(
        SONAR_MAPPING.targets(key).every((t) => t.reviewed === true && t.relation === 'overlap'),
      ).toBe(true);
    }
    expect(SONAR_MAPPING.targets('cpp:S1232').map((t) => t.key)).toContain(
      'cppcheck:mismatchAllocDealloc',
    );
    expect(SONAR_MAPPING.targets('c:S1232')).toEqual([]); // C has no new/delete rule
    expect(SONAR_MAPPING.targets('c:M23_142')).toEqual([]); // MISRA keys: unmapped
  });

  it('maps external_ruff statuses one to one, for codes the pinned Ruff has only', () => {
    expect(SONAR_MAPPING.targets('external_ruff:SIM113')).toEqual([
      { key: 'ruff:SIM113', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
    expect(SONAR_MAPPING.targets('external_ruff:ZZZ999')).toEqual([]);
    expect(SONAR_MAPPING.targets('python:S9999')).toEqual([]);
  });

  it('maps curated python rows through the table, with their reviewed relation', () => {
    expect(SONAR_MAPPING.targets('python:S1128')).toContainEqual(
      expect.objectContaining({ key: 'ruff:F401', relation: 'overlap', source: 'table' }),
    );
    expect(SONAR_MAPPING.targets('python:S1131')).toEqual([
      expect.objectContaining({ key: 'ruff:W291', relation: 'equivalent', reviewed: true }),
      expect.objectContaining({ key: 'ruff:W293', relation: 'equivalent', reviewed: true }),
    ]);
  });

  it('knows which Ruff targets qualor-default runs', () => {
    expect(SONAR_MAPPING.runByBundledConfig('ruff:F401')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('ruff:S608')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('ruff:ERA001')).toBe(false);
    expect(SONAR_MAPPING.runByBundledConfig('ruff:S101')).toBe(false);
  });

  it('names only codes the pinned Ruff has in every python row, with our own short reasons', () => {
    const codes = new Set(ruffKeys);
    const rows = raw.rules.filter((r) => r.sonar.some((s) => s.startsWith('python:')));
    expect(rows.length).toBeGreaterThanOrEqual(40);
    for (const row of rows) {
      for (const q of row.qualor) {
        expect(q.startsWith('ruff:'), q).toBe(true);
        expect(codes.has(q.slice('ruff:'.length)), q).toBe(true);
      }
      expect(
        row.sonar.every((s) => s.startsWith('python:')),
        row.sonar.join(),
      ).toBe(true);
    }
  });

  it('maps php to the php profile, governed by phpstan (plan 9A)', () => {
    expect(SONAR_MAPPING.language('php')).toEqual({ language: 'php', engines: ['phpstan'] });
  });

  it('maps php:S5708 through the curated table, and leaves unknown keys and PHPStan imports unmapped', () => {
    expect(SONAR_MAPPING.targets('php:S5708')).toContainEqual(
      expect.objectContaining({ key: 'phpstan:catch.notThrowable', source: 'table' }),
    );
    expect(SONAR_MAPPING.targets('php:S9999')).toEqual([]);
    // SonarQube imports every PHPStan issue as this one generic rule (fact P10).
    expect(SONAR_MAPPING.targets('external_phpstan:phpstan.finding')).toEqual([]);
  });

  it('names only identifiers of the pinned PHPStan in the six php rows, reviewed, with our own short reasons', () => {
    const ids = new Set<string>(phpstanIdentifiers.identifiers);
    const rows = raw.rules.filter((r) => r.sonar.some((s) => s.startsWith('php:')));
    expect(rows.flatMap((r) => r.sonar).sort()).toEqual(PHP_ROWS);
    for (const row of rows) {
      const id = row.sonar.join();
      expect(
        row.sonar.every((s) => /^php:S\d+$/.test(s)),
        id,
      ).toBe(true);
      expect(['equivalent', 'overlap'], id).toContain(row.relation);
      for (const q of row.qualor) {
        expect(q.startsWith('phpstan:'), q).toBe(true);
        const identifier = q.slice('phpstan:'.length);
        expect(ids.has(identifier), q).toBe(true);
        // A target Qualor never reports would make the imported rule silently inert.
        expect(PHPSTAN_UNKNOWN_SYMBOL_IDS.has(identifier), q).toBe(false);
        expect(PHPSTAN_NO_DEPENDENCY_IDS.has(identifier), q).toBe(false);
        expect(phpstanNotFinding(identifier), q).toBe(false);
      }
      // Ruling A9-5: compared row by row, so committed reviewed.
      expect(row.reviewed, id).toBe(true);
      expect(row.reason.trim().length, id).toBeGreaterThan(0);
      expect(row.reason.length, id).toBeLessThanOrEqual(120);
      expect(row.reason, id).not.toMatch(/[\r\n]/);
    }
    // Pinned by plan.test.ts: one equivalent row, one overlap row.
    expect(rows.find((r) => r.sonar.includes('php:S5708'))).toMatchObject({
      qualor: ['phpstan:catch.notThrowable'],
      relation: 'equivalent',
    });
    // Ruling A9-20: SonarQube checks plain function calls only; arguments.count also covers
    // methods and constructors.
    expect(rows.find((r) => r.sonar.includes('php:S930'))).toMatchObject({
      qualor: ['phpstan:arguments.count'],
      relation: 'overlap',
    });
    expect(rows.find((r) => r.sonar.includes('php:S836'))).toMatchObject({
      qualor: ['phpstan:variable.undefined'],
      relation: 'overlap',
    });
  });

  it('maps ruby to the ruby profile, governed by rubocop (plan 9B)', () => {
    expect(SONAR_MAPPING.language('ruby')).toEqual({ language: 'ruby', engines: ['rubocop'] });
  });

  it('maps external_rubocop statuses one to one, for cops the pinned RuboCop has only', () => {
    expect(SONAR_MAPPING.targets('external_rubocop:Lint/UselessAssignment')).toEqual([
      {
        key: 'rubocop:Lint/UselessAssignment',
        relation: 'equivalent',
        reviewed: true,
        source: 'repository',
      },
    ]);
    expect(SONAR_MAPPING.targets('external_rubocop:Rails/Output')).toEqual([]);
    expect(SONAR_MAPPING.targets('ruby:S9999')).toEqual([]);
  });

  it('reads rubydre:S#### as the same RSPEC rule as ruby:S####', () => {
    expect(SONAR_MAPPING.targets('rubydre:S1764')).toEqual(SONAR_MAPPING.targets('ruby:S1764'));
    expect(SONAR_MAPPING.targets('ruby:S1764')).toContainEqual(
      expect.objectContaining({
        key: 'rubocop:Lint/BinaryOperatorWithIdenticalOperands',
        source: 'table',
      }),
    );
  });

  it('knows which RuboCop targets qualor-default runs', () => {
    expect(SONAR_MAPPING.runByBundledConfig('rubocop:Lint/UselessAssignment')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('rubocop:Security/Eval')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('rubocop:Style/AndOr')).toBe(false);
    expect(SONAR_MAPPING.runByBundledConfig('rubocop:Lint/UnusedMethodArgument')).toBe(false);
  });

  it('names only cops the pinned RuboCop has in every ruby row, reviewed, with our own short reasons', () => {
    const cops = new Set(rubocopKeys);
    const rows = raw.rules.filter((r) => r.sonar.some((s) => s.startsWith('ruby:')));
    expect(rows.length).toBeGreaterThanOrEqual(25);
    for (const row of rows) {
      const id = row.sonar.join();
      expect(
        row.sonar.every((s) => /^ruby:S\d+$/.test(s)),
        id,
      ).toBe(true);
      for (const q of row.qualor) {
        expect(q.startsWith('rubocop:'), q).toBe(true);
        expect(cops.has(q.slice('rubocop:'.length)), q).toBe(true);
      }
      // Ruling B9-4: compared row by row, so committed reviewed.
      expect(row.reviewed, id).toBe(true);
      expect(row.reason.trim().length, id).toBeGreaterThan(0);
      expect(row.reason.length, id).toBeLessThanOrEqual(120);
      expect(row.reason, id).not.toMatch(/[\r\n]/);
    }
    // Pinned by plan.test.ts (ruling B9-12): ruby:S1066 is equivalent but outside
    // qualor-default; ruby:S8423 and ruby:S7916 are overlaps (ruling B9-11: rubydre-only rules
    // have a public name only), so they stay status only. ruby:S134 is an overlap: the cop's
    // CountModifierForms: false leaves modifier if/unless uncounted. ruby:S138 and ruby:S1066 are
    // the only equivalent ruby rows.
    const pinned = [
      ['ruby:S1066', 'rubocop:Style/SoleNestedConditional', 'equivalent'],
      ['ruby:S138', 'rubocop:Metrics/MethodLength', 'equivalent'],
      ['ruby:S134', 'rubocop:Metrics/BlockNesting', 'overlap'],
      ['ruby:S8423', 'rubocop:Lint/CircularArgumentReference', 'overlap'],
      ['ruby:S7916', 'rubocop:Style/AndOr', 'overlap'],
    ] as const;
    for (const [sonar, cop, relation] of pinned) {
      expect(rows.find((r) => r.sonar.includes(sonar))).toMatchObject({ qualor: [cop], relation });
    }
    expect(SONAR_MAPPING.runByBundledConfig('rubocop:Style/SoleNestedConditional')).toBe(false);
  });

  it('maps csharpsquid rules the bundled SonarAnalyzer has to roslyn, one to one', () => {
    expect(SONAR_MAPPING.language('cs')).toEqual({
      language: 'csharp',
      engines: ['roslyn', 'qualor'],
    });
    expect(SONAR_MAPPING.targets('csharpsquid:S1481')).toEqual([
      { key: 'roslyn:S1481', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
    expect(SONAR_MAPPING.targets('csharpsquid:S9999')).toEqual([]); // not in 9.32
  });

  it('maps javascript and typescript rules sonarjs 2.0.4 has to sonarjs, and nothing else', () => {
    expect(SONAR_MAPPING.targets('typescript:S1192')).toContainEqual({
      key: 'sonarjs:S1192',
      relation: 'equivalent',
      reviewed: true,
      source: 'repository',
    });
    expect(SONAR_MAPPING.targets('javascript:S1440').map((t) => t.key)).toEqual(['eslint:eqeqeq']); // not in the plugin
  });

  it('maps external_roslyn to the roslyn engine by the analyzer id, for issue statuses (§6.1)', () => {
    expect(SONAR_MAPPING.targets('external_roslyn:CA1822')).toEqual([
      { key: 'roslyn:CA1822', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
    expect(SONAR_MAPPING.targets('external_roslyn:RCS1036')[0]?.key).toBe('roslyn:RCS1036');
    expect(SONAR_MAPPING.component('external_roslyn:CA1822')).toBe('roslyn:CA1822');
    expect(SONAR_MAPPING.componentRules('roslyn:CA1822')).toEqual(['external_roslyn:CA1822']);
    expect(SONAR_MAPPING.competingRules(['external_roslyn:CA1822'])).toEqual([
      'external_roslyn:CA1822',
    ]);
  });

  it('maps repositories whose rule ids are the analyzer own, exactly', () => {
    expect(
      SONAR_MAPPING.targets('external_eslint_repo:@typescript-eslint/no-explicit-any'),
    ).toEqual([
      {
        key: 'eslint:@typescript-eslint/no-explicit-any',
        relation: 'equivalent',
        reviewed: true,
        source: 'repository',
      },
    ]);
    expect(SONAR_MAPPING.targets('findbugs:NP_NULL_ON_SOME_PATH')[0]?.key).toBe(
      'spotbugs:NP_NULL_ON_SOME_PATH',
    );
    expect(SONAR_MAPPING.targets('pmd:UnusedLocalVariable')[0]?.key).toBe(
      'pmd:UnusedLocalVariable',
    );
  });

  it('maps curated rules with their relation and review flag, and the squid alias', () => {
    // S3504 is both curated (eslint:no-var) and, since Phase 8, a real sonarjs key: the union of
    // both sources (§6.2).
    expect(SONAR_MAPPING.targets('typescript:S3504')).toEqual([
      { key: 'eslint:no-var', relation: 'equivalent', reviewed: true, source: 'table' },
      { key: 'sonarjs:S3504', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
    expect(SONAR_MAPPING.targets('typescript:S1143')).toEqual([
      { key: 'eslint:no-unsafe-finally', relation: 'equivalent', reviewed: true, source: 'table' },
    ]);
    expect(SONAR_MAPPING.targets('squid:S1481')).toEqual(SONAR_MAPPING.targets('java:S1481'));
    expect(SONAR_MAPPING.targets('java:S4973').map((t) => t.relation)).toEqual([
      'overlap',
      'overlap',
      'overlap',
    ]);
  });

  it('a SonarQube rule key guard:test-removed parses as a Qualor rule', () => {
    const rules = structuredClone(raw.rules);
    const mapped = table({
      rules: [...rules, { ...rules[0], sonar: ['java:S9'], qualor: ['guard:test-removed'] }],
    });
    expect(mapped.targets('java:S9').map((t) => t.key)).toEqual(['guard:test-removed']);
  });

  it('has no target for an unmapped rule or a key without a repository', () => {
    // S9999 is in neither the curated table nor the bundled sonarjs plugin.
    expect(SONAR_MAPPING.targets('typescript:S9999')).toEqual([]);
    expect(SONAR_MAPPING.targets('no-colon')).toEqual([]);
    expect(SONAR_MAPPING.targets(`external_eslint_repo:${'x'.repeat(513)}`)).toEqual([]);
  });

  it('refuses a table with a duplicate SonarQube key, an unknown engine or an empty reason', () => {
    const rules = structuredClone(raw.rules);
    expect(() => table({ rules: [...rules, rules[0]] })).toThrow(/twice/);
    expect(() =>
      table({ repositories: [{ repository: 'x', engine: 'nope', reason: 'r' }] }),
    ).toThrow();
    expect(() => table({ rules: [{ ...rules[0], sonar: ['java:S9'], reason: '' }] })).toThrow();
    expect(() =>
      table({ rules: [{ ...rules[0], sonar: ['java:S9'], qualor: ['nope:CA1'] }] }),
    ).toThrow();
  });

  it('refuses a repository row whose keysFile names no shipped keys file', () => {
    expect(() =>
      table({
        repositories: [
          { repository: 'x', engine: 'roslyn', reason: 'r', keysFile: 'unknown-keys.json' },
        ],
      }),
    ).toThrow(/unknown keysFile/);
  });

  it('knows which bundled SonarQube-compatible rules the bundled configuration runs', () => {
    expect(SONAR_MAPPING.runByBundledConfig('sonarjs:S1871')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('sonarjs:S1192')).toBe(false);
    expect(SONAR_MAPPING.runByBundledConfig('roslyn:S1481')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('roslyn:S107')).toBe(false);
    // Not a bundled SonarSource-derived rule: the project's own analyzers decide.
    expect(SONAR_MAPPING.runByBundledConfig('roslyn:RCS1001')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('eslint:eqeqeq')).toBe(true);
    expect(SONAR_MAPPING.runByBundledConfig('sonarjs:S9999')).toBe(true);
    // Every default key is a bundled key.
    for (const [all, run] of [
      [sonarjsKeys, sonarjsDefaultKeys],
      [sonaranalyzerKeys, sonaranalyzerDefaultKeys],
    ] as const) {
      expect(run.length).toBeGreaterThan(0);
      expect(run.length).toBeLessThan(all.length);
      for (const k of run) expect(all).toContain(k);
    }
  });

  it('refuses a defaultKeysFile without a keysFile, or one that names no shipped file', () => {
    expect(() =>
      table({
        repositories: [
          {
            repository: 'x',
            engine: 'sonarjs',
            reason: 'r',
            defaultKeysFile: 'sonarjs-default-keys.json',
          },
        ],
      }),
    ).toThrow(/without a keysFile/);
    expect(() =>
      table({
        repositories: [
          {
            repository: 'x',
            engine: 'sonarjs',
            reason: 'r',
            keysFile: 'sonarjs-keys.json',
            defaultKeysFile: 'unknown-default-keys.json',
          },
        ],
      }),
    ).toThrow(/unknown keysFile or defaultKeysFile/);
  });

  it('holds no SonarSource text: reasons are one short line each', () => {
    for (const entry of [...raw.repositories, ...raw.rules]) {
      expect(entry.reason.length).toBeLessThanOrEqual(120);
      expect(entry.reason).not.toContain('\n');
    }
  });

  it('maps no language, repository or rule to an engine the server makes itself (the licence policy, the AI review)', () => {
    const serverEngines = ['license', 'ai'];
    for (const language of Object.values(raw.languages)) {
      for (const id of language.engines) expect(serverEngines, id).not.toContain(id);
    }
    for (const row of raw.repositories) {
      expect(serverEngines, row.repository).not.toContain(row.engine);
    }
    for (const entry of raw.rules) {
      for (const key of entry.qualor) expect(serverEngines, key).not.toContain(engineOf(key));
    }
  });

  it('names the engine of a Qualor key, and none for a key without a colon', () => {
    expect(engineOf('eslint:@typescript-eslint/no-unused-vars')).toBe('eslint');
    expect(engineOf('no-colon')).toBe('');
    expect(engineOf('')).toBe('');
  });

  it('maps S1186 per language: ESLint targets are reviewed overlap alongside the equivalent sonarjs rule', () => {
    // S1186 is also a real sonarjs key (Phase 8), shared by both languages' repository rows;
    // the ESLint rules flag arrow functions and constructors that SonarQube S1186 exempts.
    expect(SONAR_MAPPING.targets('javascript:S1186')).toEqual([
      { key: 'eslint:no-empty-function', relation: 'overlap', reviewed: true, source: 'table' },
      { key: 'sonarjs:S1186', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
    expect(SONAR_MAPPING.targets('typescript:S1186')).toEqual([
      {
        key: 'eslint:@typescript-eslint/no-empty-function',
        relation: 'overlap',
        reviewed: true,
        source: 'table',
      },
      { key: 'sonarjs:S1186', relation: 'equivalent', reviewed: true, source: 'repository' },
    ]);
  });

  it.each([
    'javascript:S1440',
    'typescript:S1440',
    'javascript:S108',
    'typescript:S108',
    'java:S106',
    'java:S108',
    'java:S1068',
    'java:S1481',
  ])('marks %s as a reviewed overlap', (key) => {
    const targets = SONAR_MAPPING.targets(key);
    expect(targets.length).toBeGreaterThan(0);
    for (const t of targets) expect(t).toMatchObject({ relation: 'overlap', reviewed: true });
  });

  it('maps reviewed java rows to the FindSecBugs patterns and core SpotBugs rules the image has (plan 6A)', () => {
    const CORE = new Set([
      'SQL_NONCONSTANT_STRING_PASSED_TO_EXECUTE',
      'SQL_PREPARED_STATEMENT_GENERATED_FROM_NONCONSTANT_STRING',
      'DMI_EMPTY_DB_PASSWORD',
    ]);
    const rows = raw.rules.filter((r) =>
      r.qualor.some((q) => FINDSECBUGS_PATTERNS.has(q.slice('spotbugs:'.length))),
    );
    expect(rows.length).toBe(24);
    for (const row of rows) {
      expect(
        row.sonar.every((s) => s.startsWith('java:')),
        row.sonar.join(),
      ).toBe(true);
      expect(row.reviewed, row.sonar.join()).toBe(true);
      expect(row.reason.length, row.sonar.join()).toBeLessThanOrEqual(120);
      for (const q of row.qualor) {
        expect(q.startsWith('spotbugs:'), q).toBe(true);
        const id = q.slice('spotbugs:'.length);
        expect(FINDSECBUGS_PATTERNS.has(id) || CORE.has(id), q).toBe(true);
      }
    }
    expect(SONAR_MAPPING.targets('java:S2254')).toEqual([
      {
        key: 'spotbugs:SERVLET_SESSION_ID',
        relation: 'equivalent',
        reviewed: true,
        source: 'table',
      },
    ]);
    expect(SONAR_MAPPING.targets('java:S2245')).toEqual([
      { key: 'spotbugs:PREDICTABLE_RANDOM', relation: 'overlap', reviewed: true, source: 'table' },
    ]);
  });

  it('ships every curated entry reviewed', () => {
    for (const entry of raw.rules) {
      expect(entry.reviewed, entry.sonar.join(',')).toBe(true);
    }
  });

  /**
   * Plan 6B-6: SonarQube's taint rules of its commercial editions, known by key, name and CWE ids
   * only, mapped to the Qualor security rule of the same vulnerability class.
   */
  const TAINT_ROWS: Record<string, readonly string[]> = {
    java: [
      'S2076',
      'S2078',
      'S2083',
      'S2091',
      'S2631',
      'S3649',
      'S5131',
      'S5135',
      'S5144',
      'S5146',
      'S5147',
      'S6096',
      'S6173',
    ],
    js: [
      'S2076',
      'S2078',
      'S2083',
      'S2091',
      'S2631',
      'S3649',
      'S5131',
      'S5144',
      'S5146',
      'S5147',
      'S5334',
      'S5335',
      'S5696',
      'S6096',
    ],
    python: [
      'S2076',
      'S2078',
      'S2083',
      'S2091',
      'S2631',
      'S3649',
      'S5131',
      'S5135',
      'S5144',
      'S5146',
      'S5147',
      'S5334',
    ],
    go: ['S2076', 'S2083', 'S3649', 'S5144', 'S5146', 'S6096'],
    csharp: [
      'S2076',
      'S2078',
      'S2083',
      'S2091',
      'S2631',
      'S3649',
      'S5131',
      'S5135',
      'S5144',
      'S5146',
      'S5147',
      'S5334',
      'S6096',
      'S6173',
    ],
  };
  const TAINT_TARGET: Record<string, string> = {
    S2076: 'command-injection',
    S2078: 'ldap-injection',
    S2083: 'path-traversal',
    S2091: 'xpath-injection',
    S2631: 'regex-injection',
    S3649: 'sql-injection',
    S5131: 'xss',
    S5135: 'unsafe-deserialization',
    S5144: 'ssrf',
    S5146: 'open-redirect',
    S5147: 'nosql-injection',
    S5334: 'code-injection',
    S5335: 'unsafe-require',
    S5696: 'dom-xss',
    S6096: 'zip-slip',
    S6173: 'unsafe-reflection',
  };
  const TAINT_REPOSITORIES: Record<string, readonly string[]> = {
    java: ['javasecurity'],
    js: ['jssecurity', 'tssecurity'],
    python: ['pythonsecurity'],
    go: ['gosecurity'],
    csharp: ['roslyn.sonaranalyzer.security.cs'],
  };
  const overlap = (...keys: string[]) =>
    keys.map((key) => ({ key, relation: 'overlap', reviewed: true, source: 'table' }));

  it("maps SonarQube's taint rules to Qualor's security rule of the same class, reviewed as overlap (plan 6B-6)", () => {
    for (const [lang, ids] of Object.entries(TAINT_ROWS)) {
      for (const id of ids) {
        for (const repository of TAINT_REPOSITORIES[lang] ?? []) {
          const key = `${repository}:${id}`;
          expect(SONAR_MAPPING.targets(key), key).toEqual(
            overlap(`qualor:${lang}/${TAINT_TARGET[id] ?? ''}`),
          );
        }
      }
    }
    // The same class under another name on Qualor's side, or a second rule of the same class.
    const more: [string, string[]][] = [
      ['javasecurity:S5334', ['qualor:java/expression-injection', 'qualor:java/code-injection']],
      ['javasecurity:S5496', ['qualor:java/template-injection']],
      ['javasecurity:S7044', ['qualor:java/ssrf']],
      ['jssecurity:S5496', ['qualor:js/template-injection']],
      ['tssecurity:S5496', ['qualor:js/template-injection']],
      ['jssecurity:S6109', ['qualor:js/prototype-pollution']],
      ['tssecurity:S6109', ['qualor:js/prototype-pollution']],
      ['jssecurity:S7044', ['qualor:js/ssrf']],
      ['tssecurity:S7044', ['qualor:js/ssrf']],
      ['pythonsecurity:S5496', ['qualor:python/template-injection']],
      ['pythonsecurity:S7044', ['qualor:python/ssrf']],
      ['roslyn.sonaranalyzer.security.cs:S7044', ['qualor:csharp/ssrf']],
    ];
    for (const [sonar, qs] of more)
      expect(SONAR_MAPPING.targets(sonar), sonar).toEqual(overlap(...qs));
    const rows = raw.rules.filter((r) => r.qualor.some((q) => q.startsWith('qualor:')));
    expect(rows).toHaveLength(68);
    for (const row of rows) {
      expect(row.qualor.length, row.sonar.join()).toBe(
        row.sonar.includes('javasecurity:S5334') ? 2 : 1,
      );
      expect(
        row.sonar.every((s) =>
          /^((java|js|ts|python|go)security|roslyn\.sonaranalyzer\.security\.cs):S\d+$/.test(s),
        ),
        row.sonar.join(),
      ).toBe(true);
    }
  });

  it.each([
    'javasecurity:S5145', // log injection (hotspot in Qualor, never mapped from a taint vulnerability)
    'javasecurity:S5883', // argument injection (CWE-88), not command injection
    'javasecurity:S6549', // a file-existence oracle
    'tssecurity:S6105', // a redirect in the browser
    'jssecurity:S8701', // data from an LLM, not from a request
    'pythonsecurity:S5145', // log injection (hotspot in Qualor)
    'pythonsecurity:S6096', // tar-extraction is a hotspot in Qualor
    'gosecurity:S2091',
    'gosecurity:S5135',
    'gosecurity:S5145', // log injection (hotspot in Qualor)
    'roslyn.sonaranalyzer.security.cs:S5145', // log injection (hotspot in Qualor)
    'phpsecurity:S3649',
  ])('leaves %s unmapped: no Qualor issue rule of its class in that language', (key) => {
    expect(SONAR_MAPPING.targets(key)).toEqual([]);
  });

  it("targets only issue rules of the pinned pack (the guide's list of Qualor's security rules)", () => {
    const guide = readFileSync(
      new URL('../../../../../docs/guide/languages-and-analyzers.md', import.meta.url),
      'utf8',
    );
    const rows = [...guide.matchAll(/^\| `(qualor:[a-z]+\/[a-z-]+)`( \(hotspot\))? \|/gm)];
    expect(rows.length).toBeGreaterThanOrEqual(128);
    // SonarQube's taint rules report vulnerabilities: never mapped to a hotspot to review.
    const issues = new Set(rows.filter((m) => m[2] === undefined).map((m) => m[1]));
    for (const row of raw.rules) {
      for (const q of row.qualor.filter((k) => k.startsWith('qualor:'))) {
        expect(issues.has(q), q).toBe(true);
      }
    }
  });

  it('maps the unit-test PMD rules and the JSP Find Security Bugs patterns', () => {
    expect(SONAR_MAPPING.targets('pmd-unit-tests:JUnitTestsShouldIncludeAssert')[0]?.key).toBe(
      'pmd:JUnitTestsShouldIncludeAssert',
    );
    expect(SONAR_MAPPING.targets('findsecbugs-jsp:XSS_JSP_PRINT')[0]?.key).toBe(
      'spotbugs:XSS_JSP_PRINT',
    );
  });

  /** The SonarQube repositories of the curated table and the analyser-owned rows, by the
   * SonarQube language they analyse. */
  const REPOSITORY_LANGUAGE: Record<string, string> = {
    javascript: 'js',
    typescript: 'ts',
    jssecurity: 'js',
    tssecurity: 'ts',
    java: 'java',
    javasecurity: 'java',
    pythonsecurity: 'py',
    gosecurity: 'go',
    'roslyn.sonaranalyzer.security.cs': 'cs',
    squid: 'java',
    csharpsquid: 'cs',
    python: 'py',
    php: 'php',
    ruby: 'ruby',
    go: 'go',
    c: 'c',
    cpp: 'cpp',
  };

  it("keeps every curated target, and every repository row's engine, to an engine of its SonarQube rule's language", () => {
    for (const entry of raw.rules) {
      for (const sonar of entry.sonar) {
        const language = REPOSITORY_LANGUAGE[engineOf(sonar)];
        expect(language, sonar).toBeDefined();
        const engines = SONAR_MAPPING.language(language ?? '')?.engines ?? [];
        for (const q of entry.qualor) {
          expect(engines as readonly string[], `${sonar} -> ${q}`).toContain(engineOf(q));
        }
      }
    }
    for (const row of raw.repositories) {
      const language = REPOSITORY_LANGUAGE[row.repository];
      if (language === undefined) continue; // external_* and community rows analyse no SonarQube language
      const engines = SONAR_MAPPING.language(language)?.engines ?? [];
      expect(engines as readonly string[], row.repository).toContain(row.engine);
    }
  });

  it('gives no key, in any spelling, more targets than one import item carries (8, spec §10.2)', () => {
    // An item with more is marked with its whole mapping component (fix 12c); the shipped table
    // must never need that.
    const aliases = Object.entries(raw.aliases as Record<string, string>);
    for (const entry of raw.rules) {
      for (const sonar of entry.sonar) {
        const [repository = '', id = ''] = [
          sonar.slice(0, sonar.indexOf(':')),
          sonar.slice(sonar.indexOf(':') + 1),
        ];
        const spellings = [
          sonar,
          ...aliases.filter(([, to]) => to === repository).map(([a]) => `${a}:${id}`),
        ];
        for (const k of spellings) {
          expect(SONAR_MAPPING.targets(k).length, k).toBeLessThanOrEqual(8);
        }
      }
    }
  });
});

describe('competing rules (import-sonarqube.md §10.1, ruling S7)', () => {
  it('lists every SonarQube rule sharing a target, through the table and the repositories', () => {
    const rules = SONAR_MAPPING.competingRules(['typescript:S1440']);
    expect(rules).toEqual(['external_eslint_repo:eqeqeq', 'javascript:S1440', 'typescript:S1440']);
    // And the other way round.
    expect(SONAR_MAPPING.competingRules(['external_eslint_repo:eqeqeq'])).toEqual(rules);
  });

  it('spells table keys with their aliases and repository targets with every repository', () => {
    expect(SONAR_MAPPING.competingRules(['java:S108'])).toEqual([
      'external_pmd:EmptyCatchBlock',
      'external_pmd:EmptyControlStatement',
      'java:S108',
      'pmd-unit-tests:EmptyCatchBlock',
      'pmd-unit-tests:EmptyControlStatement',
      'pmd:EmptyCatchBlock',
      'pmd:EmptyControlStatement',
      'squid:S108',
    ]);
  });

  it('adds nothing for an unmapped rule, and every key it lists overlaps', () => {
    expect(SONAR_MAPPING.competingRules(['typescript:S9999', 'nokey'])).toEqual([]);
    const keys = raw.rules.flatMap((e) => e.sonar);
    for (const k of keys) {
      const own = new Set(SONAR_MAPPING.targets(k).map((t) => t.key));
      const listed = SONAR_MAPPING.competingRules([k]);
      expect(listed, k).toContain(k);
      for (const other of listed) {
        expect(
          SONAR_MAPPING.targets(other).some((t) => own.has(t.key)),
          `${k} ~ ${other}`,
        ).toBe(true);
      }
      // Every table key that overlaps is listed.
      for (const other of keys) {
        if (SONAR_MAPPING.targets(other).some((t) => own.has(t.key)))
          expect(listed).toContain(other);
      }
    }
  });
});

describe('mapping components (import-sonarqube.md §10.1, ruling S14)', () => {
  /** The reviewers' probes: U → t; O → t, t2; J → t2; K → t2, t3; L → t3; and a lone S. */
  const chain = loadSonarMapping({
    languages: { ts: { language: 'typescript', engines: ['eslint'] } },
    aliases: { tslegacy: 'typescript' },
    repositories: [
      { repository: 'external_eslint_repo', engine: 'eslint', reason: 'ESLint' },
      { repository: 'eslint_mirror', engine: 'eslint', reason: 'ESLint' },
    ],
    rules: [
      {
        sonar: ['typescript:U'],
        qualor: ['eslint:t'],
        relation: 'overlap',
        reviewed: false,
        reason: 'u',
      },
      {
        sonar: ['typescript:O'],
        qualor: ['eslint:t', 'eslint:t2'],
        relation: 'overlap',
        reviewed: false,
        reason: 'o',
      },
      {
        sonar: ['typescript:J'],
        qualor: ['eslint:t2'],
        relation: 'overlap',
        reviewed: false,
        reason: 'j',
      },
      {
        sonar: ['typescript:K'],
        qualor: ['eslint:t2', 'eslint:t3'],
        relation: 'overlap',
        reviewed: false,
        reason: 'k',
      },
      {
        sonar: ['typescript:L'],
        qualor: ['eslint:t3'],
        relation: 'overlap',
        reviewed: false,
        reason: 'l',
      },
      {
        sonar: ['typescript:S'],
        qualor: ['eslint:s'],
        relation: 'overlap',
        reviewed: false,
        reason: 's',
      },
    ],
  });

  it('joins rules through any chain of shared targets, not only direct ones', () => {
    const k = chain.component('typescript:J');
    expect(k).toBe('eslint:t');
    for (const r of ['typescript:U', 'typescript:O', 'typescript:K', 'typescript:L']) {
      expect(chain.component(r), r).toBe(k);
    }
    // competingRules stops after one hop; the component does not.
    expect(chain.competingRules(['typescript:L'])).not.toContain('typescript:U');
    expect(chain.componentRules(k!)).toEqual([
      'eslint_mirror:t',
      'eslint_mirror:t2',
      'eslint_mirror:t3',
      'external_eslint_repo:t',
      'external_eslint_repo:t2',
      'external_eslint_repo:t3',
      'tslegacy:J',
      'tslegacy:K',
      'tslegacy:L',
      'tslegacy:O',
      'tslegacy:U',
      'typescript:J',
      'typescript:K',
      'typescript:L',
      'typescript:O',
      'typescript:U',
    ]);
    expect(chain.component('typescript:S')).toBe('eslint:s');
    expect(chain.component('tslegacy:S')).toBe('eslint:s');
  });

  it('keys a component of repository-mapped rules by its target, shared by every repository of the engine', () => {
    const k = chain.component('external_eslint_repo:plugin/rule');
    expect(k).toBe('eslint:plugin/rule');
    expect(chain.component('eslint_mirror:plugin/rule')).toBe(k);
    expect(chain.componentRules(k!)).toEqual([
      'eslint_mirror:plugin/rule',
      'external_eslint_repo:plugin/rule',
    ]);
    // A repository key of a table target joins the table's component.
    expect(chain.component('eslint_mirror:t3')).toBe('eslint:t');
    expect(chain.component('typescript:nothing')).toBeNull();
    expect(chain.component('nokey')).toBeNull();
    expect(chain.componentsOf(['typescript:U', 'typescript:L', 'nokey', 'typescript:S'])).toEqual([
      'eslint:s',
      'eslint:t',
    ]);
  });

  it('spans the shipped table: every key sharing a target is in its component, and every rule listed is', () => {
    expect(SONAR_MAPPING.componentRules(SONAR_MAPPING.component('typescript:S1440')!)).toEqual([
      'external_eslint_repo:eqeqeq',
      'javascript:S1440',
      'typescript:S1440',
    ]);
    expect(SONAR_MAPPING.component('squid:S108')).toBe(
      SONAR_MAPPING.component('pmd:EmptyCatchBlock'),
    );
    const keys = raw.rules.flatMap((e) => e.sonar);
    for (const k of keys) {
      const c = SONAR_MAPPING.component(k);
      expect(c, k).not.toBeNull();
      const listed = SONAR_MAPPING.componentRules(c!);
      expect(listed, k).toContain(k);
      for (const other of listed) expect(SONAR_MAPPING.component(other), other).toBe(c);
      for (const other of SONAR_MAPPING.competingRules([k])) expect(listed, k).toContain(other);
    }
  });
});
