import { z } from 'zod';
import { BUILTIN_ENGINES, ENGINE_ID_PATTERN } from '../report/taxonomy';
import { PHPSTAN_DEFAULT_LEVEL } from '../rules/phpstan';
import {
  normalizeTargetRuby,
  RUBOCOP_DEFAULT_TARGET_RUBY,
  RUBOCOP_SELECTOR,
  RUBOCOP_TARGET_RUBIES,
  RUBOCOP_VERSION,
  rubocopSelectorKnown,
} from '../rules/rubocop';
import { GOSEC_DEFAULT_EXCLUDE, GOSEC_RULE_ID, GOSEC_RULES, GOSEC_VERSION } from '../rules/golang';
import {
  CPPCHECK_ADDONS,
  CPPCHECK_ENABLE_GROUPS,
  DEFAULT_CPPCHECK_ENABLE,
  DEFAULT_CPPCHECK_SUPPRESSED,
} from '../rules/cfamily';
import { RUFF_SELECTOR, RUFF_VERSION, ruffSelectorKnown } from '../rules/ruff';

const SCANNABLE_LANGUAGES = [
  'typescript',
  'javascript',
  'java',
  'csharp',
  'python',
  'html',
  'css',
  'kotlin',
  'swift',
  'php',
  'ruby',
  'go',
  'c',
  'cpp',
] as const;

export const BUILTIN_EXCLUDES: readonly string[] = [
  '**/node_modules/**',
  '**/.git/**',
  '**/dist/**',
  '**/build/**',
  '**/target/**',
  '**/*.min.js',
  '**/*.min.css',
  '**/*.min.mjs',
  '**/*.min.cjs',
  '**/vendor/**',
  // The scanner's own session files (config.md §6.1).
  '.qualor/**',
  // .NET build output and generated C# (a bare **/bin/** holds source in other ecosystems).
  '**/obj/**',
  '**/bin/Debug/**',
  '**/bin/Release/**',
  '**/*.g.cs',
  '**/*.g.i.cs',
  '**/*.Designer.cs',
  // Python virtual environments, caches and installed packages (the directories Ruff leaves out itself).
  '**/.venv/**',
  '**/venv/**',
  '**/.tox/**',
  '**/.nox/**',
  '**/__pycache__/**',
  '**/__pypackages__/**',
  '**/.eggs/**',
  '**/site-packages/**',
  // Swift dependency checkouts and build output: CocoaPods, Carthage, Swift Package Manager (plan 8F).
  '**/Pods/**',
  '**/Carthage/**',
  '**/.build/**',
  // Ruby: Bundler's local settings and install directory, and Rails' generated schema (plan 9B).
  '**/.bundle/**',
  '**/db/schema.rb',
  // Go test data, which the go tool itself ignores, and generated protobuf code (plan 9C).
  '**/testdata/**',
  '**/*.pb.go',
  // C and C++ build output: CMake's own directories, CLion's build directories and CMake
  // FetchContent checkouts (plan 9D). `**/build/**` is excluded above already.
  '**/CMakeFiles/**',
  '**/cmake-build-*/**',
  '**/_deps/**',
];

const enabled = z.union([z.literal('auto'), z.boolean()]).default('auto');
const timeout = (seconds: number) => z.number().int().positive().max(86_400).default(seconds);
/**
 * A Ruff selector (or a value `extra` allows): the shape first, then — so a typo is a config error
 * naming it, not a Ruff exit 2 — `ALL` or a prefix of a code Ruff RUFF_VERSION has.
 */
const ruffSelector = (extra: (s: string) => boolean, shape: string) =>
  z.string().superRefine((s, ctx) => {
    if (extra(s)) return;
    if (!RUFF_SELECTOR.test(s)) ctx.addIssue({ code: 'custom', message: shape });
    else if (!ruffSelectorKnown(s)) {
      ctx.addIssue({
        code: 'custom',
        message: `unknown Ruff rule selector "${s}": no rule of Ruff ${RUFF_VERSION} starts with it`,
      });
    }
  });

/**
 * A RuboCop selector (or a value `extra` allows): the shape first, then — so a typo is a config
 * error naming it, not a RuboCop exit 2 — a department or a cop RuboCop RUBOCOP_VERSION has.
 */
const rubocopSelector = (extra: (s: string) => boolean, shape: string) =>
  z.string().superRefine((s, ctx) => {
    if (extra(s)) return;
    if (!RUBOCOP_SELECTOR.test(s)) ctx.addIssue({ code: 'custom', message: shape });
    else if (!rubocopSelectorKnown(s)) {
      ctx.addIssue({
        code: 'custom',
        message: `unknown RuboCop department or cop "${s}": RuboCop ${RUBOCOP_VERSION} has none of that name`,
      });
    }
  });
const globs = z.array(z.string().min(1)).default([]);

/**
 * Semgrep registry ids and URLs (`https://`, `git+https://`, …) fetch rules over the network
 * (config.md §6).
 */
function isRegistryConfig(c: string): boolean {
  return c === 'auto' || /^[prs]\//.test(c) || isUrl(c);
}

/**
 * A URL scheme (`https://`, `jar:file:`, …), but not a Windows drive path (`C:\`): PMD would
 * download such a ruleset (config.md §6).
 */
export function isUrl(c: string): boolean {
  return /^[A-Za-z][A-Za-z0-9+.-]*:/.test(c) && !/^[A-Za-z]:[\\/]/.test(c);
}

const noToken = z.object({ token: z.never().optional() });

const languages = z
  .union([z.literal('auto'), z.array(z.enum(SCANNABLE_LANGUAGES))])
  .default('auto');

/** A repository-relative directory: no absolute path, `..` segment or backslash (plan 9D). */
const repoDir = z
  .string()
  .min(1)
  .refine(
    (p) =>
      !p.startsWith('/') &&
      !/^[A-Za-z]:/.test(p) &&
      !p.includes('\\') &&
      !p.split('/').includes('..'),
    { message: 'must be a directory inside the repository, written with /' },
  );
/** `-D` values: a macro name, optionally `=value`, without whitespace (plan 9D). */
const define = z.string().regex(/^[A-Za-z_]\w*(=\S*)?$/, {
  message: 'must be NAME or NAME=value without spaces',
});
/** null: look for compile_commands.json; false: none; else a repository file (config.md §6.2). */
const compileCommands = z
  .union([z.literal(false), z.string().min(1)])
  .nullable()
  .default(null);

const analyzers = z
  .strictObject({
    eslint: z
      .strictObject({
        enabled,
        configFile: z.string().nullable().default(null),
        args: z.array(z.string()).default([]),
        timeoutSeconds: timeout(900),
      })
      .prefault({}),
    // SonarQube-compatible JS/TS rules (eslint-plugin-sonarjs 2.0.4, LGPL-3.0), a separate pass
    // from Qualor's own ESLint (§6).
    sonarjs: z
      .strictObject({ enabled, timeoutSeconds: timeout(900), typeChecking: enabled })
      .default({ enabled: 'auto', timeoutSeconds: 900, typeChecking: 'auto' }),
    // Python (plan 8C): Ruff with Qualor's own rule selection, never the project's Ruff
    // configuration (config.md §6).
    ruff: z
      .strictObject({
        enabled,
        select: z
          .array(
            ruffSelector(
              (s) => s === 'qualor-default',
              'a Ruff rule selector (F, B, S608, PLE, ALL…) or qualor-default',
            ),
          )
          .min(1, { message: 'list at least one rule selector, or set enabled: false' })
          .default(['qualor-default']),
        ignore: z
          .array(ruffSelector(() => false, 'a Ruff rule selector (F, B, S608, PLE…)'))
          .default([]),
        timeoutSeconds: timeout(600),
      })
      .prefault({}),
    pmd: z
      .strictObject({
        enabled,
        rulesets: z
          .array(
            z
              .string()
              .min(1)
              .refine((r) => !isUrl(r), {
                message:
                  'use a local ruleset file or a PMD classpath ruleset, not a URL (PMD would download it)',
              })
              .refine((r) => !r.includes(','), {
                message:
                  'a ruleset cannot contain a comma (PMD splits --rulesets on commas); list each ruleset as its own entry',
              }),
          )
          .default(['qualor-default']),
        timeoutSeconds: timeout(900),
      })
      .prefault({}),
    spotbugs: z
      .strictObject({
        enabled,
        classDirs: z
          .array(z.string().min(1))
          .default(['target/classes', 'build/classes/java/main']),
        auxClasspathFile: z.string().nullable().default(null),
        timeoutSeconds: timeout(1200),
      })
      .prefault({}),
    semgrep: z
      .strictObject({
        enabled,
        binary: z.enum(['auto', 'semgrep', 'opengrep']).default('auto'),
        configs: z
          .array(
            z
              .string()
              .min(1)
              .refine((c) => !isRegistryConfig(c), {
                message:
                  'registry configs download rules over the network; use local rule files (write a local directory named p/, r/ or s/ as ./p/…)',
              }),
          )
          .min(1, { message: 'list at least one config, or set enabled: false' })
          .default(['qualor-default']),
        timeoutSeconds: timeout(900),
      })
      .prefault({}),
    // Qualor's own security rules (plan 6B-1, config.md §6): the qualor-rules pack of the
    // qualor/scanner image on OpenGrep. No key names rules: the pack never comes from the checkout.
    qualor: z.strictObject({ enabled, timeoutSeconds: timeout(900) }).prefault({}),
    gitleaks: z
      .strictObject({
        enabled: z.union([z.literal('auto'), z.boolean()]).default(true),
        configFile: z.string().nullable().default(null),
        timeoutSeconds: timeout(300),
      })
      .prefault({}),
    // Dependency vulnerabilities (plan 2B). No config file: a repository `trivy.yaml` is never
    // read (config.md §6), so the only repository input is the lockfiles and `.trivyignore`.
    trivy: z
      .strictObject({
        enabled,
        timeoutSeconds: timeout(600),
        // Dependency licences (6M): a second, offline Trivy pass over the lockfiles. 'auto' runs
        // it where lockfiles exist; false skips it.
        licenses: z.union([z.literal('auto'), z.boolean()]).default('auto'),
        licenseTimeoutSeconds: timeout(300),
      })
      .prefault({}),
    // Infrastructure as code (0.16): a second Trivy pass with the misconfiguration scanner, on
    // Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles and ARM templates. No other keys.
    'trivy-iac': z.strictObject({ enabled, timeoutSeconds: timeout(600) }).prefault({}),
    // C# (plan 2D): the Roslyn analyzers run inside the project's own build between
    // `qualor dotnet begin` and `end` (config.md §6.1). The CLI runs nothing, so no timeout.
    roslyn: z
      .strictObject({
        enabled,
        bundledAnalyzers: z.boolean().default(true),
        // Also add the bundled SonarAnalyzer.CSharp 9.32.0.97167 (only with bundledAnalyzers); a
        // project's own SonarAnalyzer wins (config.md §3).
        sonarAnalyzer: z.boolean().default(true),
      })
      .prefault({}),
    // CSS and SCSS (plan 8D): Qualor's own stylelint, with the project's JSON/YAML config or
    // Qualor's default; never an executable config (config.md §6).
    stylelint: z
      .strictObject({
        enabled,
        configFile: z.string().min(1).nullable().default(null),
        timeoutSeconds: timeout(600),
      })
      .prefault({}),
    // HTML (plan 8D): Qualor's own HTMLHint, with the root .htmlhintrc or Qualor's rule set.
    htmlhint: z
      .strictObject({
        enabled,
        configFile: z.string().min(1).nullable().default(null),
        timeoutSeconds: timeout(300),
      })
      .prefault({}),
    // Kotlin (plan 8E): detekt 1.23.8 from the qualor/scanner image, run on its JRE (config.md §6).
    // configFile null: the first of config/detekt/detekt.yml, config/detekt.yml, detekt.yml,
    // .detekt.yml, else detekt's own default rule set.
    detekt: z
      .strictObject({
        enabled,
        configFile: z.string().min(1).nullable().default(null),
        timeoutSeconds: timeout(900),
      })
      .prefault({}),
    // Swift (plan 8F): SwiftLint's static Linux build, with the project's .swiftlint.yml read and
    // filtered by Qualor, or SwiftLint's default rules (config.md §6). `qualor-default` forces the
    // default.
    swiftlint: z
      .strictObject({
        enabled,
        configFile: z.string().min(1).nullable().default(null),
        timeoutSeconds: timeout(600),
      })
      .prefault({}),
    // PHP (plan 9A): PHPStan from the qualor/scanner image with Qualor's own configuration; never
    // the project's phpstan.neon, bootstrap files or Composer autoloader (config.md §6).
    phpstan: z
      .strictObject({
        enabled,
        level: z
          .union([z.number().int().min(0).max(10), z.literal('max')])
          .default(PHPSTAN_DEFAULT_LEVEL),
        memoryLimit: z
          .string()
          .regex(/^(-1|[1-9]\d{0,5}[MG])$/, {
            message: 'a memory size such as 512M or 2G, or -1',
          })
          .default('2G'),
        timeoutSeconds: timeout(900),
      })
      .prefault({}),
    // Ruby (plan 9B): RuboCop on Qualor's own Ruby, with Qualor's own cop selection, never the
    // project's RuboCop configuration (config.md §6).
    rubocop: z
      .strictObject({
        enabled,
        select: z
          .array(
            rubocopSelector(
              (s) => s === 'qualor-default',
              'a RuboCop department (Lint, Security, Style…), a cop (Style/StringLiterals) or qualor-default',
            ),
          )
          .min(1, { message: 'list at least one department or cop, or set enabled: false' })
          .default(['qualor-default']),
        ignore: z
          .array(
            rubocopSelector(
              () => false,
              'a RuboCop department (Lint, Style…) or a cop (Style/StringLiterals)',
            ),
          )
          .default([]),
        targetRubyVersion: z
          .union([z.string(), z.number()])
          .refine((v) => RUBOCOP_TARGET_RUBIES.includes(normalizeTargetRuby(v)), {
            message: `a Ruby version RuboCop ${RUBOCOP_VERSION} can parse (${RUBOCOP_TARGET_RUBIES.join(', ')})`,
          })
          .default(RUBOCOP_DEFAULT_TARGET_RUBY),
        timeoutSeconds: timeout(600),
      })
      .prefault({}),
    // Go (plan 9C): staticcheck, go vet and gosec through Qualor's Go runner in the qualor/scanner
    // image, offline, on the scan's Go modules (config.md §6).
    staticcheck: z.strictObject({ enabled, timeoutSeconds: timeout(900) }).prefault({}),
    govet: z.strictObject({ enabled, timeoutSeconds: timeout(900) }).prefault({}),
    gosec: z
      .strictObject({
        enabled,
        exclude: z
          .array(
            z
              .string()
              .regex(GOSEC_RULE_ID, 'a gosec rule id such as G104')
              .refine((id) => GOSEC_RULES.has(id), {
                message: `not a rule of gosec ${GOSEC_VERSION}`,
              }),
          )
          .default([...GOSEC_DEFAULT_EXCLUDE]),
        timeoutSeconds: timeout(900),
      })
      .prefault({}),
    // C and C++ (plan 9D, config.md §6.2): cppcheck built into qualor/scanner, run on a checked
    // copy of the files, with Qualor's rewrite of a compile database when there is one.
    cppcheck: z
      .strictObject({
        enabled,
        enable: z.array(z.enum(CPPCHECK_ENABLE_GROUPS)).default([...DEFAULT_CPPCHECK_ENABLE]),
        // Ids that are off by default (ruling D9-14) and that this project wants on: only those.
        select: z.array(z.enum(DEFAULT_CPPCHECK_SUPPRESSED)).default([]),
        includePaths: z.array(repoDir).default([]),
        defines: z.array(define).default([]),
        compileCommands,
        // Issue #33: addons of cppcheck's own install, by name; a repository file for MISRA's texts.
        addons: z.array(z.enum(CPPCHECK_ADDONS)).default([]),
        misraRuleTexts: z.string().min(1).nullable().default(null),
        timeoutSeconds: timeout(1800),
      })
      .prefault({}),
    // The clang-tidy on PATH (never bundled), only with a compile database; the project's
    // .clang-tidy is read and filtered by Qualor (config.md §6.2). `qualor-default` forces
    // Qualor's checks.
    'clang-tidy': z
      .strictObject({
        enabled,
        configFile: z.string().min(1).nullable().default(null),
        compileCommands,
        timeoutSeconds: timeout(3600),
      })
      .prefault({}),
  })
  .prefault({});

/** A layer's name, as messages and rules quote it. It starts with a letter, so YAML keeps its order. */
const LAYER_NAME = /^[A-Za-z][\w.-]{0,63}$/;
const MAX_LAYERS = 100;
const MAX_LAYER_GLOBS = 100;

const layerGlob = z
  .string()
  .min(1)
  .max(1_024)
  .refine((glob) => !glob.startsWith('!') || glob.startsWith('!('), {
    message: 'a layer cannot leave files out with "!": list them in a layer before this one',
  });

/**
 * The architecture rules (0.22): which files make up a layer, and which layers a layer may depend
 * on. A file belongs to the first layer that matches it; a layer without a rule is free.
 */
const architecture = z
  .strictObject({
    layers: z
      .record(
        z.string().regex(LAYER_NAME),
        z.preprocess(
          (value) => (typeof value === 'string' ? [value] : value),
          z.array(layerGlob).min(1).max(MAX_LAYER_GLOBS),
        ),
        {
          error: (issue) =>
            issue.code === 'invalid_key'
              ? 'a layer name starts with a letter and has at most 64 letters, digits, ".", "_" or "-"'
              : undefined,
        },
      )
      .refine((layers) => Object.keys(layers).length > 0, { message: 'name at least one layer' })
      .refine((layers) => Object.keys(layers).length <= MAX_LAYERS, {
        message: `at most ${MAX_LAYERS} layers`,
      }),
    rules: z.record(z.string(), z.array(z.string()).max(MAX_LAYERS)).default({}),
  })
  .superRefine((section, ctx) => {
    const known = (name: string) => Object.hasOwn(section.layers, name);
    const unknown = (name: string, path: (string | number)[]) =>
      ctx.addIssue({
        code: 'custom',
        path: ['rules', ...path],
        message: `no layer "${name}" in architecture.layers`,
      });
    for (const [layer, allowed] of Object.entries(section.rules)) {
      if (!known(layer)) unknown(layer, [layer]);
      allowed.forEach((name, i) => {
        if (!known(name)) unknown(name, [layer, i]);
      });
    }
  });

export const configSchema = z
  .strictObject({
    version: z.literal(1),
    project: z
      .strictObject({
        key: z
          .string()
          .regex(/^[A-Za-z0-9._\-/:]{1,255}$/)
          .optional(),
        name: z.string().min(1).max(255).optional(),
        version: z.string().max(100).optional(),
        organization: z
          .string()
          .regex(/^[a-z0-9][a-z0-9-]{1,63}$/)
          .optional(),
      })
      .prefault({}),
    server: z
      .strictObject({
        ...noToken.shape,
        url: z
          .url({ protocol: /^https?$/ })
          .meta({ pattern: '^[Hh][Tt][Tt][Pp][Ss]?://' })
          .optional(),
        timeoutSeconds: timeout(30),
        caFile: z.string().nullable().default(null),
      })
      .prefault({}),
    sources: z
      .strictObject({
        include: z.array(z.string().min(1)).default(['**/*']),
        exclude: globs,
        useGitignore: z.boolean().default(true),
      })
      .prefault({}),
    tests: z
      .strictObject({
        include: z
          .array(z.string().min(1))
          .default([
            '**/*.test.*',
            '**/*.spec.*',
            '**/__tests__/**',
            '**/src/test/**',
            '**/src/androidTest/**',
            '**/src/*Test/**',
            '**/*Tests/**',
            '**/test/**/*.cs',
            '**/tests/**/*.cs',
            '**/test_*.py',
            '**/*_test.py',
            '**/*_test.go',
            '**/conftest.py',
            '**/tests.py',
            '**/tests/**/*.py',
            '**/*Test.php',
            '**/*_spec.rb',
            '**/*_test.rb',
            '**/spec/**/*.rb',
            '**/test/**/*.rb',
          ]),
        exclude: globs,
      })
      .prefault({}),
    languages,
    analyzers,
    architecture: architecture.optional(),
    sarif: z
      .array(
        z.strictObject({
          path: z.string().min(1),
          engine: z
            .string()
            .regex(ENGINE_ID_PATTERN)
            .refine((e) => !(BUILTIN_ENGINES as readonly string[]).includes(e), {
              message: 'engine id is reserved for built-in analyzers',
            })
            .optional(),
        }),
      )
      .default([]),
    coverage: z
      .strictObject({
        reports: z
          .array(
            z.strictObject({
              path: z.string().min(1),
              format: z.enum(['auto', 'lcov', 'cobertura', 'jacoco', 'gocover']).default('auto'),
            }),
          )
          .default([]),
        pathPrefixes: z.array(z.string()).default([]),
      })
      .prefault({}),
    duplication: z
      .strictObject({
        enabled: z.boolean().default(true),
        minTokens: z.number().int().min(10).default(100),
        minLines: z.number().int().min(2).default(10),
        exclude: globs,
      })
      .prefault({}),
    newCode: z
      .strictObject({ referenceBranch: z.string().min(1).nullable().default(null) })
      .prefault({}),
    scm: z
      .strictObject({
        autoFetch: z.boolean().default(true),
        mainBranch: z.string().min(1).nullable().default(null),
      })
      .prefault({}),
    gate: z
      .strictObject({
        wait: z.boolean().default(true),
        timeoutSeconds: timeout(300),
        failOnError: z.boolean().default(true),
      })
      .prefault({}),
  })
  .extend(noToken.shape);

export type QualorConfigInput = z.input<typeof configSchema>;
export type QualorConfig = z.output<typeof configSchema>;
export type ArchitectureConfig = NonNullable<QualorConfig['architecture']>;

/** One indented `path: message` line per issue. */
function issueLines(issues: readonly { path: string; message: string }[]): string {
  return issues.map((i) => `  ${i.path}: ${i.message}`).join('\n');
}

export class ConfigError extends Error {
  constructor(readonly issues: { path: string; message: string }[]) {
    super(`invalid qualor.yml:\n${issueLines(issues)}`);
    this.name = 'ConfigError';
  }
}

/**
 * A plain `z.union` reports a failure with `code: 'invalid_union'` at the union's own
 * path, bundling each branch's issues inside `errors` without folding their (relative)
 * paths back in — so `languages: ['cobol']` would otherwise surface `languages` rather
 * than `languages.0`. This walks into the branch whose issues reach the greatest path
 * depth (the "closest" structural match, e.g. the array branch over the `'auto'` literal
 * branch) and reports every issue from that branch — not just the deepest one — so
 * `languages: ['cobol', 'rust']` reports both `languages.0` and `languages.1`. When
 * every branch is equally shallow (a genuine type mismatch, e.g. `enabled: 5` failing
 * both `'auto'` and `boolean`), it falls back to a single issue at the union's own path.
 */
function resolveIssue(issue: z.core.$ZodIssue): { path: PropertyKey[]; message: string }[] {
  if (issue.code !== 'invalid_union') return [{ path: [...issue.path], message: issue.message }];
  let best: { path: PropertyKey[]; message: string }[] = [
    { path: [...issue.path], message: issue.message },
  ];
  let bestDepth = issue.path.length;
  for (const branch of issue.errors) {
    const resolved = branch.flatMap((sub) =>
      resolveIssue(sub).map((r) => ({ path: [...issue.path, ...r.path], message: r.message })),
    );
    const depth = resolved.reduce((max, r) => Math.max(max, r.path.length), 0);
    if (depth > bestDepth) {
      best = resolved;
      bestDepth = depth;
    }
  }
  return best;
}

export function parseConfig(raw: unknown): QualorConfig {
  const result = configSchema.safeParse(raw);
  if (result.success) return result.data;
  throw new ConfigError(
    result.error.issues.flatMap((i) => {
      if (i.code === 'unrecognized_keys' && i.path.length === 0) {
        return [{ path: i.keys.join(','), message: i.message }];
      }
      return resolveIssue(i).map((r) => ({ path: r.path.join('.'), message: r.message }));
    }),
  );
}

const VAR = /\$\{([A-Za-z_]\w*)(?::-([^}]*))?\}/g;

export interface InterpolateOptions {
  /**
   * Names that must never be interpolated (e.g. secrets): a reference to one resolves to the
   * empty string, ignoring both its value and any `:-default`, and `onDenied` is called instead
   * of `warn`. Checked inside the single replacement pass, so no text produced by a replacement
   * is ever scanned again (`$${SECRET}{SECRET}` stays the literal `${SECRET}`).
   */
  deny?: (name: string) => boolean;
  onDenied?: (name: string) => void;
}

/**
 * Replaces `${VAR}` and `${VAR:-default}` in every string of `value`, recursively, in a single
 * pass per string: substituted values are never re-scanned.
 */
export function interpolateEnv(
  value: unknown,
  env: Record<string, string | undefined>,
  warn: (name: string) => void,
  options: InterpolateOptions = {},
): unknown {
  if (typeof value === 'string') {
    return value.replace(VAR, (_m, name: string, fallback: string | undefined) => {
      if (options.deny?.(name) === true) {
        options.onDenied?.(name);
        return '';
      }
      const v = env[name];
      if (v !== undefined) return v;
      if (fallback !== undefined) return fallback;
      warn(name);
      return '';
    });
  }
  if (Array.isArray(value)) return value.map((v) => interpolateEnv(v, env, warn, options));
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, interpolateEnv(v, env, warn, options)]),
    );
  }
  return value;
}
