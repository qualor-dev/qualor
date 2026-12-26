// Qualor's sonarjs pass (config.md §6): eslint-plugin-sonarjs 2.0.4 (LGPL-3.0, frozen: later
// versions are under the SONAR Source-Available License) with its own `recommended` config, run by
// Qualor's own ESLint 9. Never loads the project's config, plugins or node_modules: everything is
// imported from this directory, and ESLint gets the config inline (overrideConfigFile: true).
//   node run.mjs --root <dir> --out <file.sarif> [--files <list.json>] [--type-checking on|off]
//                [--exclude <glob>]...
// Writes a SARIF 2.1.0 log keyed by RSPEC ids (S1192) and prints one JSON line
// {"typeChecking":"on"|"off"|"fallback","files":N,"parseErrors":N,"disabledRules":["S…"]}.
// Exit 0 whenever the log is written, 2 on an internal error.
// With --files (a JSON array of paths, what the CLI passes: the scan's in-scope JS/TS files, so
// Qualor's excludes and .gitignore apply), it lints exactly those, after checking each again: a
// regular JS/TS file inside --root, reached without a symbolic link or junction, never under
// node_modules or .git. Without it, it lints the regular files it finds itself under --root, with
// the same rules. An --exclude can narrow either set but never widen it.
import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { availableParallelism, totalmem } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';
import { ESLint } from 'eslint';
import sonarjs from 'eslint-plugin-sonarjs';
import tsParser, { clearCaches } from '@typescript-eslint/parser';
import ts from 'typescript';

const here = path.dirname(fileURLToPath(import.meta.url));

// S7060 (no-self-import) decorates eslint-plugin-import's rule, whose resolver lookup
// (eslint-module-utils resolve.js `requireResolver`) require()s `eslint-import-resolver-<name>`
// resolved relative to the linted file first: a checkout committing
// node_modules/eslint-import-resolver-node would run its code inside the scan, and no
// `import/resolver` setting avoids that lookup. So the same rule is rebuilt here around the
// bundled resolver, called in-process: it only reads package.json files to resolve a path, and
// never loads a module from the checkout. The plugin's own S7060 decorator still wraps it.
const requireHere = createRequire(import.meta.url);
const requireSonarjs = createRequire(
  requireHere.resolve('eslint-plugin-sonarjs/cjs/S7060/index.js'),
);
const requireImport = createRequire(requireSonarjs.resolve('eslint-plugin-import'));

/** S7060 with the bundled eslint-import-resolver-node, never one found next to the linted file. */
export function safeNoSelfImport() {
  const original = requireImport('eslint-plugin-import').rules['no-self-import'];
  const moduleVisitor = requireImport('eslint-module-utils/moduleVisitor').default;
  const resolver = requireImport('eslint-import-resolver-node');
  const { decorate } = requireSonarjs('./decorator.js');
  return decorate({
    meta: original.meta,
    create(context) {
      const file = context.physicalFilename ?? context.filename;
      return moduleVisitor(
        (source, node) => {
          if (file === '<text>') return;
          const resolved = resolver.resolve(source.value, file, {});
          if (resolved.found && resolved.path === file)
            context.report({ node, message: 'Module imports itself.' });
        },
        { commonjs: true },
      );
    },
  });
}

/** The plugin, with S7060 replaced by `safeNoSelfImport()`: what the pass registers as `sonarjs`. */
export function safePlugin() {
  return { ...sonarjs, rules: { ...sonarjs.rules, 'no-self-import': safeNoSelfImport() } };
}

// A rule's documentation: SonarCloud's public rule browser (the `sonarsource` organisation, no
// account needed), since rules.sonarsource.com no longer resolves. SonarCloud has the rules below
// under `typescript:` only. The same links as sonarjsHelpUri() of packages/shared (this file is
// installed alone and cannot import it; run.test.ts checks the two agree for every bundled key).
const TYPESCRIPT_ONLY = new Set([
  'S1444',
  'S4023',
  'S4156',
  'S4322',
  'S4323',
  'S4324',
  'S4327',
  'S4328',
  'S4335',
  'S4621',
  'S4622',
  'S4623',
  'S4782',
  'S4798',
  'S6564',
  'S6571',
  'S6572',
  'S6598',
  'S6606',
  'S6759',
]);

/** The documentation link of an RSPEC key (`S3776`). */
export function helpUriOf(key) {
  const rule = encodeURIComponent(
    `${TYPESCRIPT_ONLY.has(key) ? 'typescript' : 'javascript'}:${key}`,
  );
  return `https://sonarcloud.io/organizations/sonarsource/rules?open=${rule}&rule_key=${rule}`;
}

/** Paths never linted and directories never entered, whatever the excludes say. */
const NEVER = ['**/node_modules/**', '**/.git/**'];
const NEVER_DIRS = new Set(['node_modules', '.git']);
const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/;
/** Files larger than 1 MiB are skipped as defence in depth (matching the CLI's MAX_ANALYZED_BYTES). */
export const MAX_FILE_BYTES = 1024 * 1024;

// The rule named in the error ESLint throws when a rule crashes: "Error while loading rule
// 'sonarjs/<name>'" (in create) or "Rule: \"sonarjs/<name>\"" (while linting a file).
const CRASHED_RULE = /rule '(sonarjs\/[\w-]+)'|Rule: "(sonarjs\/[\w-]+)"/;
// Decorated ESLint core rules whose ESLint 9 implementation reads options that ESLint 8 (which
// SonarJS 2.0.4 was built against) defaulted itself; ESLint 9 fills them only from a core rule's
// own meta.defaultOptions, which the plugin's wrapper does not carry, so without these they crash
// on create. The values are ESLint 9's defaults, i.e. what the same rules did under ESLint 8.
// S2430 (new-cap) gets ESLint's full default options plus one exception: a call to an HTTP-verb
// method such as `client.GET()` (openapi-fetch style clients) is not a constructor call. ESLint
// tests the pattern against the callee's source text and keeps its built-in exceptions
// (`Number()`, `String()`, ...) whatever the options say, so `Foo()`, `obj.Foo()`, `obj.GETTER()`
// and `obj.Get()` are still reported.
export const OPTIONS = {
  'sonarjs/new-cap': [
    {
      capIsNew: true,
      capIsNewExceptions: [
        'Array',
        'Boolean',
        'Date',
        'Error',
        'Function',
        'Number',
        'Object',
        'RegExp',
        'String',
        'Symbol',
        'BigInt',
      ],
      capIsNewExceptionPattern: String.raw`\.(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE)$`,
      newIsCap: true,
      newIsCapExceptions: [],
      properties: true,
    },
  ],
  'sonarjs/no-empty-function': [{ allow: [] }],
  'sonarjs/no-unused-expressions': [
    {
      allowShortCircuit: false,
      allowTernary: false,
      allowTaggedTemplates: false,
      enforceForJSX: false,
      ignoreDirectives: false,
    },
  ],
};

const stderr = (line) => process.stderr.write(line);

/**
 * The excludes that only narrow the linted set. A negated (`!`) pattern would re-include what
 * another ignore leaves out (node_modules among them), so it is dropped, with a note on stderr.
 */
export function usableExcludes(excludes, warn = stderr) {
  return excludes.filter((glob) => {
    if (!glob.trimStart().startsWith('!')) return true;
    warn(
      `sonarjs: ignoring the negated --exclude ${JSON.stringify(glob)}: an exclude never re-includes files\n`,
    );
    return false;
  });
}

function isWithinSizeLimit(full, maxBytes) {
  try {
    return lstatSync(full).size <= maxBytes;
  } catch {
    return false;
  }
}

/**
 * Every regular JS/TS file under `root`, found without following links: a symbolic link or a
 * junction (to a file or a directory, inside the checkout or outside it) is neither linted nor
 * entered, and node_modules and .git are never entered.
 */
export function sourceFiles(root, maxBytes = MAX_FILE_BYTES) {
  const out = [];
  const visit = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!NEVER_DIRS.has(entry.name)) visit(full);
      } else if (entry.isFile() && SOURCE.test(entry.name) && isWithinSizeLimit(full, maxBytes)) {
        out.push(full);
      }
    }
  };
  visit(root);
  return out.sort();
}

/**
 * The entries of a --files list that may be linted: absolute paths (a relative entry is taken
 * relative to `root`) of regular JS/TS files inside `root`, reached without a symbolic link or
 * junction in any component, and never under node_modules or .git. The list comes from the CLI,
 * but each entry is checked against the disk again here, as `sourceFiles` would find it.
 * `maxBytes` defaults to `Infinity` so callers that check buffer sizes themselves (e.g. an editor
 * worker) keep their own size error; `main()` passes `MAX_FILE_BYTES`.
 */
export function listedFiles(root, entries, warn = stderr, maxBytes = Infinity) {
  const realRoot = realpathSync(root);
  const out = new Set();
  let dropped = 0;
  for (const entry of entries) {
    const full = typeof entry === 'string' ? path.resolve(root, entry) : undefined;
    const rel = full === undefined ? '' : path.relative(root, full);
    const ok =
      rel !== '' &&
      rel !== '..' &&
      !rel.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(rel) &&
      SOURCE.test(full) &&
      !rel.split(path.sep).some((part) => NEVER_DIRS.has(part)) &&
      (() => {
        try {
          // lstat: the file itself is no link; realpath: no directory on the way is one either.
          const st = lstatSync(full);
          return (
            st.isFile() && st.size <= maxBytes && realpathSync(full) === path.join(realRoot, rel)
          );
        } catch {
          return false;
        }
      })();
    if (ok) out.add(full);
    else dropped += 1;
  }
  if (dropped > 0)
    warn(`sonarjs: ${dropped} listed file(s) not linted (not a regular source file inside the root)
`);
  return [...out].sort();
}

/**
 * `lint()`, again with each rule that crashes turned off (`disabled` collects the rule ids, which
 * `lint` must honour), so one rule failing on one file never loses the whole pass.
 */
export async function lintGuarded(lint, disabled, warn = stderr) {
  for (;;) {
    try {
      return await lint();
    } catch (err) {
      const match = CRASHED_RULE.exec(String(err?.message));
      const id = match?.[1] ?? match?.[2];
      if (!id || disabled.has(id)) throw err;
      disabled.add(id);
      warn(
        `sonarjs: ${id} crashed and is off for this run: ${String(err.message).split('\n')[0]}\n`,
      );
    }
  }
}

/**
 * The stdout line: besides the mode and the number of linted files, what a caller can act on
 * without reading stderr: the files that did not parse (a fatal message, never a finding) and the
 * RSPEC keys of the rules the crash guard turned off.
 */
export function summary(mode, results, disabled, keyOf) {
  return {
    typeChecking: mode,
    files: results.length,
    parseErrors: results.filter((r) => r.messages.some((m) => m.fatal)).length,
    disabledRules: [...disabled].map((id) => keyOf.get(id.replace(/^sonarjs\//, '')) ?? id).sort(),
  };
}

/** Plugin rule name → RSPEC key, from each rule's docs URL (…/rspec/#/rspec/S1192/javascript). */
export function rspecKeys() {
  const keyOf = new Map();
  for (const [name, rule] of Object.entries(sonarjs.rules)) {
    const key = rule.meta?.docs?.url?.match(/rspec\/(S\d+)\//)?.[1];
    if (key) keyOf.set(name, key);
  }
  return keyOf;
}

/** A rule's setting in the config: off when `off`, else its level, with its OPTIONS when on. */
function ruleSetting(id, level, off) {
  if (off) return 'off';
  return level !== 'off' && OPTIONS[id] ? [level, ...OPTIONS[id]] : level;
}

/**
 * The type-aware pass over `files` (`lint(types, files)`), and its mode: `on`, or `fallback` when
 * a file only parsed without types. Results are undefined when the pass failed as a whole.
 */
export async function typeAwareLint(lint, files) {
  try {
    let results = await lint(true, files);
    let mode = 'on';
    // Every file with a fatal message in the type-aware parse is linted again without type
    // information: a tsconfig that does not parse, or a file outside the project it describes,
    // fails the type-aware parse with a message that differs by platform and TypeScript version
    // ("Expression expected." for a truncated tsconfig on Linux), so it is not matched by text.
    // A file that parses without types was a type-aware failure (mode `fallback`); one that
    // still does not parse keeps its parse error.
    const failed = results.filter((r) => r.messages.some((m) => m.fatal));
    if (failed.length > 0) {
      const again = new Map(
        (
          await lint(
            false,
            failed.map((r) => r.filePath),
          )
        ).map((r) => [r.filePath, r]),
      );
      if ([...again.values()].some((r) => !r.messages.some((m) => m.fatal))) mode = 'fallback';
      results = results.map((r) => again.get(r.filePath) ?? r);
    }
    return { mode, results };
  } catch (err) {
    stderr(
      `sonarjs: the type-aware pass failed, linting without type information: ${String(err?.message).split('\n')[0]}\n`,
    );
    return { mode: 'fallback', results: undefined };
  }
}

/** ESLint's results as SARIF results keyed by RSPEC id; adds each reporting rule's name to `used`. */
export function sarifResultsOf(results, root, keyOf, used) {
  const sarifResults = [];
  for (const file of results) {
    const uri = path.relative(root, file.filePath).split(path.sep).join('/');
    for (const m of file.messages) {
      const name = m.ruleId?.replace(/^sonarjs\//, '');
      const key = name && keyOf.get(name);
      if (!key) continue;
      used.add(name);
      const region = {
        startLine: m.line ?? 1,
        ...(m.column && { startColumn: m.column }),
        ...(m.endLine && { endLine: m.endLine }),
        ...(m.endColumn && { endColumn: m.endColumn }),
      };
      sarifResults.push({
        ruleId: key,
        level: 'warning',
        message: { text: m.message },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region } }],
      });
    }
  }
  return sarifResults;
}

const typeAwareRules = new Set(
  Object.entries(sonarjs.rules)
    .filter(([, r]) => r.meta?.docs?.requiresTypeChecking)
    .map(([name]) => `sonarjs/${name}`),
);
let sharedPlugin;

const MAX_TSCONFIGS = 256;
const MAX_TSCONFIG_DEPTH = 16;
const TS_NO_INPUTS_ERROR = 18003;
const HAS_GLOB = process.platform === 'win32' ? /[*?[\](){}!@+]/ : /[*?[\](){}!@+\\]/;
const MIN_FILES_PER_WORKER = 25;
const GIB = 1024 * 1024 * 1024;

function availableMemoryBytes() {
  const constrained =
    typeof process.constrainedMemory === 'function' ? process.constrainedMemory() : 0;
  return constrained > 0 ? Math.min(totalmem(), constrained) : totalmem();
}

/** Default worker count for parallel linting: bounded by CPUs and container memory. */
export function defaultJobs(kind) {
  const cpus = Math.max(1, availableParallelism());
  const memGb = Math.max(1, Math.floor(availableMemoryBytes() / GIB));
  if (kind === 'typed') return Math.max(1, Math.min(4, cpus, Math.max(1, Math.floor(memGb / 2))));
  return Math.max(1, Math.min(8, cpus, memGb));
}

/**
 * Greedy largest-first bin packing: balances heavy files or tsconfig groups across at most
 * `workers` non-empty buckets.
 */
export function partitionFiles(items, workers, weightOf = () => 1) {
  const n = Math.max(1, Math.min(workers, items.length));
  if (items.length === 0) return [];
  if (n === 1) return [[...items]];
  const weighted = items.map((item, i) => ({ item, i, weight: Math.max(1, weightOf(item)) }));
  weighted.sort((a, b) => b.weight - a.weight || a.i - b.i);
  const buckets = Array.from({ length: n }, () => ({ total: 0, items: [] }));
  for (const entry of weighted) {
    let best = buckets[0];
    for (const bucket of buckets) {
      if (bucket.total < best.total) best = bucket;
    }
    best.items.push(entry.item);
    best.total += entry.weight;
  }
  return buckets.map((b) => b.items).filter((b) => b.length > 0);
}

function fileSizeOf(file) {
  try {
    return lstatSync(file).size;
  } catch {
    return 1;
  }
}

function plainResults(results) {
  return results.map(({ filePath, messages }) => ({ filePath, messages }));
}

async function runWorkerPool(payloads) {
  const workers = [];
  try {
    return await Promise.all(
      payloads.map(
        (data) =>
          new Promise((resolve, reject) => {
            const worker = new Worker(new URL(import.meta.url), { workerData: data });
            workers.push(worker);
            let answer;
            worker.on('message', (msg) => {
              answer = msg;
            });
            worker.on('error', reject);
            worker.on('exit', (code) => {
              if (code !== 0) reject(new Error(`sonarjs worker exited with code ${code}`));
              else if (answer === undefined) reject(new Error('sonarjs worker produced no result'));
              else resolve(answer);
            });
          }),
      ),
    );
  } catch (err) {
    await Promise.allSettled(workers.map((w) => w.terminate()));
    throw err;
  }
}

function dropDisabledMessages(results, disabled) {
  if (disabled.size === 0) return results;
  return results.map((r) => ({
    filePath: r.filePath,
    messages: r.messages.filter((m) => !m.ruleId || !disabled.has(m.ruleId)),
  }));
}

async function runTypedGroupsInProcess(root, groups, disabled, excludes, clearBetween) {
  const results = [];
  const untypedQueue = [];
  const retryUntyped = [];
  let fallback = false;
  for (const group of groups) {
    try {
      const groupResults = await lintGuarded(
        () =>
          new ESLint(
            eslintOptions(root, { typed: true, tsconfig: group.tsconfig, disabled, excludes }),
          ).lintFiles(group.files),
        disabled,
      );
      for (const r of groupResults) {
        if (r.messages.some((m) => m.fatal)) retryUntyped.push(r.filePath);
        else results.push({ filePath: r.filePath, messages: r.messages });
      }
    } catch (err) {
      stderr(
        `sonarjs: the type-aware pass failed for ${path.relative(root, group.tsconfig)}, linting without type information: ${String(err?.message).split('\n')[0]}\n`,
      );
      fallback = true;
      untypedQueue.push(...group.files);
    } finally {
      if (clearBetween) clearCaches();
    }
  }
  return { results, untypedQueue, retryUntyped, fallback };
}

const pathKeyOf = (p) =>
  process.platform === 'win32' ? path.resolve(p).toLowerCase() : path.resolve(p);
function comparePath(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/** Real path of a regular file <= MAX_FILE_BYTES inside `realRoot`, else null. */
function safeRealFile(realRoot, candidate) {
  try {
    const real = realpathSync(candidate);
    if (real !== realRoot && !real.startsWith(`${realRoot}${path.sep}`)) return null;
    const st = lstatSync(real);
    return st.isFile() && st.size <= MAX_FILE_BYTES ? real : null;
  } catch {
    return null;
  }
}

/** Real path of a directory inside `realRoot`, else null. */
function safeRealDir(realRoot, candidate) {
  try {
    const real = realpathSync(candidate);
    if (real !== realRoot && !real.startsWith(`${realRoot}${path.sep}`)) return null;
    return lstatSync(real).isDirectory() ? real : null;
  } catch {
    return null;
  }
}

/** Discovers `tsconfig.json` files along ancestor directories of `files` up to `root`, deepest first. */
function discoverTsconfigs(root, realRoot, files) {
  const dirs = new Set([root]);
  for (const file of files) {
    let dir = path.dirname(file);
    while (!dirs.has(dir)) {
      const rel = path.relative(root, dir);
      if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) break;
      dirs.add(dir);
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  const found = [];
  for (const dir of dirs) {
    const candidate = path.join(dir, 'tsconfig.json');
    if (safeRealFile(realRoot, candidate) !== null) found.push(candidate);
  }
  return found.sort((a, b) => {
    const depthDiff =
      path.relative(root, b).split(path.sep).length - path.relative(root, a).split(path.sep).length;
    return depthDiff !== 0 ? depthDiff : comparePath(a, b);
  });
}

function isInsideRoot(realRoot, target) {
  const rel = path.relative(realRoot, path.resolve(target));
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

/** True when `filePath` and its real path (or nearest existing ancestor) stay inside `realRoot`. */
function isConfinedPath(realRoot, filePath) {
  if (!isInsideRoot(realRoot, filePath)) return false;
  try {
    return isInsideRoot(realRoot, realpathSync(filePath));
  } catch {
    let dir = path.dirname(path.resolve(filePath));
    while (dir !== path.dirname(dir)) {
      try {
        return isInsideRoot(realRoot, realpathSync(dir));
      } catch {
        dir = path.dirname(dir);
      }
    }
    return false;
  }
}

/** True when a tsconfig `include` pattern cannot escape `realRoot`. */
function isConfinedPattern(realRoot, baseDir, pattern) {
  if (typeof pattern !== 'string') return true;
  if (path.isAbsolute(pattern) || pattern.startsWith('/') || pattern.startsWith('\\')) return false;
  const segments = pattern.split(/[\\/]/);
  const staticParts = [];
  for (const seg of segments) {
    if (/[*?[\]]/.test(seg)) break;
    staticParts.push(seg);
  }
  const resolved = path.resolve(baseDir, ...staticParts);
  return isInsideRoot(realRoot, resolved);
}

/** Symlink-safe directory listing confined inside `realRoot` for `ts.matchFiles`. */
function confinedEntries(realRoot, dirPath) {
  const realDir = safeRealDir(realRoot, dirPath);
  if (realDir === null) return { files: [], directories: [] };
  let entries;
  try {
    entries = readdirSync(realDir, { withFileTypes: true });
  } catch {
    return { files: [], directories: [] };
  }
  const files = [];
  const directories = [];
  for (const e of entries) {
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      directories.push(e.name);
    } else if (e.isFile()) {
      files.push(e.name);
    }
  }
  return { files, directories };
}

function createConfinedHost(realRoot, onEscape) {
  return {
    useCaseSensitiveFileNames: ts.sys.useCaseSensitiveFileNames,
    fileExists: (p) => safeRealFile(realRoot, p) !== null,
    readFile: (p) => {
      const real = safeRealFile(realRoot, p);
      if (real === null) return undefined;
      try {
        return readFileSync(real, 'utf8');
      } catch {
        return undefined;
      }
    },
    readDirectory: (rootDir, extensions, excludes, includes, depth) => {
      if (safeRealDir(realRoot, rootDir) === null) {
        onEscape();
        return [];
      }
      for (const inc of includes ?? []) {
        if (!isConfinedPattern(realRoot, rootDir, inc)) {
          onEscape();
          return [];
        }
      }
      const merged = [...(excludes ?? []), '**/node_modules/**', '**/.git/**'];
      return ts.matchFiles(
        rootDir,
        extensions,
        merged,
        includes,
        ts.sys.useCaseSensitiveFileNames,
        rootDir,
        depth,
        (d) => confinedEntries(realRoot, d),
        (p) => safeRealDir(realRoot, p) ?? safeRealFile(realRoot, p) ?? p,
      );
    },
  };
}

function rawConfigEscapes(realRoot, configDir, config) {
  if (Array.isArray(config?.files)) {
    const outOfRoot = config.files.some(
      (entry) =>
        typeof entry === 'string' && !isConfinedPath(realRoot, path.resolve(configDir, entry)),
    );
    if (outOfRoot) return true;
  }
  if (Array.isArray(config?.include)) {
    return config.include.some((inc) => !isConfinedPattern(realRoot, configDir, inc));
  }
  return false;
}

function validateParsedConfig(root, realRoot, configPath, parsed, escaped, warn) {
  if (escaped || parsed.fileNames.some((name) => !isConfinedPath(realRoot, name))) {
    warn(
      `sonarjs: skipping tsconfig referencing paths outside the root: ${path.relative(root, configPath)}\n`,
    );
    return false;
  }
  const fatalErrors = parsed.errors.filter((e) => e.code !== TS_NO_INPUTS_ERROR);
  if (fatalErrors.length > 0) {
    const msg = ts.flattenDiagnosticMessageText(fatalErrors[0].messageText, ' ');
    warn(`sonarjs: skipping tsconfig ${path.relative(root, configPath)}: ${msg}\n`);
    return false;
  }
  const rel = path.relative(root, configPath);
  if (HAS_GLOB.test(rel)) {
    warn(`sonarjs: skipping tsconfig with glob characters in path: ${rel}\n`);
    return false;
  }
  return true;
}

function claimUnassignedFiles(fileNames, unassigned) {
  const matched = [];
  for (const name of fileNames) {
    const k = pathKeyOf(name);
    const file = unassigned.get(k);
    if (file !== undefined) {
      matched.push(file);
      unassigned.delete(k);
    }
  }
  return matched.sort(comparePath);
}

function visitTsconfig(state, configPath, depth) {
  const real = safeRealFile(state.realRoot, configPath);
  if (real === null) {
    state.fallback = true;
    state.warn(`sonarjs: skipping tsconfig outside the root or unreadable: ${configPath}\n`);
    return;
  }
  const key = pathKeyOf(real);
  if (state.visited.has(key)) return;
  if (state.visited.size >= MAX_TSCONFIGS || depth > MAX_TSCONFIG_DEPTH) {
    state.fallback = true;
    if (!state.capWarned) {
      state.capWarned = true;
      state.warn(
        `sonarjs: tsconfig limit reached; remaining files will be linted without type information\n`,
      );
    }
    return;
  }
  state.visited.add(key);

  const tsConfigPath = configPath.split(path.sep).join('/');
  const read = ts.readConfigFile(tsConfigPath, state.host.readFile);
  if (read.error) {
    state.fallback = true;
    const msg = ts.flattenDiagnosticMessageText(read.error.messageText, ' ');
    state.warn(
      `sonarjs: skipping unreadable tsconfig ${path.relative(state.root, configPath)}: ${msg}\n`,
    );
    return;
  }
  const configDir = path.dirname(configPath);
  state.escaped = rawConfigEscapes(state.realRoot, configDir, read.config);
  const parsed = ts.parseJsonConfigFileContent(
    read.config,
    state.host,
    configDir.split(path.sep).join('/'),
    undefined,
    tsConfigPath,
  );
  // Capture before recursing so a referenced config cannot overwrite this config's escape flag.
  const configEscaped = state.escaped;

  // Post-order: referenced leaf projects claim their files before the referencing config does.
  for (const ref of parsed.projectReferences ?? []) {
    const refDir = safeRealDir(state.realRoot, ref.path);
    const refPath = refDir !== null ? path.join(ref.path, 'tsconfig.json') : ref.path;
    visitTsconfig(state, refPath, depth + 1);
  }

  if (
    !validateParsedConfig(state.root, state.realRoot, configPath, parsed, configEscaped, state.warn)
  ) {
    state.fallback = true;
    return;
  }
  const matched = claimUnassignedFiles(parsed.fileNames, state.unassigned);
  if (matched.length > 0) state.groups.push({ tsconfig: configPath, files: matched });
}

/**
 * Plans type-aware linting for `files` under `root`: discovers nested `tsconfig.json` files along
 * the files' ancestor directories, expands TypeScript project `references` post-order (leaf and
 * deeper configs claim files before parents/root), and keeps every file read and directory walk
 * confined inside `realRoot`. Uncovered, broken or unsafe configs fall back to `untyped`.
 */
export function planTypeChecking(root, files, warn = stderr) {
  const realRoot = realpathSync(root);
  const discovered = discoverTsconfigs(root, realRoot, files);
  if (discovered.length === 0) {
    return { hasTsconfig: false, groups: [], untyped: [...files], fallback: false };
  }
  const state = {
    root,
    realRoot,
    warn,
    escaped: false,
    host: null,
    unassigned: new Map(files.map((f) => [pathKeyOf(f), f])),
    visited: new Set(),
    groups: [],
    fallback: false,
    capWarned: false,
  };
  state.host = createConfinedHost(realRoot, () => {
    state.escaped = true;
  });

  for (const cfg of discovered) visitTsconfig(state, cfg, 0);
  return {
    hasTsconfig: true,
    groups: state.groups,
    untyped: [...state.unassigned.values()].sort(comparePath),
    fallback: state.fallback,
  };
}

/**
 * The options of one ESLint instance for the pass: the plugin's `recommended` rules on Qualor's own
 * config, type-aware (`typed`, with `tsconfig` under `root`) or not, minus the `disabled` rule ids
 * (the crash guard's set) and with `excludes` (already usable) narrowing the linted set.
 */
export function eslintOptions(root, { typed, tsconfig, disabled = new Set(), excludes = [] }) {
  // The plugin's flat `recommended` config: { name, plugins: { sonarjs }, rules: { 'sonarjs/<name>': 'error' | 'off' }, settings }.
  const recommended = sonarjs.configs.recommended;
  sharedPlugin ??= safePlugin();
  const rules = Object.fromEntries(
    Object.entries(recommended.rules).map(([id, level]) => [
      id,
      ruleSetting(id, level, disabled.has(id) || (!typed && typeAwareRules.has(id))),
    ]),
  );
  return {
    cwd: root,
    overrideConfigFile: true,
    overrideConfig: [
      ...(excludes.length > 0 ? [{ ignores: excludes }] : []),
      // The fixed ignores come last, so that nothing before them can re-include their paths.
      { ignores: NEVER },
      {
        files: ['**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}'],
        plugins: { sonarjs: sharedPlugin },
        // The plugin's own settings, written out rather than inherited: an explicit React version,
        // so eslint-plugin-react never detects it by loading `react` from the checkout, and no
        // `import/*` settings (S7060 above never reads them). The regression test in run.test.ts
        // plants every package or config a parser or rule could load from the checkout and checks
        // that none runs.
        settings: { react: { version: '999.999.999' } },
        languageOptions: {
          parser: tsParser,
          parserOptions: {
            ecmaVersion: 'latest',
            sourceType: 'module',
            ecmaFeatures: { jsx: true },
            ...(typed && {
              project: `./${path
                .relative(
                  root,
                  tsconfig ? path.resolve(root, tsconfig) : path.join(root, 'tsconfig.json'),
                )
                .split(path.sep)
                .join('/')}`,
              tsconfigRootDir: root,
            }),
          },
        },
        linterOptions: { reportUnusedDisableDirectives: 'off' },
        rules,
      },
    ],
    errorOnUnmatchedPattern: false,
    warnIgnored: false,
  };
}

/** The SARIF driver `rules` for the rule names in `used`: id, name, description, link, category and scope. */
export function sarifRules(used, keyOf) {
  const categories = JSON.parse(readFileSync(path.join(here, 'categories.json'), 'utf8')); // { S1192: "Critical Code Smell", ... }
  // { S2004: "main" }: where a rule applies (categories.mjs); absent in an install that predates it.
  const scopesFile = path.join(here, 'scopes.json');
  const scopes = existsSync(scopesFile) ? JSON.parse(readFileSync(scopesFile, 'utf8')) : {};
  return [...used].sort().map((name) => {
    const key = keyOf.get(name);
    return {
      id: key,
      name,
      shortDescription: { text: sonarjs.rules[name].meta?.docs?.description ?? name },
      helpUri: helpUriOf(key),
      ...((categories[key] || scopes[key]) && {
        properties: {
          ...(categories[key] && { category: categories[key] }),
          ...(scopes[key] && { scope: scopes[key] }),
        },
      }),
    };
  });
}

function parseCliOptions(args) {
  const opt = (name) => {
    const i = args.indexOf(name);
    return i < 0 ? undefined : args[i + 1];
  };
  const all = (name) =>
    args.flatMap((a, i) => (a === name && args[i + 1] !== undefined ? [args[i + 1]] : []));
  if (!opt('--root') || !opt('--out')) {
    throw new Error(
      'usage: run.mjs --root <dir> --out <file> [--files <list.json>] [--type-checking on|off] [--jobs <n>] [--exclude <glob>]...',
    );
  }
  const jobsArg = opt('--jobs');
  let explicitJobs;
  if (jobsArg !== undefined) {
    if (!/^[1-9]\d*$/.test(jobsArg)) throw new Error('--jobs must be a positive integer');
    explicitJobs = Number(jobsArg);
  }
  return {
    root: path.resolve(opt('--root')),
    out: path.resolve(opt('--out')),
    allowTypes: opt('--type-checking') !== 'off',
    explicitJobs,
    excludes: usableExcludes(all('--exclude')),
    filesArg: opt('--files'),
  };
}

async function lintUntypedFiles(ctx, targetFiles) {
  if (targetFiles.length === 0) return [];
  const want = ctx.explicitJobs ?? defaultJobs('untyped');
  const minFiles = ctx.explicitJobs !== undefined ? 2 : 2 * MIN_FILES_PER_WORKER;
  if (want <= 1 || targetFiles.length < minFiles) {
    const res = await lintGuarded(
      () =>
        new ESLint(
          eslintOptions(ctx.root, { typed: false, disabled: ctx.disabled, excludes: ctx.excludes }),
        ).lintFiles(targetFiles),
      ctx.disabled,
    );
    return plainResults(res);
  }
  const maxWorkers =
    ctx.explicitJobs !== undefined
      ? Math.min(want, targetFiles.length)
      : Math.min(want, Math.floor(targetFiles.length / MIN_FILES_PER_WORKER));
  const buckets = partitionFiles(targetFiles, maxWorkers, fileSizeOf);
  const answers = await runWorkerPool(
    buckets.map((chunk) => ({
      kind: 'untyped',
      root: ctx.root,
      files: chunk,
      disabled: [...ctx.disabled],
      excludes: ctx.excludes,
    })),
  );
  const merged = [];
  for (const ans of answers) {
    for (const id of ans.disabled) ctx.disabled.add(id);
    merged.push(...ans.results);
  }
  return dropDisabledMessages(merged, ctx.disabled).sort((a, b) =>
    comparePath(a.filePath, b.filePath),
  );
}

async function lintTypedGroupList(ctx, groups) {
  if (groups.length === 0) {
    return { results: [], untypedQueue: [], retryUntyped: [], fallback: false };
  }
  const want = ctx.explicitJobs ?? defaultJobs('typed');
  if (want <= 1 || groups.length < 2) {
    return runTypedGroupsInProcess(ctx.root, groups, ctx.disabled, ctx.excludes, groups.length > 1);
  }
  const buckets = partitionFiles(groups, Math.min(want, groups.length), (g) =>
    g.files.reduce((sum, f) => sum + fileSizeOf(f), 0),
  );
  const answers = await runWorkerPool(
    buckets.map((chunk) => ({
      kind: 'typed',
      root: ctx.root,
      groups: chunk,
      disabled: [...ctx.disabled],
      excludes: ctx.excludes,
    })),
  );
  const results = [];
  const untypedQueue = [];
  const retryUntyped = [];
  let fallback = false;
  for (const ans of answers) {
    for (const id of ans.disabled) ctx.disabled.add(id);
    results.push(...ans.results);
    untypedQueue.push(...ans.untypedQueue);
    retryUntyped.push(...ans.retryUntyped);
    if (ans.fallback) fallback = true;
  }
  return {
    results: dropDisabledMessages(results, ctx.disabled),
    untypedQueue,
    retryUntyped,
    fallback,
  };
}

async function lintWithTypes(ctx, files) {
  const plan = planTypeChecking(ctx.root, files);
  if (!plan.hasTsconfig) {
    return { mode: 'off', results: await lintUntypedFiles(ctx, files) };
  }
  let mode = plan.untyped.length > 0 || plan.fallback ? 'fallback' : 'on';
  const typed = await lintTypedGroupList(ctx, plan.groups);
  if (typed.fallback) mode = 'fallback';
  const results = [...typed.results];
  const untypedQueue = [...plan.untyped, ...typed.untypedQueue];
  if (typed.retryUntyped.length > 0) {
    const retried = await lintUntypedFiles(ctx, typed.retryUntyped);
    if (retried.some((r) => !r.messages.some((m) => m.fatal))) mode = 'fallback';
    results.push(...retried);
  }
  if (untypedQueue.length > 0) {
    results.push(...(await lintUntypedFiles(ctx, untypedQueue)));
  }
  results.sort((a, b) => comparePath(a.filePath, b.filePath));
  return { mode, results };
}

async function main(args) {
  const { root, out, allowTypes, explicitJobs, excludes, filesArg } = parseCliOptions(args);
  const keyOf = rspecKeys();
  const disabled = new Set(); // rules that crashed, turned off for the rest of the run
  const ctx = { root, explicitJobs, excludes, disabled };

  // Explicit paths, never a glob ESLint expands itself (that would follow symbolic links); ESLint
  // still applies the ignores above to each of them.
  const listed = filesArg ? JSON.parse(readFileSync(path.resolve(filesArg), 'utf8')) : undefined;
  if (filesArg && !Array.isArray(listed))
    throw new Error('--files must name a JSON array of paths');
  const files = listed ? listedFiles(root, listed, stderr, MAX_FILE_BYTES) : sourceFiles(root);

  const { mode, results } = allowTypes
    ? await lintWithTypes(ctx, files)
    : { mode: 'off', results: await lintUntypedFiles(ctx, files) };

  const used = new Set();
  const sarifResults = sarifResultsOf(results, root, keyOf, used);
  const rules = sarifRules(used, keyOf);
  const log = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'eslint-plugin-sonarjs',
            version: '2.0.4',
            informationUri: 'https://github.com/SonarSource/SonarJS',
            rules,
          },
        },
        results: sarifResults,
      },
    ],
  };
  writeFileSync(out, JSON.stringify(log));
  process.stdout.write(`${JSON.stringify(summary(mode, results, disabled, keyOf))}\n`);
}

/**
 * This file is the program that was started. Node gives a module its real path, while the command
 * line may name it through a link: a linked cache or home directory, or macOS's /var.
 */
function startedDirectly() {
  const started = process.argv[1];
  return (
    started !== undefined &&
    existsSync(started) &&
    realpathSync(started) === realpathSync(fileURLToPath(import.meta.url))
  );
}

if (!isMainThread && parentPort && workerData) {
  const { kind, root, disabled: initialDisabled, excludes } = workerData;
  const workerDisabled = new Set(initialDisabled);
  if (kind === 'untyped') {
    const res = await lintGuarded(
      () =>
        new ESLint(
          eslintOptions(root, { typed: false, disabled: workerDisabled, excludes }),
        ).lintFiles(workerData.files),
      workerDisabled,
    );
    parentPort.postMessage({ results: plainResults(res), disabled: [...workerDisabled] });
  } else if (kind === 'typed') {
    const out = await runTypedGroupsInProcess(
      root,
      workerData.groups,
      workerDisabled,
      excludes,
      true,
    );
    parentPort.postMessage({ ...out, disabled: [...workerDisabled] });
  }
} else if (isMainThread && startedDirectly()) {
  try {
    await main(process.argv.slice(2));
  } catch (err) {
    stderr(`sonarjs: ${err?.stack ?? err}\n`);
    process.exit(2);
  }
}
