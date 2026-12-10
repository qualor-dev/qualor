// Qualor's warm sonarjs worker: lints editor buffers for `qualor lsp` with the same configuration,
// rules and path checks as run.mjs, in one long-lived process.
//   node worker.mjs
// One JSON object per line on stdin (a request) and on stdout (its answer). The first line the
// worker prints is {"ready":true,"sonarjs":"2.0.4"}; stderr carries debug text only.
//   request: { id, root, filePath, text, typeChecking }
//   answer:  { id, ok: true, typed, results, rules }   (SARIF results and driver rules, as run.mjs
//                                                        writes them for one file)
//            { id, ok: false, error: 'path-refused' | 'too-large' | 'lint-failed' }
// `root` is the workspace folder and `filePath` the file's real path inside it; `text` is the
// buffer (at most 1 MiB in UTF-8), linted in place of the file's disk text. With
// `typeChecking`, planTypeChecking() resolves the file's owning tsconfig.json (including nested
// workspace configs and project references, confined inside `root`) to match run.mjs; an invalid
// config or uncovered file falls back to an untyped lint (`typed: false`).
import path from 'node:path';
import readline from 'node:readline';
import { ESLint } from 'eslint';
import { clearCaches } from '@typescript-eslint/parser';
import {
  eslintOptions,
  lintGuarded,
  listedFiles,
  planTypeChecking,
  rspecKeys,
  sarifResultsOf,
  sarifRules,
  typeAwareLint,
} from './run.mjs';

const SONARJS_VERSION = '2.0.4';
const MAX_TEXT_BYTES = 1024 * 1024;
const MAX_ROOTS = 2;
const MAX_TYPED_CONFIGS = 8;

// Anything a rule or dependency prints with console.log would read as a non-JSON answer line.
for (const name of ['log', 'info', 'debug', 'dir'])
  console[name] = (...args) =>
    process.stderr.write(`sonarjs-worker: ${args.map(String).join(' ')}
`);

const debug = (line) => process.stderr.write(`sonarjs-worker: ${line}\n`);
const keyOf = rspecKeys();

/** root → { typed: Map<tsconfig, ESLint>, untyped?: ESLint, disabled: Set }, least recently used first. `disabled` stays empty: the cached instances run every rule. */
const roots = new Map();

function entryOf(root) {
  let entry = roots.get(root);
  if (entry) {
    roots.delete(root); // move to the end: most recently used
  } else {
    entry = { typed: new Map(), disabled: new Set() };
    debug(`opened root ${root}`);
  }
  roots.set(root, entry);
  while (roots.size > MAX_ROOTS) {
    const [oldest, evicted] = roots.entries().next().value;
    roots.delete(oldest);
    debug(`evicted root ${oldest}`);
    // typescript-estree keeps every type-aware program in a module-level cache, so dropping the
    // ESLint instance frees nothing: clear it. The root that stays warm rebuilds its program once.
    if (evicted.typed.size > 0) {
      clearCaches();
      debug('cleared type information');
    }
  }
  return entry;
}

function untypedInstanceOf(entry, root) {
  if (!entry.untyped) {
    entry.untyped = new ESLint(
      eslintOptions(root, {
        typed: false,
        tsconfig: path.join(root, 'tsconfig.json'),
        disabled: entry.disabled,
        excludes: [], // the editor has already applied qualor.yml's scope
      }),
    );
    debug(`created untyped eslint for ${root}`);
  }
  return entry.untyped;
}

function typedInstanceOf(entry, root, tsconfig) {
  let instance = entry.typed.get(tsconfig);
  if (instance) {
    entry.typed.delete(tsconfig);
  } else {
    instance = new ESLint(
      eslintOptions(root, {
        typed: true,
        tsconfig,
        disabled: entry.disabled,
        excludes: [], // the editor has already applied qualor.yml's scope
      }),
    );
    debug(`created typed eslint for ${tsconfig}`);
  }
  entry.typed.set(tsconfig, instance);
  while (entry.typed.size > MAX_TYPED_CONFIGS) {
    const [oldest] = entry.typed.entries().next().value;
    entry.typed.delete(oldest);
    clearCaches();
    debug(`evicted tsconfig ${oldest}`);
  }
  return instance;
}

/** Whether run.mjs would refuse the file: true unless it is a regular JS/TS file inside root, no link, no node_modules or .git. */
function refused(root, filePath) {
  if (typeof root !== 'string' || typeof filePath !== 'string') return true;
  if (!path.isAbsolute(root) || !path.isAbsolute(filePath)) return true;
  try {
    return listedFiles(path.resolve(root), [path.resolve(filePath)], () => {}).length !== 1;
  } catch {
    return true;
  }
}

async function lintBuffer(request) {
  const root = path.resolve(request.root);
  const filePath = path.resolve(request.filePath);
  const entry = entryOf(root);
  let tsconfig = null;
  if (request.typeChecking === true) {
    const plan = planTypeChecking(root, [filePath], (line) => debug(line.trimEnd()));
    tsconfig = plan.groups[0]?.tsconfig ?? null;
  }
  // A rule that crashes is off for this request only: the guard adds it to `off`, and the request
  // is finished with a one-off instance without it. The cached instances keep every rule.
  const off = new Set();
  const lint = (types) =>
    lintGuarded(
      () =>
        (off.size === 0
          ? types && tsconfig !== null
            ? typedInstanceOf(entry, root, tsconfig)
            : untypedInstanceOf(entry, root)
          : new ESLint(
              eslintOptions(root, {
                typed: types && tsconfig !== null,
                tsconfig: tsconfig ?? path.join(root, 'tsconfig.json'),
                disabled: off,
                excludes: [],
              }),
            )
        ).lintText(request.text, { filePath }),
      off,
      (line) => debug(line.trimEnd()),
    );
  let typed = false;
  let results;
  if (tsconfig !== null) {
    const outcome = await typeAwareLint((types) => lint(types), [filePath]);
    typed = outcome.mode === 'on';
    results = outcome.results;
  }
  results ??= await lint(false);
  const used = new Set();
  const sarif = sarifResultsOf(results, root, keyOf, used);
  return { typed, results: sarif, rules: sarifRules(used, keyOf) };
}

async function answer(request) {
  const id = request?.id;
  if (refused(request.root, request.filePath)) return { id, ok: false, error: 'path-refused' };
  if (typeof request.text !== 'string' || Buffer.byteLength(request.text, 'utf8') > MAX_TEXT_BYTES)
    return { id, ok: false, error: 'too-large' };
  try {
    return { id, ok: true, ...(await lintBuffer(request)) };
  } catch (err) {
    debug(`lint failed: ${String(err?.message ?? err).split('\n')[0]}`);
    return { id, ok: false, error: 'lint-failed' };
  }
}

const send = (value) => process.stdout.write(`${JSON.stringify(value)}\n`);

send({ ready: true, sonarjs: SONARJS_VERSION });
const lines = readline.createInterface({ input: process.stdin });
for await (const line of lines) {
  if (line.trim() === '') continue;
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    debug('ignored a line that is not JSON');
    continue;
  }
  if (typeof request?.id !== 'number') {
    debug('ignored a request without a numeric id');
    continue;
  }
  send(await answer(request));
}
