// Builds the patch.diff of a case of the Task check evaluation set (fixtures/task-check-eval/<case>)
// from its base/ and head/ trees, exactly as tools/review/make-case.mjs does for the AI review's set
// (it is the same function: buildPatch).
//
//   node tools/taskcheck/make-case.mjs                     every case: writes its patch.diff
//   node tools/taskcheck/make-case.mjs <case-dir>...       these cases
//   node tools/taskcheck/make-case.mjs --check [<dir>...]  writes nothing; exits 1 for a patch.diff
//                                                          that is not what base/ and head/ give
//
// Run it after any change to a base/ or head/ file.
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildPatch } from '../review/make-case.mjs';

const CASES = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/task-check-eval',
);

function caseDirs(args) {
  if (args.length > 0) return args.map((dir) => path.resolve(dir));
  return readdirSync(CASES, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => path.join(CASES, entry.name))
    .sort();
}

function main(argv) {
  const check = argv.includes('--check');
  const dirs = caseDirs(argv.filter((arg) => arg !== '--check'));
  let stale = 0;
  for (const dir of dirs) {
    const patch = buildPatch(dir);
    const file = path.join(dir, 'patch.diff');
    if (!check) {
      writeFileSync(file, patch);
      console.log(`wrote ${path.relative(process.cwd(), file)}`);
    } else if (!existsSync(file) || readFileSync(file, 'utf8') !== patch) {
      stale += 1;
      console.error(`stale: ${path.relative(process.cwd(), file)}`);
    }
  }
  if (stale > 0) {
    console.error(`${stale} patch.diff not current; run node tools/taskcheck/make-case.mjs`);
    process.exitCode = 1;
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2));
}
