import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

/**
 * Writes server/src/registry-check/popular.json, the names a new package may be mistaken for:
 *
 *   pnpm popular:update <top-download.js> <top-pypi-packages.min.json>
 *
 * - `top-download.js`: `lib/top-download.js` of the npm package `npm-high-impact` (MIT);
 * - `top-pypi-packages.min.json`: from a release of `hugovk/top-pypi-packages` on Zenodo
 *   (CC BY 4.0, so popular.json and deploy/server/NOTICE.md name it).
 *
 * A developer tool: neither tests nor CI run it. Both files are read as text, never run. After a
 * newer release, change SOURCES here and the two rows of the notice.
 */
const SOURCES = {
  npm: {
    source: 'https://www.npmjs.com/package/npm-high-impact/v/1.14.0',
    licence: 'MIT, Copyright (c) Titus Wormer',
    count: 5_000,
  },
  pypi: {
    source: 'https://doi.org/10.5281/zenodo.21096183',
    licence: 'CC-BY-4.0, Hugo van Kemenade, "Top PyPI Packages" 2026.07; shortened to the names',
    count: 2_000,
  },
};
const OUT = path.join(process.cwd(), 'server', 'src', 'registry-check', 'popular.json');
const NAME = /^(?:@[a-z0-9~._-]+\/)?[A-Za-z0-9~._-]{1,214}$/;

const [npmFile, pypiFile] = process.argv.slice(2);
if (npmFile === undefined || pypiFile === undefined) {
  throw new Error('Usage: pnpm popular:update <top-download.js> <top-pypi-packages.min.json>');
}

const npmNames = [...readFileSync(npmFile, 'utf8').matchAll(/^ {2}'([^']+)',?$/gm)].map(
  ([, name = '']) => name,
);
const { rows } = JSON.parse(readFileSync(pypiFile, 'utf8')) as { rows: { project: string }[] };
const pypiNames = rows.map((row) => row.project);

function list({ source, licence, count }: (typeof SOURCES)['npm'], names: readonly string[]) {
  const top = names.slice(0, count);
  const odd = top.filter((name) => !NAME.test(name));
  if (top.length < count || odd.length > 0) {
    throw new Error(`${source}: ${top.length} names, not usable: ${JSON.stringify(odd)}`);
  }
  return { source, licence, names: top };
}

const out = { npm: list(SOURCES.npm, npmNames), pypi: list(SOURCES.pypi, pypiNames) };
writeFileSync(OUT, JSON.stringify(out, null, 1) + '\n');
console.log(`${out.npm.names.length} npm and ${out.pypi.names.length} PyPI names -> ${OUT}`);
