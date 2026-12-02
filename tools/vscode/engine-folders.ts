import { createHash } from 'node:crypto';
import {
  copyFileSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { PMD_EDITOR_JARS } from '../../cli/src/lsp/pmd-launcher';
import { must, REPO_ROOT, run } from '../deploy/stack';
import { hostUser } from '../release/toolbox';
import { zipListing } from '../release/vsix';
import { compareCodeUnits } from '../../packages/shared/src/rules/dedupe';

/** What install-sonarjs.sh leaves in its folder besides node_modules. */
export const SONARJS_FILES = [
  'package.json',
  'package-lock.json',
  'run.mjs',
  'worker.mjs',
  'categories.mjs',
  'categories.json',
  'scopes.json',
] as const;

const DOCKERFILE = 'deploy/scanner/Dockerfile';

/** The image of the Dockerfile's `tools` stage (the one install-sonarjs.sh runs in). */
export function nodeImage(dockerfile: string): string {
  const image = /^FROM\s+(\S+)\s+AS\s+tools\s*$/im.exec(dockerfile)?.[1];
  if (!image) throw new Error(`${DOCKERFILE} has no tools stage`);
  return image;
}

/**
 * Runs install-sonarjs.sh in the scanner's node image. Everything is written under /tmp and the
 * mounted /out; npm's links (node_modules/.bin) are removed before the copy, so no host file
 * system ever sees one. Returns `<into>/sonarjs`.
 */
export function buildSonarjs(o: { into: string; root?: string; user?: string }): string {
  const root = o.root ?? REPO_ROOT;
  const into = path.resolve(o.into);
  const dest = path.join(into, 'sonarjs');
  rmSync(dest, { recursive: true, force: true });
  mkdirSync(into, { recursive: true });
  const image = nodeImage(readFileSync(path.join(root, DOCKERFILE), 'utf8'));
  const script = [
    'set -eu',
    'QUALOR_TOOLS=/tmp/q QUALOR_SONARJS_SRC=/repo/tools/analyzers/sonarjs QUALOR_INSTALL_SH=/repo/tools/analyzers/install.sh sh /repo/tools/analyzers/install-sonarjs.sh',
    "find /tmp/q -type d -name .bin -path '*/node_modules/.bin' -prune -exec rm -rf {} +",
    'links="$(find /tmp/q -type l)"',
    'if [ -n "$links" ]; then echo "links left in sonarjs:" >&2; echo "$links" >&2; exit 1; fi',
    'cp -R /tmp/q/sonarjs /out/',
  ].join('\n');
  const user = o.user ?? hostUser();
  must(
    run(
      'docker',
      [
        'run',
        '--rm',
        ...(user ? ['--user', user] : []),
        '-e',
        'HOME=/tmp',
        '-v',
        `${root}:/repo:ro`,
        '-v',
        `${into}:/out`,
        image,
        'sh',
        '-c',
        script,
      ],
      { timeoutMs: 20 * 60_000 },
    ),
    'docker run (install-sonarjs.sh)',
  );
  const problems = linkProblems(dest);
  if (problems.length > 0) throw new Error(problems.join('\n'));
  return dest;
}

/** `<relative path> is a link` for every symbolic link or junction under `dir`. */
export function linkProblems(dir: string): string[] {
  const out: string[] = [];
  const walk = (abs: string, rel: string): void => {
    for (const e of readdirSync(abs, { withFileTypes: true })) {
      const childRel = rel === '' ? e.name : `${rel}/${e.name}`;
      const childAbs = path.join(abs, e.name);
      if (e.isSymbolicLink() || lstatSync(childAbs).isSymbolicLink()) {
        out.push(`${childRel} is a link`);
      } else if (e.isDirectory()) walk(childAbs, childRel);
    }
  };
  walk(dir, '');
  return out.sort(compareCodeUnits);
}

export interface TreeFile {
  path: string;
  data: Buffer;
}

/** The regular files under `dir`, paths relative and '/'-separated; a link throws. */
export function dirFiles(dir: string): TreeFile[] {
  const links = linkProblems(dir);
  if (links.length > 0) throw new Error(links[0]);
  const out: TreeFile[] = [];
  const walk = (abs: string, rel: string): void => {
    for (const e of readdirSync(abs, { withFileTypes: true })) {
      const childRel = rel === '' ? e.name : `${rel}/${e.name}`;
      const childAbs = path.join(abs, e.name);
      if (e.isDirectory()) walk(childAbs, childRel);
      else out.push({ path: childRel, data: readFileSync(childAbs) });
    }
  };
  walk(dir, '');
  return out;
}

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');

/** SHA-256 of the sorted lines `<path>\0<sha256 of data>\n`. */
export function treeSha256(files: readonly TreeFile[]): string {
  const lines = files.map((f) => `${f.path}\0${sha256(f.data)}\n`);
  lines.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return sha256(lines.join(''));
}

const zipName = (version: string): string => `pmd-dist-${version}-bin.zip`;

function pmdEntry(zip: Buffer, version: string, rel: string): Buffer {
  const name = `pmd-bin-${version}/${rel}`;
  const entry = zipListing(zip).find((e) => e.name === name);
  if (!entry) throw new Error(`${zipName(version)} has no ${name}`);
  return entry.data();
}

/** Writes exactly PMD_EDITOR_JARS and simplelogger.properties of the PMD zip; returns `<into>/pmd`. */
export function stagePmd(o: { zip: Buffer; version: string; into: string }): string {
  const files = new Map<string, Buffer>();
  for (const jar of PMD_EDITOR_JARS) {
    files.set(`lib/${jar}`, pmdEntry(o.zip, o.version, `lib/${jar}`));
  }
  files.set(
    'conf/simplelogger.properties',
    pmdEntry(o.zip, o.version, 'conf/simplelogger.properties'),
  );
  const dest = path.join(path.resolve(o.into), 'pmd');
  rmSync(dest, { recursive: true, force: true });
  for (const [rel, data] of files) {
    const file = path.join(dest, rel);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, data);
  }
  return dest;
}

export interface PmdJar {
  jar: string;
  licences: string[];
}

interface SbomComponent {
  name?: string;
  version?: string;
  licenses?: { license?: { id?: string; name?: string }; expression?: string }[];
}

/** The licences PMD's CycloneDX SBOM names for each bundled jar, in PMD_EDITOR_JARS order. */
export function pmdJarLicences(zip: Buffer, version: string): PmdJar[] {
  const sbomName = `sbom/pmd-${version}-cyclonedx.json`;
  const sbom = JSON.parse(pmdEntry(zip, version, sbomName).toString('utf8')) as {
    components?: SbomComponent[];
  };
  const components = sbom.components ?? [];
  return PMD_EDITOR_JARS.map((jar) => {
    const stem = jar.replace(/\.jar$/, '');
    const matches = components.filter((c) => {
      if (!c.name || !c.version) return false;
      const own = `${c.name}-${c.version}`;
      return stem === own || stem.startsWith(`${own}-`);
    });
    matches.sort((a, b) => (b.name?.length ?? 0) - (a.name?.length ?? 0));
    const found = matches[0];
    if (!found) throw new Error(`${sbomName} does not list ${jar}`);
    const licences = (found.licenses ?? [])
      .map((l) => l.license?.id ?? l.license?.name ?? l.expression ?? '')
      .filter((l) => l !== '');
    return { jar, licences };
  });
}

/** Copies Qualor's Go runner to `<into>/golang/run.mjs`. */
export function stageGoRunner(into: string, root: string = REPO_ROOT): string {
  const dest = path.join(path.resolve(into), 'golang', 'run.mjs');
  mkdirSync(path.dirname(dest), { recursive: true });
  copyFileSync(path.join(root, 'tools/analyzers/golang/run.mjs'), dest);
  return dest;
}
