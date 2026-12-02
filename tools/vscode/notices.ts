import { readFileSync } from 'node:fs';
import path from 'node:path';
import { wasmFiles } from '../../cli/scripts/build-node';
import { VENDORED_GRAMMARS } from '../../cli/src/parse/vendored';
import { qualorRulesPins } from '../../cli/test/install-pins';
import {
  bundledPackages,
  packageRootOf,
  type Bundled,
} from '../../integrations/azure-devops/extension/scripts/notices';
import { imageSourcesTar } from '../release/assets';
import type { Version } from '../release/version';
import type { SourceEntry } from '../deploy/sources';
import { REPO_ROOT } from '../deploy/stack';
import type { PmdJar } from './engine-folders';
import { OPENGREP_BUNDLED } from './opengrep-bundled';
import { VSIX_TARGETS, type VsixKind, type VsixTarget } from './targets';

/**
 * THIRD-PARTY-NOTICES.txt of each VSIX (plan 0.18-6 Task 8): every npm package, grammar, engine and
 * jar the VSIX carries with its licence, and the source offer for the copyleft parts. The build
 * writes the esbuild metafiles that name the npm packages of the extension and of the JavaScript CLI.
 */
export const EXTENSION_METAFILE = 'integrations/vscode/dist/extension.metafile.json';
export const CLI_METAFILE = 'integrations/vscode/dist/cli.metafile.json';

/** An npm package that ships no licence file, mapped to its text in deploy/scanner/licenses/. */
export const LICENCE_FILES: Readonly<Record<string, string>> = {
  saxes: 'SAXES-LICENSE.txt',
};

/** The components of deploy/scanner/sources.json whose source this VSIX offers. */
export const SOURCE_COMPONENTS = ['opengrep', 'ast-grep', 'gitleaks', 'ruff', 'sonarjs'] as const;

const LICENCE_DIR = 'deploy/scanner/licenses';

/** Packages whose licence text lives in deploy/scanner/licenses/, read from the repository. */
function suppliedLicence(root: string): (name: string) => string | null {
  return (name) => {
    const file = LICENCE_FILES[name];
    return file === undefined ? null : readFileSync(path.join(root, LICENCE_DIR, file), 'utf8');
  };
}

export function extensionPackages(inputs: readonly string[], root: string = REPO_ROOT): Bundled[] {
  return bundledPackages(inputs, path.join(root, 'integrations', 'vscode'), suppliedLicence(root));
}

/** The licence text of a vendored grammar: `tree-sitter-swift` is TREE-SITTER-SWIFT-LICENSE.txt. */
const vendoredLicenceFile = (name: string): string => `${name.toUpperCase()}-LICENSE.txt`;

/**
 * The npm packages bundled into the CLI (the metafile's `inputs`), each package a WASM file comes
 * from (the bundle only reads those at run time), and each vendored grammar.
 */
export function cliPackages(inputs: readonly string[], root: string = REPO_ROOT): Bundled[] {
  const dir = path.join(root, 'cli');
  const supplied = suppliedLicence(root);
  const wasmSources = wasmFiles()
    .map((f) => f.source)
    .filter((source) => packageRootOf(source) !== null);
  const all = bundledPackages([...inputs, ...wasmSources], dir, supplied);
  const vendored: Bundled[] = Object.values(VENDORED_GRAMMARS).map((g) => ({
    name: g.name,
    version: g.version,
    license: g.licence,
    text: readFileSync(path.join(root, LICENCE_DIR, vendoredLicenceFile(g.name)), 'utf8').trim(),
  }));
  return sortPackages([...all, ...vendored]);
}

const byNameVersion = (a: Bundled, b: Bundled): number =>
  a.name.localeCompare(b.name) || a.version.localeCompare(b.version);

function sortPackages(list: readonly Bundled[]): Bundled[] {
  const seen = new Set<string>();
  return [...list].sort(byNameVersion).filter((p) => {
    const key = `${p.name}@${p.version}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export interface NoticeInputs {
  kind: VsixKind;
  version: Version;
  extensionPackages: readonly Bundled[];
  cliPackages: readonly Bundled[];
  pmdJars: readonly PmdJar[];
  /** The text of a file of deploy/scanner/licenses/. */
  licence: (file: string) => string;
  sources: readonly SourceEntry[];
  /** The text of tools/analyzers/install.sh. */
  installSh: string;
  /** The text of the repository's LICENSE (the extension and the CLI are MIT); read when absent. */
  rootLicence?: string;
}

const RULE = '='.repeat(72);
const heading = (title: string): string => `${RULE}\n${title}\n${RULE}\n`;
/** A notice section: its heading, then the text. */
const section = (title: string, text: string): string => `${heading(title)}\n${text}`;

function pin(installSh: string, name: string): string {
  const value = new RegExp(`^${name}=([^\\s#]+)`, 'm').exec(installSh)?.[1];
  if (!value) throw new Error(`tools/analyzers/install.sh has no ${name}`);
  return value;
}

function packageBlocks(list: readonly Bundled[]): string {
  return sortPackages(list)
    .map((p) => `${p.name} ${p.version} (${p.license})\n\n${p.text}\n`)
    .join('\n');
}

/** OpenGrep's own source entries: its release archive and submodules, not a part of one target. */
function opengrepRows(sources: readonly SourceEntry[], kind: VsixTarget): SourceEntry[] {
  const partFiles = new Set(
    VSIX_TARGETS.flatMap((t) => OPENGREP_BUNDLED[t].flatMap((p) => p.sourceFiles)),
  );
  const mine = new Set(OPENGREP_BUNDLED[kind].flatMap((p) => p.sourceFiles));
  return sources.filter(
    (e) => e.component === 'opengrep' && (!partFiles.has(e.file) || mine.has(e.file)),
  );
}

const WINDOWS_EXTRAS =
  "The Windows binary also carries Microsoft's Visual C++ runtime (vcruntime140.dll and " +
  'vcruntime140_1.dll), proprietary and redistributable, not copyleft, and the GCC runtime ' +
  '(libgcc_s_seh-1.dll and libstdc++-6.dll, gcc 13.4.0), which the GCC Runtime Library ' +
  'Exception makes permissive (ruling L2, deploy/scanner/NOTICE.md). No source offer is owed ' +
  'for them.';

/** The text of THIRD-PARTY-NOTICES.txt for one VSIX kind. */
export function vsixNotices(i: NoticeInputs): string {
  const licence = (file: string): string => {
    try {
      return i.licence(file).trim();
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err);
      throw new Error(`cannot read ${LICENCE_DIR}/${file}: ${why}`, { cause: err });
    }
  };
  const rootLicence = i.rootLicence ?? readFileSync(path.join(REPO_ROOT, 'LICENSE'), 'utf8').trim();
  const v = i.version.text;
  const sections: string[] = [
    section(
      `Qualor for VS Code ${v} (${i.kind})`,
      `The extension and its CLI are MIT-licensed. Qualor's own code is covered by:\n\n${rootLicence}\n`,
    ),
    section('In the extension (dist/extension.js)', packageBlocks(i.extensionPackages)),
    section("Qualor's CLI (cli/qualor.mjs, cli/wasm/)", packageBlocks(i.cliPackages)),
  ];
  if (i.kind === 'universal') {
    sections.push(
      "This VSIX holds the extension and Qualor's CLI only: no engine and no rules pack.\n",
    );
    return sections.join('\n');
  }
  const kind: VsixTarget = i.kind;
  const sh = i.installSh;
  const openGrep = pin(sh, 'OPENGREP_VERSION');
  const astGrep = pin(sh, 'AST_GREP_VERSION');
  const gitleaks = pin(sh, 'GITLEAKS_VERSION');
  const ruff = pin(sh, 'RUFF_VERSION');
  const sonarjs = pin(sh, 'SONARJS_VERSION');
  const pmd = pin(sh, 'PMD_VERSION');
  const rules = qualorRulesPins(sh).version;
  const rows = (entries: readonly SourceEntry[]): string =>
    entries.map((e) => `${e.file}  ${e.licence}  ${e.sha256}`).join('\n');
  const ofComponent = (c: SourceEntry['component']): SourceEntry[] =>
    i.sources.filter((e) => e.component === c);

  const parts = OPENGREP_BUNDLED[kind]
    .map((p) => `- ${p.name} ${p.version} (${p.licence}): ${p.how}`)
    .join('\n');
  const permissive =
    kind === 'win32-x64'
      ? '.'
      : ' (the GCC runtime under the GCC Runtime Library Exception, ruling L2 in deploy/scanner/NOTICE.md).';
  const windowsExtras = kind === 'win32-x64' ? `\n\n${WINDOWS_EXTRAS}` : '';
  const gitleaksModules = ofComponent('gitleaks')
    .map((e) => `- ${e.name} (${e.licence})`)
    .join('\n');
  const pmdJars = i.pmdJars.map((j) => `${j.jar}: ${j.licences.join(', ')}`).join('\n');
  sections.push(
    section(
      `OpenGrep ${openGrep} (engines/opengrep)`,
      `LGPL-2.1.\n\n${licence('OPENGREP-LICENSE.txt')}\n\nThe binary also carries these copyleft parts, with source in section 13:\n\n${parts}\n\nThe rest of what the binary carries is permissive${permissive}${windowsExtras}\n`,
    ),
    section(
      `ast-grep ${astGrep} (engines/ast-grep)`,
      `MIT.\n\n${licence('AST-GREP-LICENSE')}\n\nIts Rust crates:\n\n${licence('AST-GREP-DEPENDENCIES.txt')}\n\nIts MPL-2.0 crate option-ext is in section 13.\n`,
    ),
    section(
      `Gitleaks ${gitleaks} (engines/gitleaks)`,
      `MIT, built from source with the Go toolchain.\n\n${licence('GITLEAKS-LICENSE.txt')}\n\nGo:\n\n${licence('GO-LICENSE.txt')}\n\nIts MPL-2.0 Go modules, with source in section 13:\n\n${gitleaksModules}\n`,
    ),
    section(
      `Ruff ${ruff} (engines/ruff)`,
      `MIT.\n\n${licence('RUFF-LICENSE.txt')}\n\nIts Rust crates:\n\n${licence('RUFF-DEPENDENCIES.txt')}\n`,
    ),
    section(
      'staticcheck (engines/staticcheck)',
      `MIT, built from source with the Go toolchain.\n\n${licence('STATICCHECK-LICENSE.txt')}\n\nGo:\n\n${licence('GO-LICENSE.txt')}\n`,
    ),
    section(
      'sonarjs (engines/sonarjs)',
      `eslint-plugin-sonarjs ${sonarjs}, LGPL-3.0.\n\n${licence('ESLINT-PLUGIN-SONARJS-LICENSE.txt')}\n\nIts npm packages:\n\n${licence('SONARJS-DEPENDENCIES.txt')}\n`,
    ),
    section(
      `PMD ${pmd} (engines/pmd)`,
      `${licence('PMD-LICENSE.txt')}\n\nThe jars in engines/pmd/lib/, each with its licences. Each jar's own META-INF/ carries its notices. Saxon-HE is MPL-2.0; its source is at ${saxonUrl(i.pmdJars)}\n\n${pmdJars}\n`,
    ),
    section(
      "Qualor's runners (engines/sonarjs/run.mjs, worker.mjs, categories.mjs, engines/golang/run.mjs)",
      `MIT, part of Qualor.\n`,
    ),
    section(
      `Qualor's rules ${rules} (rules/)`,
      `The rules are not MIT: they are licensed under the PolyForm Shield License 1.0.0. The terms are in rules/LICENSE and rules/NOTICE. You may use, change and share them for any purpose except providing a product that competes with Qualor or with the rules, and anyone you give a copy to must also get the licence terms.\n`,
    ),
    sourceCode(i, rows, opengrepRows(i.sources, kind), ofComponent),
  );
  return sections.join('\n');
}

function saxonUrl(jars: readonly PmdJar[]): string {
  const jar = jars.find((j) => /^Saxon-HE-.+\.jar$/.test(j.jar));
  const saxon = /^Saxon-HE-(.+)\.jar$/.exec(jar?.jar ?? '')?.[1];
  if (saxon === undefined) throw new Error('the PMD jars hold no Saxon-HE');
  return `https://repo1.maven.org/maven2/net/sf/saxon/Saxon-HE/${saxon}/`;
}

function sourceCode(
  i: NoticeInputs,
  rows: (entries: readonly SourceEntry[]) => string,
  opengrep: readonly SourceEntry[],
  ofComponent: (c: SourceEntry['component']) => SourceEntry[],
): string {
  const v = i.version.text;
  const tar = imageSourcesTar(v, 'scanner');
  const table = [
    ...opengrep,
    ...ofComponent('ast-grep'),
    ...ofComponent('gitleaks'),
    ...ofComponent('ruff'),
    ...ofComponent('sonarjs'),
  ];
  return `${heading('Source code')}
The complete corresponding source of the copyleft parts above is published with this release:

- the release page https://github.com/qualor-dev/qualor/releases/tag/v${v}, file ${tar};
- the image qualor/scanner-sources:${v}, which holds the same files.

Each file with its licence and SHA-256 (file  licence  sha256):

${rows(table)}

Saxon-HE (MPL-2.0), a jar of PMD, has its source at ${saxonUrl(i.pmdJars)}

You may replace any of these components with a modified version of your own: build it from the source above and put your program in the extension's engines folder in place of the one here. The programs in engines/ are separate executables and jars that the extension starts as processes, so a replacement needs no change to Qualor.

As a courtesy, and not as the way we meet the licences: for at least three years after we last distribute this VSIX, we will also give any third party a complete machine-readable copy of that source on request, for no more than the cost of physically performing the distribution. Open an issue in the Qualor repository (https://github.com/qualor-dev/qualor) or write to the maintainers listed there.
`;
}
