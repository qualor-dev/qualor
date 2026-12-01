import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildNodeCli, wasmFiles } from '../../cli/scripts/build-node';
import { PMD_EDITOR_JARS } from '../../cli/src/lsp/pmd-launcher';
import { VENDORED_GRAMMARS } from '../../cli/src/parse/vendored';
import { installShText, qualorRulesPins } from '../../cli/test/install-pins';
import { loadManifest } from '../deploy/sources';
import { REPO_ROOT } from '../deploy/stack';
import { parseVersion } from '../release/version';
import type { PmdJar } from './engine-folders';
import {
  CLI_METAFILE,
  cliPackages,
  EXTENSION_METAFILE,
  extensionPackages,
  LICENCE_FILES,
  SOURCE_COMPONENTS,
  vsixNotices,
  type NoticeInputs,
} from './notices';
import { OPENGREP_BUNDLED } from './opengrep-bundled';
import { VSIX_TARGETS, type VsixTarget } from './targets';

const LICENCES = path.join(REPO_ROOT, 'deploy', 'scanner', 'licenses');
const licenceText = (file: string): string => readFileSync(path.join(LICENCES, file), 'utf8');
const firstLine = (file: string): string => licenceText(file).trim().split(/\r?\n/)[0] ?? '';
const installSh = installShText();
const pin = (name: string): string => new RegExp(`^${name}=(\\S+)`, 'm').exec(installSh)?.[1] ?? '';
const version = parseVersion('7.3.1');
const sources = loadManifest();
const pmdJars: PmdJar[] = PMD_EDITOR_JARS.map((jar, i) => ({
  jar,
  licences: jar.startsWith('Saxon-HE')
    ? ['MPL-2.0']
    : i % 2 === 0
      ? ['Apache-2.0']
      : ['BSD-3-Clause'],
}));
const parts = (t: VsixTarget): string[] => OPENGREP_BUNDLED[t].flatMap((p) => p.sourceFiles);

describe('THIRD-PARTY-NOTICES.txt of a VSIX', () => {
  let tmp = '';
  let cli: NoticeInputs['cliPackages'] = [];
  const ext: NoticeInputs['extensionPackages'] = [
    { name: 'ext-pkg', version: '1.2.3', license: 'ISC', text: 'TEXT OF EXT-PKG' },
    { name: 'another', version: '0.1.0', license: 'MIT', text: 'TEXT OF ANOTHER' },
  ];

  beforeAll(async () => {
    tmp = mkdtempSync(path.join(tmpdir(), 'qualor-vsix-notices-'));
    const { metafile } = await buildNodeCli(path.join(tmp, 'dist-node'));
    cli = cliPackages(Object.keys(metafile.inputs));
  }, 120_000);
  afterAll(() => rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

  const inputs = (kind: NoticeInputs['kind'], over: Partial<NoticeInputs> = {}): NoticeInputs => ({
    kind,
    version,
    extensionPackages: ext,
    cliPackages: cli,
    pmdJars,
    licence: licenceText,
    sources,
    installSh,
    ...over,
  });

  it('names every licence text and source file a win32-x64 VSIX ships', () => {
    const text = vsixNotices(inputs('win32-x64'));
    for (const file of [
      'OPENGREP-LICENSE.txt',
      'AST-GREP-LICENSE',
      'GITLEAKS-LICENSE.txt',
      'GO-LICENSE.txt',
      'RUFF-LICENSE.txt',
      'STATICCHECK-LICENSE.txt',
      'ESLINT-PLUGIN-SONARJS-LICENSE.txt',
      'PMD-LICENSE.txt',
    ]) {
      expect(text, file).toContain(firstLine(file));
    }
    for (const file of [
      'RUFF-DEPENDENCIES.txt',
      'AST-GREP-DEPENDENCIES.txt',
      'SONARJS-DEPENDENCIES.txt',
    ]) {
      expect(text, file).toContain(licenceText(file).trim());
    }
    // PF4: OpenGrep's rows are its own entries plus this target's parts.
    const other = new Set(VSIX_TARGETS.flatMap(parts));
    const mine = new Set(parts('win32-x64'));
    const wanted = sources.filter(
      (e) =>
        (SOURCE_COMPONENTS as readonly string[]).includes(e.component) &&
        (e.component !== 'opengrep' || !other.has(e.file) || mine.has(e.file)),
    );
    expect(wanted.length).toBeGreaterThan(20);
    for (const e of wanted) expect(text).toContain(`${e.file}  ${e.licence}  ${e.sha256}`);
    expect(text).toContain('https://repo1.maven.org/maven2/net/sf/saxon/Saxon-HE/12.10/');
    expect(text).toContain('qualor-7.3.1-scanner-sources.tar');
    expect(text).toContain('qualor/scanner-sources:7.3.1');
    expect(text).toContain('https://github.com/qualor-dev/qualor/releases/tag/v7.3.1');
    expect(text).toContain('PolyForm Shield License 1.0.0');
    expect(text).toContain('MIT License');
    expect(text).not.toMatch(/\bBun\b/);
    expect(text).not.toContain('cli-sources');
    expect(text).toContain(`Qualor's rules ${qualorRulesPins(installSh).version}`);
  });

  it('heads each engine section with the version install.sh pins', () => {
    const text = vsixNotices(inputs('linux-x64'));
    for (const [heading, name] of [
      ['OpenGrep', 'OPENGREP_VERSION'],
      ['ast-grep', 'AST_GREP_VERSION'],
      ['Gitleaks', 'GITLEAKS_VERSION'],
      ['Ruff', 'RUFF_VERSION'],
      ['PMD', 'PMD_VERSION'],
      ['eslint-plugin-sonarjs', 'SONARJS_VERSION'],
    ] as const) {
      expect(pin(name), name).not.toBe('');
      expect(text).toContain(`${heading} ${pin(name)}`);
    }
  });

  it("lists each target's own OpenGrep parts", () => {
    for (const target of VSIX_TARGETS) {
      const text = vsixNotices(inputs(target));
      const others = VSIX_TARGETS.flatMap(parts).filter((f) => !parts(target).includes(f));
      expect(others.length).toBeGreaterThan(0);
      for (const p of OPENGREP_BUNDLED[target]) {
        expect(text).toContain(`${p.name} ${p.version}`);
        expect(text).toContain(p.how);
        for (const f of p.sourceFiles) expect(text).toContain(f);
      }
      for (const f of others) expect(text, `${target} must not list ${f}`).not.toContain(f);
    }
  });

  it("names what win32-x64's OpenGrep binary carries besides copyleft code", () => {
    const win = vsixNotices(inputs('win32-x64'));
    expect(win).toContain('vcruntime140.dll');
    expect(win).toContain('GCC Runtime Library Exception');
    expect(vsixNotices(inputs('linux-x64'))).not.toContain('vcruntime140');
  });

  it('names every PMD jar the VSIX carries with its licence', () => {
    const text = vsixNotices(inputs('linux-arm64'));
    for (const { jar, licences } of pmdJars) {
      expect(text).toContain(`${jar}: ${licences.join(', ')}`);
    }
    expect(text).toContain('META-INF/');
  });

  it('keeps the universal VSIX to the extension and its CLI', () => {
    const text = vsixNotices(inputs('universal'));
    expect(text).toContain('In the extension (dist/extension.js)');
    expect(text).toContain("Qualor's CLI (cli/qualor.mjs, cli/wasm/)");
    expect(text).toContain('TEXT OF EXT-PKG');
    expect(text).not.toContain('OpenGrep');
    expect(text).not.toContain('Source code');
    expect(text.trimEnd().split('\n').at(-1)).toBe(
      "This VSIX holds the extension and Qualor's CLI only: no engine and no rules pack.",
    );
    const platform = vsixNotices(inputs('win32-x64'));
    expect(platform).not.toContain('no engine and no rules pack');
    expect(platform.match(/^={72}$/gm)).toHaveLength(26);
    expect(text.match(/^={72}$/gm)).toHaveLength(6);
  });

  it('writes the same text for the same inputs, packages sorted by name and version', () => {
    const a = vsixNotices(inputs('darwin-x64'));
    expect(vsixNotices(inputs('darwin-x64'))).toBe(a);
    expect(a.indexOf('another 0.1.0')).toBeLessThan(a.indexOf('ext-pkg 1.2.3'));
    expect(vsixNotices(inputs('darwin-x64', { cliPackages: [...cli].reverse() }))).toBe(a);
  });

  it('fails naming a licence file that is missing', () => {
    const licence = (file: string): string => {
      if (file === 'PMD-LICENSE.txt') throw new Error('ENOENT');
      return licenceText(file);
    };
    expect(() => vsixNotices(inputs('linux-x64', { licence }))).toThrow(
      /deploy\/scanner\/licenses\/PMD-LICENSE\.txt/,
    );
  });

  it('carries a licence for every package and grammar of the CLI bundle', () => {
    expect(cli.length).toBeGreaterThan(10);
    for (const p of cli) expect(p.text.length, p.name).toBeGreaterThan(0);
    const names = cli.map((p) => p.name);
    expect(names).toContain('web-tree-sitter');
    expect(names).toContain(VENDORED_GRAMMARS.swift.name);
    for (const f of wasmFiles()) {
      if (f.asset === 'swift') continue;
      const rel = f.source.replace(/\\/g, '/');
      const pkg = /node_modules\/((?:@[^/]+\/)?[^/]+)\/[^/]+$/.exec(rel)?.[1];
      expect(names, f.source).toContain(pkg);
    }
  });

  it('keeps LICENCE_FILES to packages the bundles carry', () => {
    const names = new Set(
      [...cli, ...ext, ...extensionPackages(extensionInputs())].map((p) => p.name),
    );
    for (const [name, file] of Object.entries(LICENCE_FILES)) {
      expect(names.has(name), name).toBe(true);
      expect(() => licenceText(file), file).not.toThrow();
    }
  });

  it('knows where the build writes the metafiles', () => {
    expect(EXTENSION_METAFILE).toBe('integrations/vscode/dist/extension.metafile.json');
    expect(CLI_METAFILE).toBe('integrations/vscode/dist/cli.metafile.json');
  });
});

/** The extension's own bundle is not built here: its two dependencies stand in for its inputs. */
function extensionInputs(): string[] {
  return [
    'node_modules/marked/lib/marked.esm.js',
    'node_modules/vscode-languageclient/lib/node/main.js',
  ];
}
