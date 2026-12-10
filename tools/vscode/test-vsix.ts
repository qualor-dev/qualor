import { createHash } from 'node:crypto';
import { wasmFiles } from '../../cli/scripts/build-node';
import { PMD_EDITOR_JARS } from '../../cli/src/lsp/pmd-launcher';
import { qualorRulesPins } from '../../cli/test/install-pins';
import { zipStore } from '../../server/src/support/zip';
import { parseVersion, type Version } from '../release/version';
import { SONARJS_FILES, treeSha256 } from './engine-folders';
import { OPENGREP_WINDOWS_DLLS } from './pins';
import { exe, VSCODE_EXTENSION_ID, type VsixKind, type VsixTarget } from './targets';
import {
  ENGINE_PROGRAMS,
  pinnedManifest,
  readPins,
  type EnginesManifest,
  type PinInputs,
} from './verify';

/**
 * A VSIX the verifier accepts, small enough for a test: programs are headers of the right format
 * (a PE file is 512 bytes, since its data directory 4 lies beyond 64), the folders hold one file
 * per required name, the rules pack holds one rule. Shared by the verifier's tests and the Windows
 * check's.
 */

/** Not the release's version: version.test.ts finds the current one in every tracked file. */
export const FAKE_VERSION: Version = parseVersion('7.8.9');

export interface FakeFiles {
  /** Zip entry name (with `extension/`) to bytes, in zip order. */
  files: Map<string, Buffer>;
  /** Unix modes of the entries that have one. */
  modes: Map<string, number>;
  pins: PinInputs;
  kind: VsixKind;
  version: Version;
}

const sha256 = (data: Uint8Array | string): string =>
  createHash('sha256').update(data).digest('hex');

/** An ELF header with e_machine `machine`, 64 bytes. */
export function elfHeader(machine: number): Buffer {
  const b = Buffer.alloc(64);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1]).copy(b);
  b.writeUInt16LE(machine, 18);
  return b;
}

/** A 64-bit Mach-O header with CPU type `cpu`, 64 bytes. */
export function machoHeader(cpu: number): Buffer {
  const b = Buffer.alloc(64);
  Buffer.from([0xcf, 0xfa, 0xed, 0xfe]).copy(b);
  b.writeUInt32LE(cpu, 4);
  return b;
}

/** A PE32+ x64 header, 512 bytes; `signed` gives data directory 4 a certificate table. */
export function peHeader(signed: boolean): Buffer {
  const b = Buffer.alloc(512);
  b.write('MZ', 0, 'latin1');
  const pe = 0x80;
  b.writeUInt32LE(pe, 0x3c);
  b.write('PE\0\0', pe, 'latin1');
  b.writeUInt16LE(0x8664, pe + 4);
  const optional = pe + 24;
  b.writeUInt16LE(0x20b, optional);
  const security = optional + 112 + 4 * 8;
  if (signed) {
    b.writeUInt32LE(0x1f0, security);
    b.writeUInt32LE(0x10, security + 4);
  }
  return b;
}

/** A program of `target` with a tag after its header, so every program has its own bytes. */
export function fakeProgram(target: VsixTarget, tag: string): Buffer {
  const header = {
    'win32-x64': peHeader(true),
    'darwin-arm64': machoHeader(0x0100000c),
    'darwin-x64': machoHeader(0x01000007),
    'linux-x64': elfHeader(0x3e),
    'linux-arm64': elfHeader(0xb7),
  }[target];
  if (target === 'win32-x64') {
    header.write(tag, 0x180, 'latin1');
    return header;
  }
  return Buffer.concat([header, Buffer.from(tag)]);
}

function identityXml(kind: VsixKind, version: Version): string {
  const [publisher, id] = VSCODE_EXTENSION_ID.split('.');
  const target = kind === 'universal' ? '' : ` TargetPlatform="${kind}"`;
  return (
    '<?xml version="1.0" encoding="utf-8"?>\n<PackageManifest Version="2.0.0">\n  <Metadata>\n' +
    `    <Identity Language="en-US" Id="${id}" Version="${version.major}.${version.minor}.${version.patch}" Publisher="${publisher}"${target}/>\n` +
    '  </Metadata>\n</PackageManifest>\n'
  );
}

function addPlatformFiles(f: FakeFiles, target: VsixTarget): void {
  const put = (name: string, data: Buffer | string, mode?: number): void => {
    f.files.set(name, Buffer.from(data));
    if (mode !== undefined) f.modes.set(name, mode);
  };
  for (const program of ENGINE_PROGRAMS) {
    const name = `extension/engines/${exe(program, target)}`;
    put(name, fakeProgram(target, program), target === 'win32-x64' ? undefined : 0o755);
  }
  if (target === 'win32-x64') {
    for (const dll of OPENGREP_WINDOWS_DLLS) {
      put(`extension/engines/${dll}`, fakeProgram(target, dll));
    }
  }
  for (const file of SONARJS_FILES) put(`extension/engines/sonarjs/${file}`, `sonarjs ${file}`);
  for (const jar of PMD_EDITOR_JARS) put(`extension/engines/pmd/lib/${jar}`, `jar ${jar}`);
  put('extension/engines/pmd/conf/simplelogger.properties', 'level=warn');
  put('extension/engines/golang/run.mjs', 'export {};');

  const rule = 'id: js.a\n';
  const pins = qualorRulesPins(f.pins.installSh);
  put('extension/rules/rules/js/x/a.yml', rule);
  put('extension/rules/LICENSE', 'PolyForm Shield');
  put('extension/rules/NOTICE', 'notice');
  put(
    'extension/rules/manifest.json',
    JSON.stringify({
      version: pins.version,
      opengrep: pins.opengrep,
      rules: [
        {
          id: 'js/a',
          path: 'rules/js/x/a.yml',
          sha256: sha256(rule),
          languages: ['javascript'],
          kind: 'issue',
          severity: 'high',
          cwe: [],
          title: 'A rule',
        },
      ],
    }),
  );

  const pinned = pinnedManifest(f.pins, target, f.version);
  const program = (name: (typeof ENGINE_PROGRAMS)[number]): string =>
    sha256(f.files.get(`extension/engines/${exe(name, target)}`) ?? '');
  const tree = (dir: string): string =>
    treeSha256(
      [...f.files]
        .filter(([n]) => n.startsWith(`extension/engines/${dir}/`))
        .map(([n, data]) => ({ path: n.slice(`extension/engines/${dir}/`.length), data })),
    );
  const dlls =
    target === 'win32-x64'
      ? Object.fromEntries(
          OPENGREP_WINDOWS_DLLS.map((d) => [
            d,
            sha256(f.files.get(`extension/engines/${d}`) ?? ''),
          ]),
        )
      : undefined;
  const manifest: EnginesManifest = {
    ...pinned,
    opengrep: {
      ...pinned.opengrep,
      sha256: program('opengrep'),
      ...(dlls !== undefined && { dlls }),
    },
    ruff: { ...pinned.ruff, sha256: program('ruff') },
    astGrep: { ...pinned.astGrep, sha256: program('ast-grep') },
    gitleaks: { ...pinned.gitleaks, sha256: program('gitleaks') },
    staticcheck: { ...pinned.staticcheck, sha256: program('staticcheck') },
    sonarjs: { ...pinned.sonarjs, sha256: tree('sonarjs') },
    pmd: { ...pinned.pmd, sha256: tree('pmd') },
    golang: { sha256: sha256(f.files.get('extension/engines/golang/run.mjs') ?? '') },
    signing: target === 'win32-x64' ? 'throwaway' : null,
  };
  put('extension/engines/manifest.json', JSON.stringify(manifest));
}

/** A parsed JSON file as a test edits it: any field, no checking. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;

/** Replaces the JSON file `name` with what `change` makes of its parsed content. */
export function editJson(f: FakeFiles, name: string, change: (json: Json) => void): void {
  const json: unknown = JSON.parse((f.files.get(name) ?? Buffer.from('{}')).toString('utf8'));
  change(json);
  f.files.set(name, Buffer.from(JSON.stringify(json)));
}

/** Patches the Unix mode of the entry `name` in the central directory, as a Unix zip tool writes it. */
export function setUnixMode(zip: Buffer, name: string, mode: number): Buffer {
  const out = Buffer.from(zip);
  const count = out.readUInt16LE(out.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])) + 10);
  let at = out.readUInt32LE(out.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])) + 16);
  for (let i = 0; i < count; i += 1) {
    const nameLength = out.readUInt16LE(at + 28);
    if (out.toString('utf8', at + 46, at + 46 + nameLength) === name) {
      out.writeUInt16LE(0x0314, at + 4);
      out.writeUInt32LE(((0o100000 | mode) << 16) >>> 0, at + 38);
      return out;
    }
    at += 46 + nameLength + out.readUInt16LE(at + 30) + out.readUInt16LE(at + 32);
  }
  throw new Error(`${name} is not in the zip`);
}

/**
 * The VSIX of `kind` laid out as the plan's Global Constraints say, with the manifest and every
 * checksum matching the repository's pins; `edit` changes the files before they are zipped.
 */
export function fakeVsix(
  kind: VsixKind,
  edit?: (f: FakeFiles) => void,
  version: Version = FAKE_VERSION,
): Buffer {
  const f: FakeFiles = {
    files: new Map(),
    modes: new Map(),
    pins: readPins(),
    kind,
    version,
  };
  const put = (name: string, data: Buffer | string): void => {
    f.files.set(name, Buffer.from(data));
  };
  put('[Content_Types].xml', '<Types/>');
  put('extension.vsixmanifest', identityXml(kind, version));
  const [publisher, name] = VSCODE_EXTENSION_ID.split('.');
  put(
    'extension/package.json',
    JSON.stringify({
      publisher,
      name,
      version: `${version.major}.${version.minor}.${version.patch}`,
      main: './dist/extension.js',
    }),
  );
  put('extension/dist/extension.js', 'module.exports = {};');
  // The names vsce gives README.md and LICENSE.
  put('extension/readme.md', '# Qualor');
  put('extension/LICENSE.txt', 'MIT');
  put('extension/THIRD-PARTY-NOTICES.txt', 'notices');
  put('extension/cli/qualor.mjs', 'export {};');
  for (const w of wasmFiles()) put(`extension/cli/wasm/${w.name}`, `wasm ${w.name}`);
  if (kind !== 'universal') addPlatformFiles(f, kind);
  edit?.(f);
  let zip = zipStore([...f.files].map(([n, data]) => ({ name: n, data })));
  for (const [n, mode] of f.modes) if (f.files.has(n)) zip = setUnixMode(zip, n, mode);
  return zip;
}
