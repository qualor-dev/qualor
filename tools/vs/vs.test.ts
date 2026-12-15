import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { wasmFiles } from '../../cli/scripts/build-node';
import { ARTIFACT_SIGNING, THROWAWAY_SUBJECT } from '../release/authenticode';
import { SUMS, SUMS_BUNDLE } from '../release/checksums';
import { VERIFY_OFFLINE } from '../release/cosign';
import { GALLERY_QUERY_URL } from '../release/extensions';
import { currentVersion } from '../release/version';
import { zipEntries, zipListing } from '../release/vsix';
import { FAKE_VERSION, fakeVsix, peHeader } from '../vscode/test-vsix';
import { cliBundleDir, msbuildArgs, parsePackageVsArgs, signCliArgs } from './package';
import {
  parseVsPublishArgs,
  publishVsExtension,
  VS_PUBLISH_MANIFEST,
  VS_PUBLISH_README,
  vsixPublisherArgs,
  vsPublishGateProblems,
  vsPublishManifestProblems,
  type VsPublishDeps,
} from './publish';
import {
  buildRuntimeManifest,
  dryRunRuntimeManifest,
  extractPinnedNodeExe,
  parseRuntimeArgs,
  vsRuntimeNotices,
} from './runtime';
import {
  COSIGN_WIN_X64,
  NODE_WIN_X64,
  SIGN_CLI,
  VS_DIR,
  VS_EXTENSION_ID,
  VS_PUBLISHER,
  VS_VSIX_SIZE_LIMIT,
  VS_VSIX_SIZE_WARNING,
  vsRuntimeName,
  vsRuntimeUrl,
  VSSDK_BUILD_TOOLS,
  vsVsixName,
} from './targets';
import {
  opcAuthProblems,
  parseRuntimeManifest,
  parseVerifyVsArgs,
  peAuthProblems,
  runtimeManifestMatchesZip,
  vsixPeCandidates,
  vsRuntimeProblems,
  vsRuntimeSigner,
  vsSizeCheck,
  vsVsixProblems,
  vsVsixSigner,
} from './verify';
import { writeZip, type ZipInput } from './zip';

const v = FAKE_VERSION; // 7.8.9 — never collides with version.test.ts repo scan
const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');

const tempDirs: string[] = [];
function makeTemp(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

/** Minimal DER self-signed X.509 certificate for unit-testing `vsVsixSigner`. */
function selfSignedCertBase64(
  commonName: string,
  org?: { o: string; l: string; s: string; c: string },
): string {
  const tl = (t: number, c: Buffer): Buffer => {
    const n = c.length;
    const len =
      n < 128
        ? Buffer.from([n])
        : n < 256
          ? Buffer.from([0x81, n])
          : Buffer.from([0x82, n >> 8, n & 0xff]);
    return Buffer.concat([Buffer.from([t]), len, c]);
  };
  const seq = (...x: Buffer[]): Buffer => tl(0x30, Buffer.concat(x));
  const rdn = (oidHex: string, val: string): Buffer =>
    tl(0x31, seq(tl(0x06, Buffer.from(oidHex, 'hex')), tl(0x0c, Buffer.from(val))));
  const rdns = [rdn('550403', commonName)];
  if (org) {
    rdns.push(
      rdn('55040a', org.o),
      rdn('550407', org.l),
      rdn('550408', org.s),
      rdn('550406', org.c),
    );
  }
  const dn = seq(...rdns);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const alg = seq(tl(0x06, Buffer.from('2b6570', 'hex')));
  const validity = seq(
    tl(0x17, Buffer.from('260101000000Z')),
    tl(0x17, Buffer.from('360101000000Z')),
  );
  const tbs = seq(
    tl(0xa0, Buffer.from([2, 1, 2])),
    tl(0x02, Buffer.from([1])),
    alg,
    dn,
    validity,
    dn,
    spki,
  );
  const sig = sign(null, tbs, privateKey);
  return seq(tbs, alg, tl(0x03, Buffer.concat([Buffer.from([0]), sig]))).toString('base64');
}

/** Minimal valid OPC XML signature blob embedding either fake bytes or a real base64 DER certificate. */
function fakeOpcSignatureXml(certBase64?: string): Buffer {
  const b64 = certBase64 ?? Buffer.from(`fake-der:${THROWAWAY_SUBJECT}`).toString('base64');
  return Buffer.from(
    `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><KeyInfo><X509Data><X509Certificate>${b64}</X509Certificate></X509Data></KeyInfo></Signature>`,
  );
}

function validVsixManifestXml(
  o: {
    id?: string;
    publisher?: string;
    version?: string;
    range?: string;
    arch?: string;
    includeAllEditions?: boolean;
    tags?: string;
  } = {},
): string {
  const id = o.id ?? VS_EXTENSION_ID;
  const publisher = o.publisher ?? VS_PUBLISHER;
  const version = o.version ?? `${v.major}.${v.minor}.${v.patch}`;
  const range = o.range ?? '[17.0,19.0)';
  const arch = o.arch ?? 'amd64';
  const tagsLine = o.tags === undefined ? '' : `\n    <Tags>${o.tags}</Tags>`;
  const editions =
    o.includeAllEditions === false
      ? ['Microsoft.VisualStudio.Community']
      : [
          'Microsoft.VisualStudio.Community',
          'Microsoft.VisualStudio.Pro',
          'Microsoft.VisualStudio.Enterprise',
        ];
  const targets = editions
    .map(
      (sku) =>
        `    <InstallationTarget Id="${sku}" Version="${range}">\n      <ProductArchitecture>${arch}</ProductArchitecture>\n    </InstallationTarget>`,
    )
    .join('\n');
  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Id="${id}" Version="${version}" Language="en-US" Publisher="${publisher}" />
    <DisplayName>Qualor for Visual Studio</DisplayName>${tagsLine}
  </Metadata>
  <Installation>
${targets}
  </Installation>
</PackageManifest>`;
}

function fakeRuntimeZip(edit?: (files: Map<string, Buffer>) => void): Buffer {
  const vsix = fakeVsix('win32-x64');
  const files = new Map<string, Buffer>();
  files.set('node.exe', peHeader(true));
  for (const e of requireEntries(vsix)) {
    if (e.name.startsWith('extension/engines/') || e.name.startsWith('extension/rules/')) {
      files.set(e.name.slice('extension/'.length), e.data);
    } else if (e.name === 'extension/THIRD-PARTY-NOTICES.txt') {
      files.set(
        'THIRD-PARTY-NOTICES.txt',
        Buffer.from(vsRuntimeNotices(e.data.toString('utf8'), 'Node.js MIT License')),
      );
    }
  }
  edit?.(files);
  const inputs: ZipInput[] = [...files.entries()].map(([name, data]) => ({ name, data }));
  return writeZip(inputs);
}

function requireEntries(zip: Buffer): { name: string; data: Buffer }[] {
  return [...zipEntries(zip).entries()].map(([name, data]) => ({ name, data }));
}

function fakeVsVsix(runtimeZip: Buffer, edit?: (files: Map<string, Buffer>) => void): Buffer {
  const manifest = buildRuntimeManifest(v, runtimeZip);
  const files = new Map<string, Buffer>();
  files.set('[Content_Types].xml', Buffer.from('<Types />'));
  files.set('extension.vsixmanifest', Buffer.from(validVsixManifestXml()));
  files.set('Qualor.VisualStudio.dll', peHeader(true));
  files.set('Qualor.VisualStudio.Core.dll', peHeader(true));
  files.set('Markdig.dll', peHeader(true));
  files.set('Qualor.VisualStudio.pkgdef', Buffer.from('[$RootKey$\\Packages\\{test}]'));
  files.set('Resources/Icon.png', Buffer.from('png'));
  files.set('LICENSE.txt', Buffer.from('MIT'));
  files.set('cli/qualor.mjs', Buffer.from('export {};\n'));
  for (const w of wasmFiles()) files.set(`cli/wasm/${w.name}`, Buffer.from('wasm'));
  files.set('runtime-manifest.json', Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`));
  files.set('package/services/digital-signature/origin.psdor', Buffer.alloc(0));
  files.set('package/services/digital-signature/xml-signature/sig1.psdsxs', fakeOpcSignatureXml());
  edit?.(files);
  return writeZip([...files.entries()].map(([name, data]) => ({ name, data })));
}

describe('tools/vs/targets.ts pinned upstream dependencies & naming', () => {
  it('pins real official SHA-256 digests for Node 22.24.0, cosign 3.1.3, Sign CLI, and VSSDK', () => {
    const installToolsSh = readFileSync('tools/release/install-tools.sh', 'utf8');
    const cosignPin = /^COSIGN_VERSION=(.+)$/m.exec(installToolsSh)?.[1];
    expect(COSIGN_WIN_X64.version).toBe(cosignPin);
    expect(COSIGN_WIN_X64.sha256).toBe(
      '9fe59be0eca1271873ce019061335eb1ac419b7059202e797828467ddabe33be',
    );
    expect(NODE_WIN_X64.version).toBe('22.24.0');
    expect(NODE_WIN_X64.sha256).toBe(
      '4263b6f719b291ceec663d4416100e745429f3981e76eb97d362409e635e3366',
    );
    expect(NODE_WIN_X64.url).toBe('https://nodejs.org/dist/v22.24.0/node-v22.24.0-win-x64.zip');
    expect(SIGN_CLI.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(VSSDK_BUILD_TOOLS.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('derives consistent VSIX, runtime, and release URLs', () => {
    expect(VS_EXTENSION_ID).toBe('qualor.qualor-vs');
    expect(VS_DIR).toBe('vs');
    expect(vsVsixName(v)).toBe('qualor-vs-7.8.9.vsix');
    expect(vsRuntimeName(v)).toBe('qualor-vs-runtime-7.8.9-win32-x64.zip');
    expect(vsRuntimeUrl(v)).toBe(
      'https://github.com/qualor-dev/qualor/releases/download/v7.8.9/qualor-vs-runtime-7.8.9-win32-x64.zip',
    );
  });
});

describe('tools/vs/runtime.ts runtime packaging & manifest verification', () => {
  it('builds a valid runtime-manifest.json matching the archive SHA-256 and byte size', () => {
    const zip = fakeRuntimeZip();
    const manifest = buildRuntimeManifest(v, zip);
    expect(manifest).toEqual({
      version: '7.8.9',
      url: 'https://github.com/qualor-dev/qualor/releases/download/v7.8.9/qualor-vs-runtime-7.8.9-win32-x64.zip',
      sha256: sha256(zip),
      sizeBytes: zip.length,
    });
    expect(runtimeManifestMatchesZip(manifest, zip)).toEqual([]);
    expect(vsRuntimeProblems(zip, { version: v })).toEqual([]);
  });

  it('rejects mismatched SHA-256, mismatched sizeBytes, and unsafe dry-run manifest tampering', () => {
    const zip = fakeRuntimeZip();
    const manifest = buildRuntimeManifest(v, zip);
    expect(runtimeManifestMatchesZip({ ...manifest, sha256: '0'.repeat(64) }, zip)).toContain(
      'runtime-manifest.json sha256 does not match qualor-vs-runtime-7.8.9-win32-x64.zip',
    );
    expect(runtimeManifestMatchesZip({ ...manifest, sizeBytes: zip.length + 1 }, zip)).toContain(
      'runtime-manifest.json sizeBytes does not match qualor-vs-runtime-7.8.9-win32-x64.zip',
    );
    expect(dryRunRuntimeManifest(v)).toMatchObject({
      version: '7.8.9',
      url: vsRuntimeUrl(v),
      sizeBytes: 1,
    });
  });

  it('extracts pinned node.exe only when PE x64 and Authenticode-signed', () => {
    const validZip = writeZip([{ name: NODE_WIN_X64.member, data: peHeader(true) }]);
    expect(extractPinnedNodeExe(validZip)).toEqual(peHeader(true));

    const unsignedZip = writeZip([{ name: NODE_WIN_X64.member, data: peHeader(false) }]);
    expect(() => extractPinnedNodeExe(unsignedZip)).toThrow(/not signed/);

    const missingZip = writeZip([{ name: 'other.txt', data: Buffer.from('hi') }]);
    expect(() => extractPinnedNodeExe(missingZip)).toThrow(/node\.exe/);
  });

  it('rejects runtime zip missing node.exe, unsigned node.exe, missing engines/manifest.json, or missing Node licence', () => {
    expect(
      vsRuntimeProblems(
        fakeRuntimeZip((f) => f.delete('node.exe')),
        { version: v },
      ),
    ).toContain('no node.exe in runtime archive');

    expect(
      vsRuntimeProblems(
        fakeRuntimeZip((f) => f.set('node.exe', peHeader(false))),
        { version: v },
      ),
    ).toContain('node.exe is not signed (no Authenticode certificate table)');

    expect(
      vsRuntimeProblems(
        fakeRuntimeZip((f) => f.delete('engines/manifest.json')),
        { version: v },
      ),
    ).toContain('engines/manifest.json is missing');

    expect(
      vsRuntimeProblems(
        fakeRuntimeZip((f) => f.delete('engines/libgmp-10.dll')),
        { version: v },
      ),
    ).toContain('no engines/libgmp-10.dll in runtime archive');

    expect(
      vsRuntimeProblems(
        fakeRuntimeZip((f) => f.set('engines/libgmp-10.dll', peHeader(false))),
        { version: v },
      ),
    ).toContain('engines/libgmp-10.dll is not signed (no Authenticode certificate table)');

    expect(
      vsRuntimeProblems(
        fakeRuntimeZip((f) => f.set('THIRD-PARTY-NOTICES.txt', Buffer.from('only MIT'))),
        { version: v },
      ),
    ).toContain('THIRD-PARTY-NOTICES.txt does not include Node.js licence notice');
  });

  it('parses CLI flags cleanly', () => {
    expect(parseRuntimeArgs(['--', '--vsix-dir', 'a', '--out-dir', 'b'])).toEqual({
      vsixDir: path.resolve('a'),
      outDir: path.resolve('b'),
    });
  });
});

describe('tools/vs/verify.ts VSIX layout, size, manifest, and signature checks', () => {
  it('enforces < 25 MiB limit and >= 15 MiB warning', () => {
    expect(vsSizeCheck('a.vsix', VS_VSIX_SIZE_WARNING - 1)).toEqual({
      problem: null,
      warning: null,
    });
    expect(vsSizeCheck('a.vsix', VS_VSIX_SIZE_WARNING)).toEqual({
      problem: null,
      warning: expect.stringContaining('15.00 MiB') as unknown,
    });
    expect(vsSizeCheck('a.vsix', VS_VSIX_SIZE_LIMIT).problem).toContain('25 MiB');
  });

  it('accepts a compliant thin VSIX matching its runtime archive', () => {
    const rt = fakeRuntimeZip();
    const vsix = fakeVsVsix(rt);
    expect(vsVsixProblems(vsix, { version: v, runtimeZip: rt })).toEqual([]);
  });

  it('enforces Visual Studio Marketplace <Tags> delimiter and length limits', () => {
    const rt = fakeRuntimeZip();
    const checkTags = (tags: string): string[] =>
      vsVsixProblems(
        fakeVsVsix(rt, (f) =>
          f.set('extension.vsixmanifest', Buffer.from(validVsixManifestXml({ tags }))),
        ),
        { version: v, runtimeZip: rt },
      );

    expect(checkTags('qualor;security;sast;static analysis;code quality')).toEqual([]);
    expect(checkTags('a'.repeat(50))).toEqual([]);
    expect(checkTags(`${'a'.repeat(49)};${'b'.repeat(50)}`)).toEqual([]);

    const commaOld = checkTags('qualor, security, sast, static analysis, code quality');
    expect(commaOld).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/semicolon/i) as unknown,
        expect.stringMatching(/50/) as unknown,
      ]),
    );
    expect(checkTags('qualor, security')).toEqual([expect.stringMatching(/semicolon/i) as unknown]);

    expect(checkTags('a'.repeat(51))).toEqual([expect.stringMatching(/50/) as unknown]);

    const over100 = `${'a'.repeat(30)};${'b'.repeat(30)};${'c'.repeat(30)};${'d'.repeat(10)}`;
    expect(checkTags(over100)).toEqual([expect.stringMatching(/100/) as unknown]);

    expect(checkTags('')).toEqual([expect.stringMatching(/empty tag/i) as unknown]);
    expect(checkTags('qualor;;sast')).toEqual([expect.stringMatching(/empty tag/i) as unknown]);
    expect(checkTags('qualor;')).toEqual([expect.stringMatching(/empty tag/i) as unknown]);
  });

  it('validates the checked-in source.extension.vsixmanifest including <Tags>', () => {
    const cur = currentVersion();
    const rt = fakeRuntimeZip();
    const manifestXml = readFileSync(
      'integrations/visual-studio/src/Qualor.VisualStudio/source.extension.vsixmanifest',
      'utf8',
    );
    const vsix = fakeVsVsix(rt, (f) => {
      f.set('extension.vsixmanifest', Buffer.from(manifestXml));
      f.set(
        'runtime-manifest.json',
        Buffer.from(`${JSON.stringify(buildRuntimeManifest(cur, rt), null, 2)}\n`),
      );
    });
    expect(vsVsixProblems(vsix, { version: cur, runtimeZip: rt })).toEqual([]);
  });

  it('rejects wrong extension ID, publisher, version, and missing [17.0,19.0) amd64 targets', () => {
    const rt = fakeRuntimeZip();
    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) =>
          f.set('extension.vsixmanifest', Buffer.from(validVsixManifestXml({ id: 'other-id' }))),
        ),
        { version: v, runtimeZip: rt },
      ),
    ).toContain(`extension.vsixmanifest Identity Id is other-id, not ${VS_EXTENSION_ID}`);

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) =>
          f.set(
            'extension.vsixmanifest',
            Buffer.from(validVsixManifestXml({ publisher: 'other-pub' })),
          ),
        ),
        { version: v, runtimeZip: rt },
      ),
    ).toContain(`extension.vsixmanifest Identity Publisher is other-pub, not ${VS_PUBLISHER}`);

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) =>
          f.set('extension.vsixmanifest', Buffer.from(validVsixManifestXml({ version: '1.0.0' }))),
        ),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('its version is 1.0.0, not 7.8.9');

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) =>
          f.set(
            'extension.vsixmanifest',
            Buffer.from(validVsixManifestXml({ range: '[17.0,18.0)', arch: 'x86' })),
          ),
        ),
        { version: v, runtimeZip: rt },
      ),
    ).toEqual(
      expect.arrayContaining([
        expect.stringContaining('Microsoft.VisualStudio.Community') as unknown,
      ]),
    );
  });

  it('rejects missing cli/qualor.mjs, missing wasm, missing pkgdef, disallowed .pdb or engines/, and mismatched runtime-manifest.json', () => {
    const rt = fakeRuntimeZip();

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => f.delete('cli/qualor.mjs')),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('no cli/qualor.mjs in it');

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => f.delete('Qualor.VisualStudio.pkgdef')),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('no Qualor.VisualStudio.pkgdef in it');

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => f.delete('Qualor.VisualStudio.pkgdef')),
        { version: v, runtimeZip: rt, allowMissingPkgdef: true },
      ),
    ).toEqual([]);

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => f.set('Qualor.VisualStudio.pdb', Buffer.from('pdb'))),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('Qualor.VisualStudio.pdb: VSIX must not carry debug symbols (.pdb)');

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => f.set('System.Text.Encodings.Web.dll', peHeader(true))),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('System.Text.Encodings.Web.dll must be suppressed from VSIX');

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => f.set('engines/gitleaks.exe', peHeader(true))),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('engines/gitleaks.exe: thin VSIX must not bundle engines/ or node.exe');

    const otherRt = fakeRuntimeZip((f) =>
      f.set('THIRD-PARTY-NOTICES.txt', Buffer.from('Node.js\nchanged')),
    );
    expect(vsVsixProblems(fakeVsVsix(rt), { version: v, runtimeZip: otherRt })).toContain(
      'runtime-manifest.json sha256 does not match qualor-vs-runtime-7.8.9-win32-x64.zip',
    );
  });

  it('rejects unsigned DLLs or missing OPC digital signatures when requireSigning is true', () => {
    const rt = fakeRuntimeZip();
    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => f.set('Qualor.VisualStudio.dll', peHeader(false))),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('Qualor.VisualStudio.dll is not signed (no Authenticode certificate table)');

    expect(
      vsVsixProblems(
        fakeVsVsix(rt, (f) => {
          f.delete('package/services/digital-signature/origin.psdor');
          f.delete('package/services/digital-signature/xml-signature/sig1.psdsxs');
        }),
        { version: v, runtimeZip: rt },
      ),
    ).toContain('VSIX has no OPC digital signature');
  });

  it('scans all PE binaries (.dll, .exe, and disguised MZ/PE entries) rather than a fixed 3-DLL list', () => {
    const rt = fakeRuntimeZip();

    // Extra unsigned DLL
    const extraUnsigned = fakeVsVsix(rt, (f) => f.set('sub/extra.dll', peHeader(false)));
    const pUnsigned = vsVsixProblems(extraUnsigned, { version: v, runtimeZip: rt });
    expect(pUnsigned).toContain('sub/extra.dll: unexpected PE binary in thin VSIX');
    expect(pUnsigned).toContain('sub/extra.dll is not signed (no Authenticode certificate table)');

    // Extra signed DLL
    const extraSigned = fakeVsVsix(rt, (f) => f.set('Newtonsoft.Json.dll', peHeader(true)));
    expect(vsVsixProblems(extraSigned, { version: v, runtimeZip: rt })).toContain(
      'Newtonsoft.Json.dll: unexpected PE binary in thin VSIX',
    );

    // Extra .exe
    const extraExe = fakeVsVsix(rt, (f) => f.set('tools/helper.exe', peHeader(true)));
    expect(vsVsixProblems(extraExe, { version: v, runtimeZip: rt })).toContain(
      'tools/helper.exe: unexpected PE binary in thin VSIX',
    );

    // Disguised non-.dll/.exe PE header
    const disguisedPe = fakeVsVsix(rt, (f) => f.set('cli/payload.bin', peHeader(true)));
    expect(vsVsixProblems(disguisedPe, { version: v, runtimeZip: rt })).toContain(
      'cli/payload.bin: unexpected PE binary in thin VSIX',
    );

    // Truncated/invalid .dll bytes
    const corruptDll = fakeVsVsix(rt, (f) => f.set('Markdig.dll', Buffer.from('not-a-pe')));
    expect(vsVsixProblems(corruptDll, { version: v, runtimeZip: rt })).toContain(
      'Markdig.dll is not a valid PE binary',
    );

    // vsixPeCandidates exposes every PE/.dll/.exe inside the archive for live Authenticode checking
    const candidates = vsixPeCandidates(zipListing(extraSigned)).map((e) => e.name);
    expect(candidates).toContain('Newtonsoft.Json.dll');
    expect(candidates).toEqual(
      expect.arrayContaining([
        'Qualor.VisualStudio.dll',
        'Qualor.VisualStudio.Core.dll',
        'Markdig.dll',
        'Newtonsoft.Json.dll',
      ]),
    );
  });

  it('reads runtime manifest schema and signer safely', () => {
    const rt = fakeRuntimeZip();
    expect(vsRuntimeSigner(rt)).toBe('throwaway');
    expect(() =>
      parseRuntimeManifest({ version: '1.0.0', url: 'http://evil.com/r.zip' }),
    ).toThrow();
    expect(vsVsixSigner(fakeVsVsix(rt))).toBeNull(); // fake base64 text is not an X.509 DER cert

    const throwawayVsix = fakeVsVsix(rt, (f) =>
      f.set(
        'package/services/digital-signature/xml-signature/sig1.psdsxs',
        fakeOpcSignatureXml(selfSignedCertBase64('Qualor throwaway signing')),
      ),
    );
    expect(vsVsixSigner(throwawayVsix)).toBe('throwaway');

    const artifactVsix = fakeVsVsix(rt, (f) =>
      f.set(
        'package/services/digital-signature/xml-signature/sig1.psdsxs',
        fakeOpcSignatureXml(
          selfSignedCertBase64('Gurfing Oy', {
            o: 'Gurfing Oy',
            l: 'Espoo',
            s: 'Uusimaa',
            c: 'FI',
          }),
        ),
      ),
    );
    expect(vsVsixSigner(artifactVsix)).toBe('artifact-signing');
  });

  it('parses verify CLI arguments', () => {
    expect(parseVerifyVsArgs(['--strict-signing'])).toMatchObject({
      strictSigning: true,
      throwawayCert: null,
    });
    expect(() => parseVerifyVsArgs(['--strict-signing', '--throwaway', 'a.cer'])).toThrow();
  });

  it('enforces strict Artifact Signing vs pinned throwaway Authenticode/OPC verification', () => {
    const thumb = 'AABBCCDD11223344';
    expect(
      peAuthProblems(
        'Qualor.VisualStudio.dll',
        {
          status: 'UnknownError',
          subject: THROWAWAY_SUBJECT,
          timestamper: null,
          thumbprint: thumb,
          statusMessage:
            'A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider',
        },
        {
          expectedSubject: THROWAWAY_SUBJECT,
          requireTimestamp: false,
          allowUntrustedThrowawayThumbprint: thumb,
        },
      ),
    ).toEqual([]);

    expect(
      peAuthProblems(
        'Qualor.VisualStudio.dll',
        {
          status: 'HashMismatch',
          subject: THROWAWAY_SUBJECT,
          timestamper: null,
          thumbprint: thumb,
          statusMessage: 'The contents of file might have been changed',
        },
        {
          expectedSubject: THROWAWAY_SUBJECT,
          requireTimestamp: false,
          allowUntrustedThrowawayThumbprint: thumb,
        },
      ),
    ).toEqual(['Qualor.VisualStudio.dll: Authenticode status HashMismatch, not Valid']);

    expect(
      peAuthProblems(
        'Qualor.VisualStudio.dll',
        {
          status: 'UnknownError',
          subject: ARTIFACT_SIGNING.subject,
          timestamper: 'CN=Microsoft Timestamp',
          thumbprint: thumb,
          statusMessage:
            'terminated in a root certificate which is not trusted by the trust provider',
        },
        {
          expectedSubject: ARTIFACT_SIGNING.subject,
          requireTimestamp: true,
          allowUntrustedThrowawayThumbprint: null,
        },
      ),
    ).toEqual(['Qualor.VisualStudio.dll: Authenticode status UnknownError, not Valid']);

    expect(
      opcAuthProblems(
        'qualor-vs-7.8.9.vsix',
        {
          isSigned: true,
          verifyResult: 'Success',
          subject: THROWAWAY_SUBJECT,
          chainValid: true,
          thumbprint: thumb,
        },
        { expectedSubject: THROWAWAY_SUBJECT, requireThumbprint: thumb },
      ),
    ).toEqual([]);

    expect(
      opcAuthProblems(
        'qualor-vs-7.8.9.vsix',
        {
          isSigned: true,
          verifyResult: 'Success',
          subject: THROWAWAY_SUBJECT,
          chainValid: true,
          thumbprint: 'WRONG',
        },
        { expectedSubject: THROWAWAY_SUBJECT, requireThumbprint: thumb },
      ),
    ).toEqual([
      'qualor-vs-7.8.9.vsix: OPC signer certificate does not match throwaway certificate',
    ]);
  });
});

describe('tools/vs/package.ts arguments and signing commands', () => {
  it('constructs non-obsolete artifact-signing and certificate-store arguments for Microsoft Sign CLI', () => {
    expect(signCliArgs('artifact-signing', { vsixFile: 'C:\\out\\qualor-vs.vsix' })).toEqual([
      'code',
      'artifact-signing',
      '-ase',
      `https://${ARTIFACT_SIGNING.keystore}`,
      '-asa',
      ARTIFACT_SIGNING.account,
      '-ascp',
      ARTIFACT_SIGNING.profile,
      '-act',
      'azure-cli',
      '-t',
      ARTIFACT_SIGNING.timestampUrl,
      '-d',
      'Qualor for Visual Studio',
      '-u',
      'https://qualor.dev/docs/visual-studio',
      'C:\\out\\qualor-vs.vsix',
    ]);
    expect(
      signCliArgs('throwaway', {
        vsixFile: 'C:\\out\\qualor-vs.vsix',
        pfxFile: 'C:\\work\\t.pfx',
        password: 'pw',
      }),
    ).toEqual([
      'code',
      'certificate-store',
      '-cf',
      'C:\\work\\t.pfx',
      '-p',
      'pw',
      '-t',
      ARTIFACT_SIGNING.timestampUrl,
      '-d',
      'Qualor for Visual Studio',
      '-u',
      'https://qualor.dev/docs/visual-studio',
      'C:\\out\\qualor-vs.vsix',
    ]);
  });

  it('parses package CLI flags and MSBuild flags safely', () => {
    expect(parsePackageVsArgs(['--sign', 'artifact-signing'])).toMatchObject({
      signer: 'artifact-signing',
      dryRunManifest: false,
      noPkgdef: false,
    });
    expect(
      parsePackageVsArgs(['--sign', 'throwaway', '--dry-run-manifest', '--no-pkgdef']),
    ).toMatchObject({
      signer: 'throwaway',
      dryRunManifest: true,
      noPkgdef: true,
    });
    expect(() => parsePackageVsArgs(['--sign', 'bad'])).toThrow();
    expect(msbuildArgs('C:\\repo\\Qualor.VisualStudio.csproj', { noPkgdef: false })).toEqual([
      'C:\\repo\\Qualor.VisualStudio.csproj',
      '/restore',
      '/t:Build',
      '/p:Configuration=Release',
      '/p:Platform=AnyCPU',
      '/p:DeployExtension=false',
      '/p:UseSharedCompilation=false',
      '/nr:false',
      '/m',
      '/v:minimal',
    ]);
    expect(msbuildArgs('C:\\repo\\Qualor.VisualStudio.csproj', { noPkgdef: true })).toContain(
      '/p:GeneratePkgDefFile=false',
    );
  });

  it('requires a built CLI bundle with qualor.mjs and every WASM file', () => {
    const root = makeTemp('vs-cli-');
    expect(() => cliBundleDir(root)).toThrow(/cli\/dist-node\/qualor\.mjs is missing/);
    mkdirSync(path.join(root, 'cli', 'dist-node', 'wasm'), { recursive: true });
    writeFileSync(path.join(root, 'cli', 'dist-node', 'qualor.mjs'), 'export {};');
    for (const w of wasmFiles()) {
      writeFileSync(path.join(root, 'cli', 'dist-node', 'wasm', w.name), 'wasm');
    }
    expect(cliBundleDir(root)).toBe(path.join(root, 'cli', 'dist-node'));
  });
});

describe('tools/vs/publish.ts OIDC Marketplace publisher & security gates', () => {
  const gatedEnv = (ver = '7.8.9'): Record<string, string> => ({
    CI: 'true',
    GITHUB_ACTIONS: 'true',
    GITHUB_EVENT_NAME: 'workflow_dispatch',
    GITHUB_REPOSITORY: 'qualor-dev/qualor',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: `v${ver}`,
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://pipelines.actions.example/idtoken?api-version=2.0',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'fake-req-token',
  });

  it('ships a valid publish-manifest.json and README.md', () => {
    expect(existsSync(VS_PUBLISH_MANIFEST)).toBe(true);
    expect(existsSync(VS_PUBLISH_README)).toBe(true);
    const manifest = JSON.parse(readFileSync(VS_PUBLISH_MANIFEST, 'utf8')) as unknown;
    expect(vsPublishManifestProblems(manifest)).toEqual([]);
    expect(manifest).toMatchObject({
      identity: { internalName: 'qualor-vs' },
      publisher: 'qualor',
      overview: 'README.md',
      priceCategory: 'free',
      qna: true,
      repo: 'https://github.com/qualor-dev/qualor',
    });
  });

  it('refuses to run outside GitHub Actions release.yml tag dispatch with OIDC + tracked cosign.pub', async () => {
    const root = makeTemp('vs-pub-');
    writeFileSync(path.join(root, 'cosign.pub'), 'pub');
    expect(vsPublishGateProblems(gatedEnv(), v, v, root)).toEqual([]);
    expect(vsPublishGateProblems({}, v, v, root)).not.toEqual([]);
    expect(
      vsPublishGateProblems({ ...gatedEnv(), GITHUB_EVENT_NAME: 'push' }, v, v, root),
    ).toContain('GITHUB_EVENT_NAME must be "workflow_dispatch"');
    expect(vsPublishGateProblems({ ...gatedEnv(), CI: 'false' }, v, v, root)).toContain(
      'CI must be "true"',
    );
  });

  it('verifies pinned cosign.exe SHA-256 and SHA256SUMS signature before invoking VsixPublisher.exe -oidc', async () => {
    const root = makeTemp('vs-pub-run-');
    writeFileSync(path.join(root, 'cosign.pub'), 'pub');
    const manifestFile = path.join(root, 'publish-manifest.json');
    writeFileSync(manifestFile, readFileSync(VS_PUBLISH_MANIFEST, 'utf8'));

    const vsixData = Buffer.from('signed-vsix-bytes');
    const cosignExeData = Buffer.from('fake-cosign-exe');
    const vssdkZipData = writeZip([
      { name: VSSDK_BUILD_TOOLS.vsixPublisherMember, data: Buffer.from('fake-vsix-pub') },
    ]);
    const sumsText = `${sha256(vsixData)}  ${vsVsixName(v)}\n`;
    const events: string[] = [];
    const execCalls: { bin: string; args: string[]; env: Record<string, string | undefined> }[] =
      [];

    const makeDeps = (over?: {
      cosignBytes?: Buffer;
      cosignVerifyExit?: number;
      listedVersions?: string[];
      vsixBytes?: Buffer;
    }): VsPublishDeps => ({
      env: gatedEnv(),
      checkout: v,
      root,
      workDir: path.join(root, 'work'),
      cacheDir: path.join(root, 'cache'),
      manifestFile,
      cosignSha256: sha256(cosignExeData),
      vssdkSha256: sha256(vssdkZipData),
      retryDelayMs: 0,
      log: (l) => events.push(`log:${l}`),
      get: async (url) => {
        events.push(`get:${path.posix.basename(new URL(url).pathname)}`);
        if (url === COSIGN_WIN_X64.url) return over?.cosignBytes ?? cosignExeData;
        if (url === VSSDK_BUILD_TOOLS.url) return vssdkZipData;
        if (url.endsWith(`/${SUMS}`)) return Buffer.from(sumsText);
        if (url.endsWith(`/${SUMS_BUNDLE}`)) return Buffer.from('bundle');
        if (url.endsWith(`/${vsVsixName(v)}`)) return over?.vsixBytes ?? vsixData;
        throw new Error(`unexpected download ${url}`);
      },
      request: async (url) => {
        if (url === GALLERY_QUERY_URL) {
          const versions = (over?.listedVersions ?? []).map((ver) => ({ version: ver }));
          return {
            status: 200,
            body: JSON.stringify({
              results: [
                {
                  extensions: versions.length
                    ? [
                        {
                          publisher: { publisherName: 'qualor' },
                          extensionName: 'qualor-vs',
                          versions,
                        },
                      ]
                    : [],
                },
              ],
            }),
          };
        }
        throw new Error(`unexpected request ${url}`);
      },
      exec: (bin, args, opts) => {
        events.push(`exec:${path.basename(bin)}`);
        execCalls.push({ bin, args, env: opts?.env ?? {} });
        if (bin.endsWith('cosign-windows-amd64.exe')) {
          return { code: over?.cosignVerifyExit ?? 0, stdout: 'Verified OK', stderr: '' };
        }
        return { code: 0, stdout: 'Published', stderr: '' };
      },
    });

    // 1. Bad cosign.exe SHA-256 refuses before execution.
    await expect(
      publishVsExtension(v, makeDeps({ cosignBytes: Buffer.from('tampered-cosign') })),
    ).rejects.toThrow(/SHA-256/);
    expect(execCalls).toEqual([]);

    // 2. Bad cosign signature refuses before VsixPublisher.exe.
    await expect(publishVsExtension(v, makeDeps({ cosignVerifyExit: 1 }))).rejects.toThrow(
      /SHA256SUMS: the signature does not verify/,
    );
    expect(execCalls.map((c) => path.basename(c.bin))).toEqual(['cosign-windows-amd64.exe']);

    // 3. Tampered .vsix refuses before VsixPublisher.exe.
    execCalls.length = 0;
    await expect(
      publishVsExtension(v, makeDeps({ vsixBytes: Buffer.from('tampered-vsix') })),
    ).rejects.toThrow(/SHA-256 does not match SHA256SUMS/);
    expect(execCalls.map((c) => path.basename(c.bin))).toEqual(['cosign-windows-amd64.exe']);

    // 4. Already live on Marketplace skips idempotently without downloading or executing.
    execCalls.length = 0;
    events.length = 0;
    const skipped = await publishVsExtension(v, makeDeps({ listedVersions: ['7.8.9'] }));
    expect(skipped).toMatchObject({ status: 'skipped', extension: VS_EXTENSION_ID });
    expect(execCalls).toEqual([]);

    // 5. Full valid run executes cosign verify-blob offline first, then VsixPublisher.exe -oidc with zero PATs.
    execCalls.length = 0;
    const published = await publishVsExtension(v, makeDeps({ listedVersions: ['7.8.8'] }));
    expect(published).toMatchObject({ status: 'published', extension: VS_EXTENSION_ID });
    expect(execCalls).toHaveLength(2);
    expect(path.basename(execCalls[0]!.bin)).toBe('cosign-windows-amd64.exe');
    expect(execCalls[0]!.args).toEqual(expect.arrayContaining([...VERIFY_OFFLINE]));
    expect(path.basename(execCalls[1]!.bin)).toBe('VsixPublisher.exe');
    expect(execCalls[1]!.args).toEqual(
      vsixPublisherArgs(path.join(root, 'work', vsVsixName(v)), manifestFile),
    );
    expect(execCalls[1]!.args.join(' ')).not.toContain('personalAccessToken');
    expect(execCalls[1]!.args).toContain('-oidc');
  });

  it('rejects missing or extra arguments for release:extensions:vs', () => {
    expect(parseVsPublishArgs(['--', '--version', '7.8.9']).text).toBe('7.8.9');
    expect(() => parseVsPublishArgs([])).toThrow();
    expect(() => parseVsPublishArgs(['--version', 'latest'])).toThrow();
  });
});
