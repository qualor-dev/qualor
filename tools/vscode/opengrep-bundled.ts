import type { VsixTarget } from './targets';

/**
 * The copyleft (LGPL, GPL, MPL) parts that each OpenGrep release binary of a VSIX target carries
 * besides OpenGrep itself, and their corresponding source in deploy/scanner/sources.json.
 * THIRD-PARTY-NOTICES.txt of each platform VSIX names them (plan 0.18-6 Task 8).
 *
 * Derived for OpenGrep 1.30.0 from the pinned binaries' Nuitka one-file payloads (zstd after the
 * `KAY` marker), the libraries and dylibs they hold, and the logs of the v1.30.0 release run;
 * linux-x64 is ruling L2 (deploy/scanner/NOTICE.md, "Source code"). The rest is permissive, as on
 * Linux: the GCC runtime DLLs (GCC Runtime Library Exception), winpthreads, PCRE2, zstd, libev,
 * OpenSSL, CPython and its other modules, and the other Python packages (chardet 7.6.0 is 0BSD).
 * macOS's CPython readline module uses the system libedit, not GNU Readline. On an OpenGrep bump
 * the test fails until each target is derived again.
 */
export interface BundledPart {
  name: string;
  version: string;
  licence: string;
  /** One line: where the part sits in the binary. */
  how: string;
  /** File names of deploy/scanner/sources.json. */
  sourceFiles: readonly string[];
}

const GMP = 'GMP';
const GMP_VERSION = '6.3.0';
const GMP_LICENCE = 'LGPL-3.0-or-later OR GPL-2.0-or-later';

const certifi: BundledPart = {
  name: 'certifi',
  version: '2026.7.22',
  licence: 'MPL-2.0',
  how: 'Python package of the launcher; its cacert.pem is unpacked beside it',
  sourceFiles: ['certifi-2026.7.22.tar.gz'],
};

const linux = (arch: string): readonly BundledPart[] => [
  {
    name: GMP,
    version: GMP_VERSION,
    licence: GMP_LICENCE,
    how: `linked statically into opengrep-core from Alpine 3.22's gmp-static 6.3.0-r3 (${arch})`,
    sourceFiles: ['gmp-6.3.0.tar.xz', 'gmp-6.3.0-r3.APKBUILD'],
  },
  {
    name: 'GNU Readline',
    version: '7.0',
    licence: 'GPL-3.0-or-later',
    how: `libreadline.so.7 of AlmaLinux 8's readline-7.0-10.el8 (${arch}), loaded by CPython's readline module`,
    sourceFiles: ['readline-7.0-10.el8.src.rpm'],
  },
  certifi,
];

const darwin: readonly BundledPart[] = [
  {
    name: GMP,
    version: GMP_VERSION,
    licence: GMP_LICENCE,
    how: "linked statically into opengrep-core from Homebrew's gmp 6.3.0 bottle",
    sourceFiles: ['gmp-6.3.0.tar.xz', 'gmp-6.3.0-homebrew.rb'],
  },
  certifi,
];

export const OPENGREP_BUNDLED: Record<VsixTarget, readonly BundledPart[]> = {
  'linux-x64': linux('x86_64'),
  'linux-arm64': linux('aarch64, built as on linux-x64'),
  'darwin-arm64': darwin,
  'darwin-x64': darwin,
  'win32-x64': [
    {
      name: GMP,
      version: GMP_VERSION,
      licence: GMP_LICENCE,
      how: "libgmp-10.dll beside opengrep-core.exe, from Cygwin's mingw64-x86_64-gmp 6.3.0-1",
      sourceFiles: ['gmp-6.3.0.tar.xz', 'mingw64-x86_64-gmp-6.3.0-1-src.tar.zst'],
    },
    certifi,
  ],
};
