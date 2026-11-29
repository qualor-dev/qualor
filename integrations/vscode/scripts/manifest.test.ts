import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { VERSION } from '../../../cli/src/index';
import {
  DEFAULT_SETTINGS,
  SECURITY_RULES_WHILE_TYPING_DEFAULT,
} from '../../../cli/src/lsp/settings';

interface Manifest {
  devDependencies: Record<string, string>;
  dependencies: Record<string, string>;
  version: string;
  activationEvents: string[];
  capabilities: Record<string, unknown>;
  contributes: {
    authentication: unknown;
    commands: { command: string; title: string; category: string }[];
    menus: { commandPalette: { command: string; when: string }[] };
    configuration: { properties: Record<string, Record<string, unknown>> };
  };
}

const pkg = JSON.parse(
  readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'),
) as Manifest;

const ACTIVATION = [
  'onLanguage:javascript',
  'onLanguage:javascriptreact',
  'onLanguage:typescript',
  'onLanguage:typescriptreact',
  'onLanguage:python',
  'onLanguage:java',
  'onLanguage:csharp',
  'onLanguage:go',
  'onLanguage:php',
  'onLanguage:ruby',
  'onLanguage:c',
  'onLanguage:cpp',
  'onLanguage:kotlin',
  'onLanguage:swift',
  'onLanguage:html',
  'onLanguage:css',
  'workspaceContains:**/qualor.yml',
  'onUri',
  'onAuthenticationRequest:qualor',
];

const COMMANDS: [string, string][] = [
  ['qualor.signIn', 'Sign In'],
  ['qualor.signOut', 'Sign Out'],
  ['qualor.selectProject', 'Select Project'],
  ['qualor.showOutput', 'Show Output'],
  ['qualor.refresh', 'Refresh'],
  ['qualor.showRule', 'Show Rule Description'],
  ['qualor.markFalsePositive', 'Mark as False Positive'],
  ['qualor.markWontFix', "Mark as Won't Fix"],
  ['qualor.explain', 'Explain Issue'],
  ['qualor.suggestFix', 'Suggest a Fix with AI'],
];

const SETTINGS: [string, Record<string, unknown>][] = [
  [
    'qualor.serverUrl',
    {
      type: 'string',
      default: '',
      scope: 'resource',
      markdownDescription:
        'Address of your Qualor server, for example `https://qualor.example.com`. Leave empty to check files locally only.',
    },
  ],
  [
    'qualor.projectKey',
    {
      type: 'string',
      default: '',
      scope: 'resource',
      markdownDescription:
        "The project's key on the server. Leave empty to use the key in `qualor.yml` or find the project from the git remote.",
    },
  ],
  [
    'qualor.caFile',
    {
      type: 'string',
      default: '',
      scope: 'machine',
      markdownDescription: 'A PEM file with extra CA certificates for your Qualor server.',
    },
  ],
  [
    'qualor.localAnalysis.qualor',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription: "Check Qualor's security rules in the editor.",
    },
  ],
  [
    'qualor.localAnalysis.quality',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription: "Check Qualor's code quality rules in the editor.",
    },
  ],
  [
    'qualor.localAnalysis.sonarjs',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription:
        'Check JavaScript and TypeScript files with sonarjs in the editor (trusted workspaces only).',
    },
  ],
  [
    'qualor.localAnalysis.gitleaks',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription: 'Find leaked secrets in the editor.',
    },
  ],
  [
    'qualor.localAnalysis.ruff',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription: 'Check Python files with Ruff in the editor.',
    },
  ],
  [
    'qualor.localAnalysis.pmd',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription:
        'Check Java files with PMD when you open or save them (trusted workspaces only; needs Java 17 or newer).',
    },
  ],
  [
    'qualor.localAnalysis.staticcheck',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription:
        'Check Go files with staticcheck when you open or save them (trusted workspaces only; needs the Go toolchain).',
    },
  ],
  [
    'qualor.localAnalysis.govet',
    {
      type: 'boolean',
      default: true,
      scope: 'resource',
      markdownDescription:
        'Check Go files with go vet when you open or save them (trusted workspaces only; needs the Go toolchain).',
    },
  ],
  [
    'qualor.securityRulesWhileTyping',
    {
      type: 'boolean',
      default: false,
      scope: 'resource',
      markdownDescription: 'Check security rules while you type. When off, they run when you save.',
    },
  ],
  [
    'qualor.enginesPath',
    {
      type: 'string',
      default: '',
      scope: 'machine',
      markdownDescription:
        'A folder with your own engines, laid out like the bundled `engines` folder (`opengrep`, `gitleaks`, `ruff`, `ast-grep`, `sonarjs/`, `pmd/`, `staticcheck`, `golang/run.mjs`), used instead of the bundled ones.',
    },
  ],
  [
    'qualor.cliPath',
    {
      type: 'string',
      default: '',
      scope: 'machine',
      markdownDescription:
        'A Qualor CLI to run instead of the bundled one. Needed where this extension has no build for your platform.',
    },
  ],
  [
    'qualor.trace.server',
    {
      type: 'string',
      enum: ['off', 'messages', 'verbose'],
      default: 'off',
      scope: 'window',
      markdownDescription: 'Log the messages between the editor and Qualor, for troubleshooting.',
    },
  ],
];

describe('the extension manifest', () => {
  it('names the workspace package and pins the platform', () => {
    expect(pkg).toMatchObject({
      name: '@qualor/vscode-extension',
      private: true,
      publisher: 'qualor',
      displayName: 'Qualor',
      license: 'MIT',
      main: './dist/extension.js',
      engines: { vscode: '^1.91.0' },
      extensionKind: ['workspace'],
      categories: ['Linters'],
      repository: { type: 'git', url: 'https://github.com/qualor-dev/qualor' },
      description:
        "Security issues and leaked secrets as you type, and your Qualor server's issues in the files you open.",
    });
    expect(pkg.devDependencies['@types/vscode']).toBe('1.91.0'); // never above the engines floor
  });

  it('carries the release version as x.y.z', () => {
    expect(pkg.version).toBe(VERSION.replace(/-.*$/, ''));
  });

  it('contributes exactly the C7 commands, the five argument commands hidden from the palette', () => {
    expect(pkg.contributes.commands).toEqual(
      COMMANDS.map(([command, title]) => ({ command, title, category: 'Qualor' })),
    );
    expect(pkg.contributes.menus.commandPalette).toEqual(
      COMMANDS.slice(5).map(([command]) => ({ command, when: 'false' })),
    );
  });

  it('contributes exactly the C9 settings, with their types, defaults and scopes', () => {
    expect(pkg.contributes.configuration.properties).toEqual(Object.fromEntries(SETTINGS));
  });

  it("defaults securityRulesWhileTyping to the CLI's SECURITY_RULES_WHILE_TYPING_DEFAULT", () => {
    expect(
      pkg.contributes.configuration.properties['qualor.securityRulesWhileTyping']?.['default'],
    ).toBe(SECURITY_RULES_WHILE_TYPING_DEFAULT);
  });

  it("defaults localAnalysis.sonarjs to the CLI's default", () => {
    expect(
      pkg.contributes.configuration.properties['qualor.localAnalysis.sonarjs']?.['default'],
    ).toBe(DEFAULT_SETTINGS.localAnalysis.sonarjs);
  });

  it("defaults localAnalysis.pmd, staticcheck and govet to the CLI's defaults", () => {
    const { properties } = pkg.contributes.configuration;
    for (const engine of ['pmd', 'staticcheck', 'govet'] as const) {
      expect(properties[`qualor.localAnalysis.${engine}`]?.['default']).toBe(
        DEFAULT_SETTINGS.localAnalysis[engine],
      );
    }
  });

  it("defaults localAnalysis.quality to the CLI's default", () => {
    expect(
      pkg.contributes.configuration.properties['qualor.localAnalysis.quality']?.['default'],
    ).toBe(DEFAULT_SETTINGS.localAnalysis.quality);
  });

  it('keeps the settings that name a program or a certificate out of the workspace', () => {
    const { properties } = pkg.contributes.configuration;
    for (const key of ['qualor.enginesPath', 'qualor.cliPath', 'qualor.caFile']) {
      expect(properties[key]?.['scope']).toBe('machine');
    }
  });

  it('activates on the analysed languages, a qualor.yml, a URI and its auth provider', () => {
    expect(pkg.activationEvents).toEqual(ACTIVATION);
  });

  it('supports untrusted workspaces in a limited way and no virtual workspaces', () => {
    expect(pkg.capabilities).toEqual({
      untrustedWorkspaces: {
        supported: 'limited',
        description:
          'In Restricted Mode, Qualor checks files locally and connects to your server only after you trust the workspace.',
        restrictedConfigurations: [
          'qualor.serverUrl',
          'qualor.projectKey',
          'qualor.caFile',
          'qualor.enginesPath',
          'qualor.cliPath',
        ],
      },
      virtualWorkspaces: { supported: false, description: 'Qualor needs the files on disk.' },
    });
  });

  it('declares the auth provider qualor', () => {
    expect(pkg.contributes.authentication).toEqual([{ id: 'qualor', label: 'Qualor' }]);
  });

  it('has no telemetry dependency', () => {
    for (const name of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies })) {
      expect(name).not.toMatch(/telemetry|applicationinsights/i);
    }
  });
});
