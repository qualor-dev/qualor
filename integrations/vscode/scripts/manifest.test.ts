import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { VERSION } from '../../../cli/src/index';
import {
  DEFAULT_SETTINGS,
  SECURITY_RULES_WHILE_TYPING_DEFAULT,
} from '../../../cli/src/lsp/settings';

interface Manifest {
  icon: string;
  devDependencies: Record<string, string>;
  dependencies: Record<string, string>;
  version: string;
  activationEvents: string[];
  capabilities: Record<string, unknown>;
  contributes: {
    authentication: unknown;
    commands: { command: string; title: string; category: string; icon?: string }[];
    menus: Record<string, { command: string; when: string; group?: string }[]>;
    viewsContainers: unknown;
    views: unknown;
    viewsWelcome: { view: string; contents: string; when: string }[];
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

/** Added with the Qualor view; only openInQualor shows in the palette, and only when bound. */
const VIEW_COMMANDS: [string, string, string | undefined][] = [
  ['qualor.openInQualor', 'Open in Qualor', '$(link-external)'],
  ['qualor.openSettings', 'Open Settings', '$(gear)'],
  ['qualor.engine.open', 'Open Engine Setting', undefined],
  ['qualor.showLocalChecks', 'Show Local Checks', undefined],
  ['qualor.hideLocalChecks', 'Back to Problems Only', '$(close)'],
];

/** The Issues view's commands: the row's, then the toggle pairs. */
const ISSUE_COMMANDS: [string, string, string | undefined][] = [
  ['qualor.issue.open', 'Open Issue', undefined],
  ['qualor.issue.openInQualor', 'Open in Qualor', undefined],
  ['qualor.issue.showRule', 'Show Rule Description', undefined],
  ['qualor.issue.markFalsePositive', 'Mark as False Positive', undefined],
  ['qualor.issue.markWontFix', "Mark as Won't Fix", undefined],
  ['qualor.issue.explain', 'Explain Issue', undefined],
  ['qualor.issues.groupBySeverity', 'Group by Severity', '$(warning)'],
  ['qualor.issues.groupByFile', 'Group by File', '$(file)'],
  ['qualor.issues.newCodeOnly', 'Show Only New Code', '$(filter)'],
  ['qualor.issues.allCode', 'Show All Code', '$(filter-filled)'],
];

const NOT_RUNNING = "Qualor's analysis is not running.\n[Show Output](command:qualor.showOutput)";

/** The Connection view's welcome texts, by value of qualor.view.welcome, in manifest order. */
const CONNECTION_WELCOME: Record<string, string> = {
  signIn:
    'Connect to your Qualor server to see its issues and quality gate here. Local checks run without a server.\n[Sign in](command:qualor.signIn)',
  trust:
    'This window is in Restricted Mode. Trust the workspace to connect to the server it names.\n[Manage Workspace Trust](command:workbench.trust.manage)',
  confirm:
    'This workspace names a Qualor server. Confirm it before Qualor connects.\n[Confirm the Server](command:qualor.signIn)',
  noFolder: 'Open a folder to use Qualor.',
  starting: 'Qualor is starting…',
  unavailable: NOT_RUNNING,
};

/** The Issues view's welcome texts, by value of qualor.issues.welcome, in manifest order. */
const ISSUES_WELCOME: Record<string, string> = {
  signIn: 'Sign in to see the open issues of this branch.\n[Sign in](command:qualor.signIn)',
  noBranch: 'No analysis of this branch yet.',
  starting: 'Qualor is starting…',
  unavailable: NOT_RUNNING,
};

const ICONS: Record<string, string> = {
  'qualor.refresh': '$(refresh)',
  'qualor.showOutput': '$(output)',
};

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
      markdownDescription: 'A Qualor CLI to run instead of the bundled one.',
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
        "Code quality issues and leaked secrets as you type, security issues when you save, and your Qualor server's issues in the files you open.",
    });
    expect(pkg.devDependencies['@types/vscode']).toBe('1.91.0'); // never above the engines floor
  });

  it('carries the release version as x.y.z', () => {
    expect(pkg.version).toBe(VERSION.replace(/-.*$/, ''));
  });

  it('contributes exactly the C7 commands and the view commands, the argument ones hidden', () => {
    expect(pkg.contributes.commands).toEqual([
      ...COMMANDS.map(([command, title]) => ({
        command,
        title,
        category: 'Qualor',
        ...(ICONS[command] === undefined ? {} : { icon: ICONS[command] }),
      })),
      ...[...VIEW_COMMANDS, ...ISSUE_COMMANDS].map(([command, title, icon]) => ({
        command,
        title,
        category: 'Qualor',
        ...(icon === undefined ? {} : { icon }),
      })),
    ]);
    expect(pkg.contributes.menus['commandPalette']).toEqual([
      ...COMMANDS.slice(5).map(([command]) => ({ command, when: 'false' })),
      { command: 'qualor.openInQualor', when: 'qualor.view.bound' },
      { command: 'qualor.openSettings', when: 'false' },
      { command: 'qualor.engine.open', when: 'false' },
      { command: 'qualor.hideLocalChecks', when: 'false' },
      ...ISSUE_COMMANDS.map(([command]) => ({ command, when: 'false' })),
    ]);
  });

  it('has the extension icon, a 128x128 PNG', () => {
    expect(pkg.icon).toBe('media/icon.png');
    const png = readFileSync(path.join(__dirname, '..', 'media', 'icon.png'));
    expect(png.subarray(1, 4).toString('latin1')).toBe('PNG');
    expect(png.readUInt32BE(16)).toBe(128);
    expect(png.readUInt32BE(20)).toBe(128);
  });

  it('contributes the Qualor view container and its three views', () => {
    expect(pkg.contributes.viewsContainers).toEqual({
      activitybar: [{ id: 'qualor', title: 'Qualor', icon: 'media/activity.svg' }],
    });
    expect(pkg.contributes.views).toEqual({
      qualor: [
        { id: 'qualor.connection', name: 'Connection' },
        { id: 'qualor.issues', name: 'Issues' },
        { id: 'qualor.localChecks', name: 'Local checks', when: 'qualor.localChecks.visible' },
      ],
    });
  });

  it('has a welcome entry, with its text, per value of the context key qualor.view.welcome', () => {
    const connection = pkg.contributes.viewsWelcome.filter((w) => w.view === 'qualor.connection');
    expect(connection.map(({ when, contents }) => [when, contents])).toEqual(
      Object.entries(CONNECTION_WELCOME).map(([value, text]) => [
        `qualor.view.welcome == ${value}`,
        text,
      ]),
    );
  });

  it('has a welcome entry, with its text, per value of the context key qualor.issues.welcome', () => {
    const issues = pkg.contributes.viewsWelcome.filter((w) => w.view === 'qualor.issues');
    expect(issues.map(({ when, contents }) => [when, contents])).toEqual(
      Object.entries(ISSUES_WELCOME).map(([value, text]) => [
        `qualor.issues.welcome == ${value}`,
        text,
      ]),
    );
  });

  it('puts the view title buttons where they belong', () => {
    const title = pkg.contributes.menus['view/title'] ?? [];
    const on = (view: string) =>
      title.filter((m) => m.when.startsWith(`view == ${view}`)).map((m) => m.command);
    expect(on('qualor.connection')).toEqual(['qualor.refresh', 'qualor.openInQualor']);
    expect(on('qualor.localChecks')).toEqual([
      'qualor.showOutput',
      'qualor.openSettings',
      'qualor.hideLocalChecks',
    ]);
    expect(title.find((m) => m.command === 'qualor.hideLocalChecks')?.when).toBe(
      'view == qualor.localChecks && qualor.localChecks.all',
    );
    expect(title.find((m) => m.command === 'qualor.openInQualor')?.when).toContain(
      'qualor.view.bound',
    );
  });

  it('puts the toggle pairs and the shortcuts in the Issues title menu', () => {
    const title = pkg.contributes.menus['view/title'] ?? [];
    const issues = title.filter((m) => m.when.startsWith('view == qualor.issues'));
    expect(issues.map((m) => [m.command, m.when.replace('view == qualor.issues && ', '')])).toEqual(
      [
        ['qualor.issues.groupBySeverity', 'qualor.issues.groupBy == file'],
        ['qualor.issues.groupByFile', 'qualor.issues.groupBy == severity'],
        ['qualor.issues.newCodeOnly', '!qualor.issues.newCodeOnly'],
        ['qualor.issues.allCode', 'qualor.issues.newCodeOnly'],
        ['qualor.refresh', 'view == qualor.issues'],
        ['qualor.openInQualor', 'qualor.view.bound'],
      ],
    );
  });

  it('puts the five issue commands in the issue row menu', () => {
    const menu = pkg.contributes.menus['view/item/context'] ?? [];
    const when = (command: string): string =>
      menu.find((m) => m.command === command)?.when.replace('view == qualor.issues && ', '') ?? '';
    expect(menu.map((m) => m.command)).toEqual([
      'qualor.issue.openInQualor',
      'qualor.issue.open',
      'qualor.issue.showRule',
      'qualor.issue.explain',
      'qualor.issue.markFalsePositive',
      'qualor.issue.markWontFix',
    ]);
    expect(when('qualor.issue.explain')).toBe('viewItem =~ /[.]ai$/');
    expect(when('qualor.issue.openInQualor')).toContain('viewItem != issue.local');
    expect(when('qualor.issue.markFalsePositive')).toContain('viewItem != issue.local');
    expect(when('qualor.issue.markWontFix')).toContain('viewItem != issue.local');
    expect(when('qualor.issue.markFalsePositive')).toContain('viewItem != issue.trivy');
    expect(when('qualor.issue.markWontFix')).toContain('viewItem != issue.trivy');
    expect(when('qualor.issue.markWontFix')).toContain('viewItem != issue.trivy.ai');
    expect(when('qualor.issue.markFalsePositive')).toContain('viewItem != issue.trivy.ai');
    expect(when('qualor.issue.open')).not.toContain('issue.trivy');
    expect(when('qualor.issue.open')).not.toContain('issue.local');
    expect(when('qualor.issue.showRule')).not.toContain('issue.local');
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
