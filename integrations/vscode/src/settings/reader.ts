import * as vscode from 'vscode';
import type { RawSettings } from './settings';

const SECTION = 'qualor';

function config(scope?: vscode.Uri): vscode.WorkspaceConfiguration {
  return vscode.workspace.getConfiguration(SECTION, scope);
}

function globalValue<T>(configuration: vscode.WorkspaceConfiguration, key: string): T | undefined {
  return configuration.inspect<T>(key)?.globalValue;
}

/** Settings for one folder. Only serverUrl is read per level; the CA file only from the user's. */
export function readRawSettings(scope: vscode.Uri | undefined): RawSettings {
  const configuration = config(scope);
  const server = configuration.inspect<string>('serverUrl');
  return {
    serverUrl: {
      user: server?.globalValue,
      workspace: server?.workspaceValue,
      folder: server?.workspaceFolderValue,
    },
    projectKey: configuration.get<string>('projectKey', ''),
    caFile: globalValue<string>(configuration, 'caFile') ?? '',
    localAnalysis: {
      qualor: configuration.get<boolean>('localAnalysis.qualor', true),
      quality: configuration.get<boolean>('localAnalysis.quality', true),
      sonarjs: configuration.get<boolean>('localAnalysis.sonarjs', true),
      gitleaks: configuration.get<boolean>('localAnalysis.gitleaks', true),
      ruff: configuration.get<boolean>('localAnalysis.ruff', true),
      pmd: configuration.get<boolean>('localAnalysis.pmd', true),
      staticcheck: configuration.get<boolean>('localAnalysis.staticcheck', true),
      govet: configuration.get<boolean>('localAnalysis.govet', true),
    },
    securityRulesWhileTyping: configuration.get<boolean>('securityRulesWhileTyping') === true,
  };
}

/** Machine settings: only the user's own value counts, never a repository's (E10). */
export function readMachineSettings(): { caFile: string; enginesPath: string; cliPath: string } {
  const configuration = config();
  return {
    caFile: globalValue<string>(configuration, 'caFile') ?? '',
    enginesPath: globalValue<string>(configuration, 'enginesPath') ?? '',
    cliPath: globalValue<string>(configuration, 'cliPath') ?? '',
  };
}
