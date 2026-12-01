export const EXTENSION_ID = 'qualor.qualor-vscode';
export const AUTH_PROVIDER_ID = 'qualor';
export const AUTH_PROVIDER_LABEL = 'Qualor';
export const URI_AUTH_PATH = '/auth';
export const URI_OPEN_PATH = '/open';
export const API_SCOPES = ['api:read', 'api:write'] as const;
export const CIMD_BASE = 'https://qualor.dev/clients/vscode/';

export const COMMANDS = {
  signIn: 'qualor.signIn',
  signOut: 'qualor.signOut',
  selectProject: 'qualor.selectProject',
  showOutput: 'qualor.showOutput',
  refresh: 'qualor.refresh',
  showRule: 'qualor.showRule',
  markFalsePositive: 'qualor.markFalsePositive',
  markWontFix: 'qualor.markWontFix',
  explain: 'qualor.explain',
  suggestFix: 'qualor.suggestFix',
  openInQualor: 'qualor.openInQualor',
  openSettings: 'qualor.openSettings',
  engineOpen: 'qualor.engine.open',
  showLocalChecks: 'qualor.showLocalChecks',
  hideLocalChecks: 'qualor.hideLocalChecks',
  issueOpen: 'qualor.issue.open',
  issueOpenInQualor: 'qualor.issue.openInQualor',
  issueShowRule: 'qualor.issue.showRule',
  issueMarkFalsePositive: 'qualor.issue.markFalsePositive',
  issueMarkWontFix: 'qualor.issue.markWontFix',
  issueExplain: 'qualor.issue.explain',
  issuesGroupBySeverity: 'qualor.issues.groupBySeverity',
  issuesGroupByFile: 'qualor.issues.groupByFile',
  issuesNewCodeOnly: 'qualor.issues.newCodeOnly',
  issuesAllCode: 'qualor.issues.allCode',
} as const;

export const SECRET_KEYS = {
  installId: 'qualor.installId',
  sessionIndex: 'qualor.sessions',
  session: (serverUrl: string): string => `qualor.session.${serverUrl}`,
  dcr: (origin: string): string => `qualor.dcr.${origin}`,
};

export const STATE_KEYS = {
  confirmedServers: 'qualor.confirmedServers',
  project: (folderKey: string): string => `qualor.project.${folderKey}`,
  /** The candidate ids (sorted) of a project picker the user dismissed for the folder. */
  dismissed: (folderKey: string): string => `qualor.projectDismissed.${folderKey}`,
  /** The Issues view's toggles: 'file' | 'severity' and a boolean. */
  issuesGroupBy: 'qualor.issues.groupBy',
  issuesNewCodeOnly: 'qualor.issues.newCodeOnly',
};
