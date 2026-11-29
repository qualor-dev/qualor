import * as vscode from 'vscode';
import { failureMessage } from '../actions/failure';
import { COMMANDS, STATE_KEYS } from '../constants';
import type { QualorClient } from '../lsp/client';
import {
  BRANCH_ISSUES,
  type BranchIssue,
  type BranchIssuesParams,
  type BranchIssuesResult,
  type QualorDiagnosticData,
} from '../protocol';
import type { FolderView, Shown } from '../ui/folder-view';
import { groupRows, issueRows, issuesBadge, issuesWelcome, LOADING_ROW } from './issues-model';
import { issueUrl } from './links';
import type { Row } from './rows';
import { toTreeItem } from './tree';

type GroupBy = 'file' | 'severity';

export interface IssuesViewDeps {
  client: Pick<QualorClient, 'request' | 'state'>;
  folderView: Pick<FolderView, 'shown' | 'onChange'>;
  /** The workspace state: the toggles live here. */
  state: Pick<vscode.Memento, 'get' | 'update'>;
  openLink: (url: string) => Promise<void>;
  setContext: (key: string, value: unknown) => void;
}

/** What one request is asked and answered under; any change of it drops the cached answers. */
interface Scope {
  key: string;
  folderUri: string;
  branchId: string;
  branchName: string;
  ai: boolean;
}

function failureRow(title: string, group = ''): Row {
  return {
    id: `issues.failure.${group}`,
    label: title,
    icon: 'warning',
    color: 'warning',
    command: { command: COMMANDS.showOutput },
  };
}

function groupOf(row: Row): string | undefined {
  const data = row.data;
  if (typeof data !== 'object' || data === null || !('group' in data)) return undefined;
  const group = (data as { group: unknown }).group;
  return typeof group === 'string' ? group : undefined;
}

function isIssue(value: unknown): value is BranchIssue {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { id?: unknown }).id === 'string' &&
    typeof (value as { ruleKey?: unknown }).ruleKey === 'string'
  );
}

/** The issue a command got: the issue itself (a click) or the row it was run on (a menu). */
function issueOf(arg: unknown): BranchIssue | undefined {
  if (isIssue(arg)) return arg;
  const data = (arg as { data?: unknown } | undefined)?.data;
  return isIssue(data) ? data : undefined;
}

/** The issue's range in the editor: 1-based lines and columns of the server become 0-based. */
export function selectionOf(i: BranchIssue): vscode.Range | undefined {
  if (i.startLine === null) return undefined;
  const start = new vscode.Position(i.startLine - 1, Math.max(0, (i.startColumn ?? 1) - 1));
  if (i.endLine === null) return new vscode.Range(start, start);
  // The server's end column is inclusive and 1-based: the 0-based exclusive end is the same number.
  const end = new vscode.Position(i.endLine - 1, Math.max(0, i.endColumn ?? start.character));
  return new vscode.Range(start, end);
}

/** The Issues view: the bound branch's open issues, by file or severity, fetched as they are opened. */
export class IssuesView implements vscode.TreeDataProvider<Row>, vscode.Disposable {
  private readonly changed = new vscode.EventEmitter<Row | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  private readonly treeView: vscode.TreeView<Row>;
  private readonly subscriptions: vscode.Disposable[] = [];

  private groupBy: GroupBy = 'file';
  private newCodeOnly = false;
  private welcomeText: 'signIn' | 'noBranch' | null = null;
  private scope: Scope | null = null;
  private roots: Row[] = [];
  /** The groups' issue rows, once loaded; and the requests under way. */
  private readonly loaded = new Map<string, Row[]>();
  private readonly pending = new Map<string, Promise<Row[]>>();
  private readonly counts = new Map<string, number>();

  constructor(private readonly deps: IssuesViewDeps) {
    this.loadToggles();
    this.treeView = vscode.window.createTreeView('qualor.issues', { treeDataProvider: this });
    this.subscriptions.push(
      this.treeView,
      deps.folderView.onChange(() => {
        this.sync(false);
      }),
      ...this.registerCommands(),
    );
    this.sync(false);
  }

  private loadToggles(): void {
    const by = this.deps.state.get<string>(STATE_KEYS.issuesGroupBy);
    this.groupBy = by === 'severity' ? 'severity' : 'file';
    this.newCodeOnly = this.deps.state.get<boolean>(STATE_KEYS.issuesNewCodeOnly) === true;
    this.deps.setContext('qualor.issues.groupBy', this.groupBy);
    this.deps.setContext('qualor.issues.newCodeOnly', this.newCodeOnly);
  }

  /** The rows as shown now: a loaded group carries its issues. */
  current(): Row[] {
    return this.roots.map((row) => {
      const group = groupOf(row);
      const children = group === undefined ? undefined : this.loaded.get(group);
      return children === undefined ? row : { ...row, children };
    });
  }

  welcome(): 'signIn' | 'noBranch' | null {
    return this.welcomeText;
  }

  badge(): vscode.ViewBadge | undefined {
    return this.treeView.badge;
  }

  getTreeItem(row: Row): vscode.TreeItem {
    return toTreeItem(row);
  }

  getChildren(row?: Row): Row[] | Promise<Row[]> {
    if (row === undefined) return this.welcomeText === null ? this.roots : [];
    const group = groupOf(row);
    return group === undefined ? (row.children ?? []) : this.groupChildren(group);
  }

  /** Loads a group's issues, as expanding it does (for the integration tests). */
  async expand(group: string): Promise<void> {
    await this.groupChildren(group);
  }

  /** Forgets the answers and asks again: qualor.refresh and a triage end here. */
  refresh(): void {
    this.sync(true);
  }

  /** Reads the toggles from the workspace state again, as a new window does. */
  reload(): void {
    this.loadToggles();
    this.sync(true);
  }

  /** The test API's reset: defaults, and nothing kept. */
  reset(): void {
    void this.deps.state.update(STATE_KEYS.issuesGroupBy, undefined);
    void this.deps.state.update(STATE_KEYS.issuesNewCodeOnly, undefined);
    this.loadToggles();
    this.sync(true);
  }

  private scopeOf(s: Shown): Scope | null {
    const b = s.binding;
    if (
      this.welcomeText !== null ||
      s.gate !== null ||
      s.folderUri === undefined ||
      b === null ||
      (b.state !== 'connected' && b.state !== 'limited') ||
      b.project === null ||
      b.branch === null
    ) {
      return null;
    }
    const key = [
      s.folderUri,
      b.branch.id,
      b.lastAnalysisAt ?? '',
      this.groupBy,
      String(this.newCodeOnly),
    ].join('|');
    return {
      key,
      folderUri: s.folderUri,
      branchId: b.branch.id,
      branchName: b.branch.name,
      ai: b.aiAvailable,
    };
  }

  private sync(force: boolean): void {
    const shown = this.deps.folderView.shown();
    const before = this.welcomeText;
    this.welcomeText = issuesWelcome(shown);
    this.deps.setContext('qualor.issues.welcome', this.welcomeText ?? '');
    const next = this.scopeOf(shown);
    if (!force && next?.key === this.scope?.key) {
      if (before !== this.welcomeText) this.changed.fire(undefined);
      return;
    }
    this.scope = next;
    this.loaded.clear();
    this.pending.clear();
    this.counts.clear();
    this.treeView.badge = undefined;
    if (next === null) {
      this.roots = [];
      this.changed.fire(undefined);
      return;
    }
    this.roots = [LOADING_ROW('issues.loading')];
    this.changed.fire(undefined);
    void this.loadRoots(next);
  }

  private params(scope: Scope, group: string | null): BranchIssuesParams {
    return {
      folderUri: scope.folderUri,
      groupBy: this.groupBy,
      newCodeOnly: this.newCodeOnly,
      group,
    };
  }

  private async request(scope: Scope, group: string | null): Promise<BranchIssuesResult> {
    try {
      return await this.deps.client.request<BranchIssuesResult>(
        BRANCH_ISSUES,
        this.params(scope, group),
      );
    } catch (error) {
      return {
        ok: false,
        status: 0,
        code: null,
        title: failureMessage(this.deps.client.state(), error),
      };
    }
  }

  private async loadRoots(scope: Scope): Promise<void> {
    const result = await this.request(scope, null);
    // An answer for what is no longer shown, or for another branch, is dropped.
    if (this.scope !== scope) return;
    if (!result.ok) {
      this.roots = [failureRow(result.title)];
    } else if (result.kind !== 'groups') {
      this.roots = [failureRow('Qualor answered with something unexpected.')];
    } else if (result.branchId !== scope.branchId) {
      return;
    } else {
      for (const g of result.groups) this.counts.set(g.key, g.count);
      this.roots = groupRows(result, this.groupBy);
      this.treeView.badge = issuesBadge(result.total, scope.branchName, this.newCodeOnly);
    }
    this.changed.fire(undefined);
  }

  private groupChildren(group: string): Promise<Row[]> | Row[] {
    const done = this.loaded.get(group);
    if (done !== undefined) return done;
    const scope = this.scope;
    if (scope === null) return [];
    let running = this.pending.get(group);
    if (running === undefined) {
      running = this.loadGroup(scope, group);
      this.pending.set(group, running);
    }
    return running;
  }

  private async loadGroup(scope: Scope, group: string): Promise<Row[]> {
    const result = await this.request(scope, group);
    if (this.scope !== scope) return [];
    this.pending.delete(group);
    if (!result.ok) return [failureRow(result.title, group)];
    if (result.kind !== 'issues' || result.branchId !== scope.branchId) return [];
    const rows = issueRows(
      result,
      this.groupBy,
      this.counts.get(group) ?? result.issues.length,
      scope.ai,
      group,
    );
    this.loaded.set(group, rows);
    return rows;
  }

  private setGroupBy(value: GroupBy): void {
    this.groupBy = value;
    void this.deps.state.update(STATE_KEYS.issuesGroupBy, value);
    this.deps.setContext('qualor.issues.groupBy', value);
    this.sync(false);
  }

  private setNewCodeOnly(value: boolean): void {
    this.newCodeOnly = value;
    void this.deps.state.update(STATE_KEYS.issuesNewCodeOnly, value);
    this.deps.setContext('qualor.issues.newCodeOnly', value);
    this.sync(false);
  }

  private async openInQualor(arg: unknown): Promise<void> {
    const issue = issueOf(arg);
    if (issue === undefined) return;
    const b = this.deps.folderView.shown().binding;
    if (b === null || b.serverUrl === null || b.project === null) return;
    await this.deps.openLink(issueUrl(b.serverUrl, b.project.id, issue.id));
  }

  private async open(arg: unknown): Promise<void> {
    const issue = issueOf(arg);
    if (issue === undefined) return;
    if (issue.uri !== null) {
      try {
        await vscode.window.showTextDocument(vscode.Uri.parse(issue.uri), {
          preview: false,
          selection: selectionOf(issue),
        });
        return;
      } catch {
        // The file is gone or unreadable: the server's page for the issue still opens.
      }
    }
    await this.openInQualor(issue);
  }

  /** The data the issue commands of the editor take. */
  private dataOf(issue: BranchIssue): QualorDiagnosticData | undefined {
    const folderUri = this.deps.folderView.shown().folderUri;
    if (folderUri === undefined) return undefined;
    return {
      ruleKey: issue.ruleKey,
      engine: issue.engine,
      origin: 'server',
      issueId: issue.id,
      folderUri,
    };
  }

  private forward(command: string, refreshAfter: boolean): (arg: unknown) => Promise<void> {
    return async (arg) => {
      const issue = issueOf(arg);
      const data = issue === undefined ? undefined : this.dataOf(issue);
      if (data === undefined) return;
      await vscode.commands.executeCommand(command, data);
      if (refreshAfter) this.refresh();
    };
  }

  private registerCommands(): vscode.Disposable[] {
    const reg = (command: string, run: (arg: unknown) => unknown): vscode.Disposable =>
      vscode.commands.registerCommand(command, run);
    return [
      reg(COMMANDS.issueOpen, (arg) => this.open(arg)),
      reg(COMMANDS.issueOpenInQualor, (arg) => this.openInQualor(arg)),
      reg(COMMANDS.issueShowRule, this.forward(COMMANDS.showRule, false)),
      reg(COMMANDS.issueMarkFalsePositive, this.forward(COMMANDS.markFalsePositive, true)),
      reg(COMMANDS.issueMarkWontFix, this.forward(COMMANDS.markWontFix, true)),
      reg(COMMANDS.issueExplain, this.forward(COMMANDS.explain, false)),
      reg(COMMANDS.issuesGroupBySeverity, () => {
        this.setGroupBy('severity');
      }),
      reg(COMMANDS.issuesGroupByFile, () => {
        this.setGroupBy('file');
      }),
      reg(COMMANDS.issuesNewCodeOnly, () => {
        this.setNewCodeOnly(true);
      }),
      reg(COMMANDS.issuesAllCode, () => {
        this.setNewCodeOnly(false);
      }),
    ];
  }

  dispose(): void {
    for (const d of this.subscriptions) d.dispose();
    this.changed.dispose();
  }
}
