import * as vscode from 'vscode';
import { failureMessage } from '../actions/failure';
import { COMMANDS, STATE_KEYS } from '../constants';
import type { QualorClient } from '../lsp/client';
import {
  BRANCH_ISSUES,
  type BranchIssue,
  type BranchIssuesParams,
  type BranchIssuesResult,
  type QualorBinding,
  type QualorDiagnosticData,
} from '../protocol';
import type { FolderView, Shown } from '../ui/folder-view';
import {
  connectedIssuesBadge,
  connectedLocalGroupRow,
  groupRows,
  isLocalIssue,
  issueRows,
  issuesBadge,
  issuesWelcome,
  LOADING_ROW,
  localIssuesBadge,
  localOnlyGroupRows,
  type IssuesWelcome,
  type LocalDiagnosticEntry,
} from './issues-model';
import { issueUrl } from './links';
import type { Row } from './rows';
import { toTreeItem } from './tree';

type GroupBy = 'file' | 'severity';

export interface LocalIssuesSource {
  get(folderUri: string | undefined): LocalDiagnosticEntry[];
  onChange: vscode.Event<void>;
}

export interface IssuesViewDeps {
  client: Pick<QualorClient, 'request' | 'state'>;
  folderView: Pick<FolderView, 'shown' | 'onChange'>;
  /** Optional live source of local-only open-file diagnostics. */
  localIssues?: LocalIssuesSource;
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
  /** The binding the scope was made from: a newer one is a new answer of the LSP. */
  binding: QualorBinding;
}

/** The LSP had not bound the folder yet: an answer that is never final. */
const NOT_CONNECTED = 'NOT_CONNECTED';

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

function localSignature(entries: readonly LocalDiagnosticEntry[]): string {
  if (entries.length === 0) return '';
  return entries
    .map(
      (e) =>
        `${e.docUri}|${e.path}|${e.ruleKey}|${e.engine}|${e.severity}|${String(e.startLine)}:${String(e.startColumn)}-${String(e.endLine)}:${String(e.endColumn)}|${e.message}|${e.folderUri}`,
    )
    .join('\n');
}

/** The Issues view: the bound branch's open issues, by file or severity, fetched as they are opened. */
export class IssuesView implements vscode.TreeDataProvider<Row>, vscode.Disposable {
  private readonly changed = new vscode.EventEmitter<Row | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  private readonly treeView: vscode.TreeView<Row>;
  private readonly subscriptions: vscode.Disposable[] = [];

  private groupBy: GroupBy = 'file';
  private newCodeOnly = false;
  private welcomeText: IssuesWelcome | null = null;
  private scope: Scope | null = null;
  /** The binding a "not connected" answer came under: the next one asks again. */
  private retryAfter: QualorBinding | null = null;
  private serverRoots: Row[] = [];
  private serverTotal = 0;
  private serverLoaded = false;
  private roots: Row[] = [];
  private lastLocalSig = '';
  private lastLocalFolderUri: string | undefined;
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
      ...(deps.localIssues === undefined
        ? []
        : [
            deps.localIssues.onChange(() => {
              this.syncLocal();
            }),
          ]),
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

  welcome(): IssuesWelcome | null {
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

  private scopeOf(s: Shown, baseWelcome: IssuesWelcome | null): Scope | null {
    const b = s.binding;
    if (
      baseWelcome !== null ||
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
      binding: b,
    };
  }

  private activeLocals(shown: Shown): LocalDiagnosticEntry[] {
    if (
      this.deps.localIssues === undefined ||
      shown.gate === 'starting' ||
      shown.gate === 'stopped' ||
      shown.gate === 'unavailable' ||
      shown.gate === 'noFolder'
    ) {
      return [];
    }
    return this.deps.localIssues.get(shown.folderUri);
  }

  private compose(shown: Shown, baseWelcome: IssuesWelcome | null, forceFire: boolean): void {
    const beforeWelcome = this.welcomeText;
    const locals = this.activeLocals(shown);
    const sig = localSignature(locals);
    const localsChanged = sig !== this.lastLocalSig;
    this.lastLocalSig = sig;
    this.lastLocalFolderUri = locals[0]?.folderUri;

    if (this.scope === null) {
      if (locals.length === 0) {
        this.welcomeText = baseWelcome;
        this.roots = [];
        this.treeView.badge = undefined;
      } else {
        this.welcomeText = null;
        this.roots = localOnlyGroupRows(locals, this.groupBy);
        this.treeView.badge = localIssuesBadge(locals.length);
      }
    } else {
      this.welcomeText = baseWelcome;
      if (locals.length === 0) {
        this.roots = this.serverRoots;
        this.treeView.badge = this.serverLoaded
          ? issuesBadge(this.serverTotal, this.scope.branchName, this.newCodeOnly)
          : undefined;
      } else {
        const rest = this.serverRoots.filter((r) => r.id !== 'issues.empty');
        this.roots = [connectedLocalGroupRow(locals), ...rest];
        this.treeView.badge = this.serverLoaded
          ? connectedIssuesBadge(
              this.serverTotal,
              locals.length,
              this.scope.branchName,
              this.newCodeOnly,
            )
          : localIssuesBadge(locals.length);
      }
    }

    this.deps.setContext('qualor.issues.welcome', this.welcomeText ?? '');
    if (forceFire || localsChanged || beforeWelcome !== this.welcomeText) {
      this.changed.fire(undefined);
    }
  }

  private syncLocal(): void {
    const shown = this.deps.folderView.shown();
    this.compose(shown, issuesWelcome(shown), false);
  }

  /**
   * Follows the folder view. A new scope (folder, branch, analysis, toggle) starts from a loading
   * row; a forced reload of the same scope (Refresh, the 10-minute tick, a triage) keeps the rows
   * until the answer lands, so their ids stay and VS Code keeps the open groups open.
   */
  private sync(force: boolean): void {
    const shown = this.deps.folderView.shown();
    const baseWelcome = issuesWelcome(shown);
    const next = this.scopeOf(shown, baseWelcome);
    const same = next?.key === this.scope?.key;
    const retry = this.retryAfter !== null && shown.binding !== this.retryAfter;
    if (!force && same && !retry) {
      this.compose(shown, baseWelcome, false);
      return;
    }
    this.retryAfter = null;
    this.scope = next;
    this.pending.clear();
    if (next !== null && same) {
      void this.loadRoots(next);
      return;
    }
    this.loaded.clear();
    this.counts.clear();
    this.serverTotal = 0;
    this.serverLoaded = false;
    this.serverRoots = next === null ? [] : [LOADING_ROW('issues.loading')];
    this.compose(shown, baseWelcome, true);
    if (next !== null) void this.loadRoots(next);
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
    if (result.ok && result.kind === 'groups' && result.branchId !== scope.branchId) return;
    // The groups of the rows kept until now load again when VS Code asks for them.
    this.loaded.clear();
    this.counts.clear();
    this.serverTotal = 0;
    this.serverLoaded = false;
    if (!result.ok) {
      this.serverRoots = [failureRow(result.title)];
    } else if (result.kind !== 'groups') {
      this.serverRoots = [failureRow('Qualor answered with something unexpected.')];
    } else {
      for (const g of result.groups) this.counts.set(g.key, g.count);
      this.serverTotal = result.total;
      this.serverLoaded = true;
      this.serverRoots = groupRows(result, this.groupBy, this.newCodeOnly);
    }
    const shown = this.deps.folderView.shown();
    this.compose(shown, issuesWelcome(shown), true);
    if (!result.ok && result.code === NOT_CONNECTED) {
      // The LSP answered before it had bound the folder: its next binding asks again, and one
      // that came while this answer was on its way already does.
      this.retryAfter = scope.binding;
      this.sync(false);
    }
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
    if (this.scope === null) {
      const shown = this.deps.folderView.shown();
      this.compose(shown, issuesWelcome(shown), true);
      return;
    }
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
    if (issue === undefined || isLocalIssue(issue)) return;
    // The server and project of the folder that listed the row.
    const { serverUrl, project } = this.scope?.binding ?? { serverUrl: null, project: null };
    if (serverUrl === null || project === null) return;
    await this.deps.openLink(issueUrl(serverUrl, project.id, issue.id));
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
    if (isLocalIssue(issue)) return;
    await this.openInQualor(issue);
  }

  /** The data the issue commands of the editor take; the folder is the one that listed the rows. */
  private dataOf(issue: BranchIssue): QualorDiagnosticData | undefined {
    if (isLocalIssue(issue)) {
      const folderUri =
        this.lastLocalFolderUri ?? this.scope?.folderUri ?? this.deps.folderView.shown().folderUri;
      if (folderUri === undefined) return undefined;
      return {
        ruleKey: issue.ruleKey,
        engine: issue.engine,
        origin: 'local',
        folderUri,
      };
    }
    const folderUri = this.scope?.folderUri;
    if (folderUri === undefined) return undefined;
    return {
      ruleKey: issue.ruleKey,
      engine: issue.engine,
      origin: 'server',
      issueId: issue.id,
      folderUri,
    };
  }

  /** Runs the editor's command on the row's issue; a triage that changed the issue reloads. */
  private forward(command: string, refreshAfter: boolean): (arg: unknown) => Promise<void> {
    return async (arg) => {
      const issue = issueOf(arg);
      const data = issue === undefined ? undefined : this.dataOf(issue);
      if (data === undefined) return;
      const transitioned = await vscode.commands.executeCommand<unknown>(command, data);
      if (refreshAfter && transitioned === true) this.refresh();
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
