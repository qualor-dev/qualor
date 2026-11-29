import { describe, expect, it } from 'vitest';
import type { BranchIssue, BranchIssuesResult, QualorBinding } from '../protocol';
import type { Shown } from '../ui/folder-view';
import { groupRows, issueRows, issuesBadge, issuesWelcome } from './issues-model';

type Groups = Extract<BranchIssuesResult, { kind: 'groups' }>;
type Issues = Extract<BranchIssuesResult, { kind: 'issues' }>;

function groups(over: Partial<Groups> = {}): Groups {
  return { ok: true, kind: 'groups', branchId: 'b1', total: 3, groups: [], rest: 0, ...over };
}

function issue(over: Partial<BranchIssue> = {}): BranchIssue {
  return {
    id: 'i1',
    ruleKey: 'qualor:java/sqli',
    engine: 'qualor',
    severity: 'high',
    message: 'Query built from user input',
    path: 'server/src/app.ts',
    startLine: 12,
    startColumn: 5,
    endLine: 12,
    endColumn: 9,
    uri: 'file:///w/server/src/app.ts',
    ...over,
  };
}

function issues(list: BranchIssue[], truncated = false): Issues {
  return { ok: true, kind: 'issues', branchId: 'b1', issues: list, truncated };
}

describe('groupRows', () => {
  it('shows a file group with its folder and count, collapsed', () => {
    const [row] = groupRows(groups({ groups: [{ key: 'server/src/app.ts', count: 3 }] }), 'file');
    expect(row).toMatchObject({
      label: 'app.ts',
      description: 'server/src · 3',
      resourceUri: 'server/src/app.ts',
      data: { group: 'server/src/app.ts' },
    });
    expect(row?.collapsed).not.toBe(false);
    expect(row?.children?.length).toBeGreaterThan(0);
  });

  it('shows a root file with the count alone', () => {
    const [row] = groupRows(groups({ groups: [{ key: 'app.ts', count: 3 }] }), 'file');
    expect(row).toMatchObject({ label: 'app.ts', description: '3' });
  });

  it('names the severity groups and picks their icons', () => {
    const keys = ['blocker', 'high', 'medium', 'low', 'info'];
    const rows = groupRows(
      groups({ groups: keys.map((key, i) => ({ key, count: i + 1 })) }),
      'severity',
    );
    expect(rows.map((r) => [r.label, r.description, r.icon])).toEqual([
      ['Blocker', '1', 'error'],
      ['High', '2', 'error'],
      ['Medium', '3', 'warning'],
      ['Low', '4', 'info'],
      ['Info', '5', 'info'],
    ]);
  });

  it('adds a row for the issues in other files that opens the list in Qualor', () => {
    const rows = groupRows(groups({ rest: 5 }), 'file');
    expect(rows).toEqual([
      expect.objectContaining({
        label: '5 more issues in other files',
        icon: 'link-external',
        command: { command: 'qualor.openInQualor', arguments: ['issues'] },
      }),
    ]);
  });

  it('adds no rest row without a rest', () => {
    expect(groupRows(groups(), 'file')).toEqual([]);
  });

  it('says the branch has no open issue', () => {
    const none = groups({ total: 0 });
    expect(groupRows(none, 'file', false)).toEqual([
      { id: 'issues.empty', label: 'No open issues on this branch.', icon: 'pass' },
    ]);
    expect(groupRows(none, 'severity', true)).toEqual([
      { id: 'issues.empty', label: 'No open issues in new code on this branch.', icon: 'pass' },
    ]);
  });
});

describe('issueRows', () => {
  it('describes an issue of a file group by line and rule', () => {
    const [row] = issueRows(issues([issue()]), 'file', 1, false);
    expect(row).toMatchObject({
      label: 'Query built from user input',
      description: 'L12 · qualor:java/sqli',
      icon: 'error',
      tooltip: 'Query built from user input\nqualor:java/sqli\nqualor',
      command: { command: 'qualor.issue.open', arguments: [issue()] },
      contextValue: 'issue',
    });
  });

  it('describes an issue of a severity group by its location', () => {
    const [row] = issueRows(issues([issue()]), 'severity', 1, false);
    expect(row?.description).toBe('server/src/app.ts:12');
  });

  it('leaves out the line when there is none', () => {
    const none = issue({ startLine: null, startColumn: null, endLine: null, endColumn: null });
    expect(issueRows(issues([none]), 'file', 1, false)[0]?.description).toBe('qualor:java/sqli');
    expect(issueRows(issues([none]), 'severity', 1, false)[0]?.description).toBe(
      'server/src/app.ts',
    );
  });

  it('picks the icon by severity', () => {
    const icons = (['blocker', 'high', 'medium', 'low', 'info'] as const).map(
      (severity) => issueRows(issues([issue({ severity })]), 'file', 1, false)[0]?.icon,
    );
    expect(icons).toEqual(['error', 'error', 'warning', 'info', 'info']);
  });

  it('puts a long message on one line, cut to 200 characters', () => {
    const [row] = issueRows(
      issues([issue({ message: `a\nb ${'x'.repeat(300)}` })]),
      'file',
      1,
      false,
    );
    expect(row?.label.startsWith('a b x')).toBe(true);
    expect(row?.label).toHaveLength(200);
    expect(row?.label.endsWith('…')).toBe(true);
  });

  it('marks AI and Trivy rows for the context menu', () => {
    expect(issueRows(issues([issue()]), 'file', 1, true)[0]?.contextValue).toBe('issue.ai');
    expect(issueRows(issues([issue({ engine: 'trivy' })]), 'file', 1, true)[0]?.contextValue).toBe(
      'issue.trivy.ai',
    );
    expect(issueRows(issues([issue({ engine: 'trivy' })]), 'file', 1, false)[0]?.contextValue).toBe(
      'issue.trivy',
    );
  });

  it('gives the rows of two groups distinct ids', () => {
    const cut = issues([issue()], true);
    const ids = ['a', 'b'].map((g) => issueRows(cut, 'severity', 900, false, g)[1]?.id);
    expect(ids[0]).not.toBe(ids[1]);
  });

  it('says when the list is cut', () => {
    const rows = issueRows(issues([issue()], true), 'file', 900, false);
    expect(rows[1]).toMatchObject({
      label: 'Showing the first 1 of 900',
      command: { command: 'qualor.openInQualor', arguments: ['issues'] },
    });
  });
});

describe('issuesBadge', () => {
  it('counts the open issues of the branch', () => {
    expect(issuesBadge(12, 'main', false)).toEqual({
      value: 12,
      tooltip: '12 open issues on main',
    });
    expect(issuesBadge(3, 'main', true)?.tooltip).toBe('3 open issues in new code on main');
    expect(issuesBadge(1, 'main', false)?.tooltip).toBe('1 open issue on main');
  });

  it('has no badge without issues', () => {
    expect(issuesBadge(0, 'main', false)).toBeUndefined();
  });
});

function shown(binding: Partial<QualorBinding> | null, gate: Shown['gate'] = null): Shown {
  return {
    folderUri: 'file:///w',
    gate,
    engines: null,
    binding:
      binding === null
        ? null
        : {
            folderUri: 'file:///w',
            state: 'connected',
            serverUrl: 'https://s',
            serverVersion: null,
            project: { id: 'p', key: 'k', name: 'n' },
            branch: { id: 'b', name: 'main', source: 'branch' },
            lastAnalysisAt: null,
            aiAvailable: false,
            gate: null,
            message: null,
            ...binding,
          },
  };
}

describe('issuesWelcome', () => {
  it('asks to sign in without a binding or a connection', () => {
    expect(issuesWelcome(shown(null))).toBe('signIn');
    expect(issuesWelcome(shown({ state: 'local', project: null, branch: null }))).toBe('signIn');
    expect(issuesWelcome(shown({ state: 'signedOut', project: null, branch: null }))).toBe(
      'signIn',
    );
    expect(issuesWelcome(shown({ state: 'error', project: null, branch: null }))).toBe('signIn');
  });

  it('says there is no analysis when bound without a branch', () => {
    expect(issuesWelcome(shown({ branch: null }))).toBe('noBranch');
  });

  it('shows the rows otherwise', () => {
    expect(issuesWelcome(shown({}))).toBeNull();
  });

  it('leaves a gated view to the Connection view', () => {
    expect(issuesWelcome(shown(null, 'untrusted'))).toBeNull();
    expect(issuesWelcome(shown(null, 'unconfirmed'))).toBeNull();
    expect(issuesWelcome(shown(null, 'noFolder'))).toBeNull();
  });

  it('says Qualor is starting, or that its analysis is not running', () => {
    expect(issuesWelcome(shown({}, 'starting'))).toBe('starting');
    expect(issuesWelcome(shown({}, 'stopped'))).toBe('unavailable');
    expect(issuesWelcome(shown(null, 'unavailable'))).toBe('unavailable');
  });
});
