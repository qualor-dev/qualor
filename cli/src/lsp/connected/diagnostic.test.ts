import {
  contextHash,
  lineHash,
  ruleHelpUri,
  splitSourceLines,
  type ReportFinding,
} from '@qualor/shared';
import type { CodeAction } from 'vscode-languageserver';
import { describe, expect, it } from 'vitest';
import type { LocalFinding } from '../analyze-file';
import {
  lineIndex,
  qualorDiagnosticDataSchema,
  toDiagnostic,
  type QualorDiagnosticData,
} from '../diagnostics';
import {
  serverActions,
  shownFromLocal,
  shownToDiagnostic,
  type DiagnosticContext,
  type ShownFinding,
} from './diagnostic';

const TEXT = ['const a = 1;', 'eval(x);'].join('\n');
const lines = splitSourceLines(TEXT);
const FOLDER = 'file:///w';
const HELP = 'https://example.test/rule';
const ID = 'issue-1';
const CTX: DiagnosticContext = {
  index: lineIndex(TEXT),
  documentUri: 'file:///w/src/a.ts',
  folderUri: FOLDER,
  root: '/w',
  relPath: 'src/a.ts',
};

const f = {
  finding: {
    engineId: 'qualor',
    ruleId: 'python/sqli',
    message: 'local msg',
    location: { path: 'src/a.ts', startLine: 2, startColumn: 1, endLine: 2, endColumn: 4 },
    secondaryLocations: [
      { path: 'src/a.ts', startLine: 1, startColumn: 1, endLine: 1, endColumn: 5, message: 'src' },
    ],
    lineHash: lineHash(lines, 2, 2),
    contextHash: contextHash(lines, 2, 2),
  } as ReportFinding,
  ruleKey: 'qualor:python/sqli',
  quality: 'security',
  kind: 'issue',
  helpUri: HELP,
  fingerprint: 'fp',
  severity: 'medium',
  cwe: [],
} as LocalFinding;

const both: ShownFinding = { ...shownFromLocal(f), origin: 'both', issueId: ID, severity: 'high' };
const server: ShownFinding = {
  ruleKey: 'qualor:python/sqli',
  engine: 'qualor',
  message: 'server msg',
  severity: 'low',
  location: { startLine: 2, startColumn: 1, endLine: 2, endColumn: 4 },
  helpUri: null,
  origin: 'server',
  issueId: ID,
  local: null,
  cwe: [],
};
const DATA: QualorDiagnosticData = {
  ruleKey: 'qualor:python/sqli',
  engine: 'qualor',
  origin: 'server',
  folderUri: FOLDER,
};

describe('shownToDiagnostic', () => {
  it('gives a local item exactly what plan 3 gives it', () => {
    expect(shownToDiagnostic(shownFromLocal(f), CTX)).toEqual(toDiagnostic(f, CTX));
  });

  it('marks a both item with its issue id and the server severity, keeping the local range and related information', () => {
    const d = shownToDiagnostic(both, CTX);
    expect(d).toMatchObject({
      source: 'Qualor',
      code: 'qualor:python/sqli',
      severity: 1,
      codeDescription: { href: HELP },
      data: {
        ruleKey: 'qualor:python/sqli',
        engine: 'qualor',
        origin: 'both',
        issueId: ID,
        folderUri: FOLDER,
      },
    });
    expect(d.range).toEqual(toDiagnostic(f, CTX).range);
    expect(d.relatedInformation).toHaveLength(1);
  });

  it('builds a server item with reportRangeToLsp, the stale flag and no relatedInformation', () => {
    const d = shownToDiagnostic({ ...server, stale: true }, CTX);
    expect(d).toMatchObject({
      range: { start: { line: 1, character: 0 }, end: { line: 1, character: 4 } },
      severity: 3,
      code: 'qualor:python/sqli',
      source: 'Qualor',
      message: 'server msg',
      data: { ...DATA, issueId: ID, stale: true },
    });
    expect(d.codeDescription?.href).toBe(ruleHelpUri('qualor:python/sqli', null));
    expect(d.codeDescription?.href).toMatch(/^https:/);
    expect(d.relatedInformation).toBeUndefined();
  });

  it('takes the help URI of a non-qualor rule from the item and drops one that is not http(s)', () => {
    const other = { ...server, ruleKey: 'eslint:x', engine: 'eslint' };
    expect(shownToDiagnostic(other, CTX).codeDescription).toBeUndefined();
    expect(
      shownToDiagnostic({ ...other, helpUri: 'javascript:x' }, CTX).codeDescription,
    ).toBeUndefined();
    expect(shownToDiagnostic({ ...other, helpUri: HELP }, CTX).codeDescription).toEqual({
      href: HELP,
    });
  });

  it('omits issueId on a local finding and stale unless set; the data passes the schema', () => {
    const local = shownToDiagnostic(shownFromLocal(f), CTX).data as object;
    expect(local).not.toHaveProperty('issueId');
    expect(local).not.toHaveProperty('stale');
    for (const s of [shownFromLocal(f), both, server, { ...server, stale: true }]) {
      expect(qualorDiagnosticDataSchema.safeParse(shownToDiagnostic(s, CTX).data).success).toBe(
        true,
      );
    }
    expect(shownToDiagnostic(server, CTX).data).not.toHaveProperty('stale');
  });
});

describe('serverActions', () => {
  const AT = { uri: 'file:///w/src/a.ts', line: 1 };
  const AI = { explain: true, fix: false };
  const ids = (a: CodeAction[]): (string | undefined)[] => a.map((x) => x.command?.command);

  it("offers false positive and won't fix for an issue, explain only when AI is available, nothing without an issue id", () => {
    const withId = { ...DATA, issueId: ID };
    const all = serverActions(withId, AI, AT);
    expect(ids(all)).toEqual(['qualor.markFalsePositive', 'qualor.markWontFix', 'qualor.explain']);
    expect(all.map((a) => a.title)).toEqual([
      'Qualor: Mark as false positive',
      "Qualor: Mark as won't fix",
      'Qualor: Explain with AI',
    ]);
    expect(all.every((a) => a.kind === 'quickfix' && a.command?.arguments?.[0] === withId)).toBe(
      true,
    );
    expect(ids(serverActions(withId, { explain: false, fix: false }, AT))).toEqual([
      'qualor.markFalsePositive',
      'qualor.markWontFix',
    ]);
    expect(serverActions(DATA, AI, AT)).toEqual([]);
  });

  it('offers the fix action only when fix is on, with the data and where the diagnostic is', () => {
    const withId = { ...DATA, issueId: ID };
    const all = serverActions(withId, { explain: true, fix: true }, AT);
    expect(ids(all)).toEqual([
      'qualor.markFalsePositive',
      'qualor.markWontFix',
      'qualor.explain',
      'qualor.suggestFix',
    ]);
    expect(all[3]).toEqual({
      title: 'Qualor: Suggest a fix with AI',
      kind: 'quickfix',
      command: {
        title: 'Qualor: Suggest a fix with AI',
        command: 'qualor.suggestFix',
        arguments: [withId, { uri: 'file:///w/src/a.ts', line: 1 }],
      },
    });
    expect(ids(serverActions(withId, { explain: true, fix: false }, AT))).not.toContain(
      'qualor.suggestFix',
    );
    expect(ids(serverActions(withId, { explain: false, fix: true }, AT))).toContain(
      'qualor.suggestFix',
    );
    expect(serverActions(DATA, { explain: true, fix: true }, AT)).toEqual([]);
  });

  it("never offers false positive or won't fix for a Trivy issue, and still offers the AI actions", () => {
    const trivy = { ...DATA, engine: 'trivy', issueId: ID };
    expect(ids(serverActions(trivy, { explain: true, fix: true }, AT))).toEqual([
      'qualor.explain',
      'qualor.suggestFix',
    ]);
    expect(serverActions(trivy, { explain: false, fix: false }, AT)).toEqual([]);
  });
});
