import type { CodeAction, CodeActionParams, Diagnostic } from 'vscode-languageserver';
import { describe, expect, it } from 'vitest';
import type { AnalyzeFileResult } from './analyze-file';
import { codeActionsFor, SHOW_RULE_COMMAND } from './code-actions';
import type { QualorDiagnosticData } from './diagnostics';
import { LOCAL_ONLY, type DiagnosticsInput, type LspExtension } from './host';

const data: QualorDiagnosticData = {
  ruleKey: 'qualor:r1',
  engine: 'qualor',
  origin: 'local',
  folderUri: 'file:///repo',
};
const range = { start: { line: 0, character: 0 }, end: { line: 0, character: 1 } };
const diag = (over: Partial<Diagnostic> = {}): Diagnostic => ({
  range,
  message: 'm',
  source: 'Qualor',
  code: 'qualor:r1',
  data,
  ...over,
});
const params = (diagnostics: Diagnostic[], only?: string[]): CodeActionParams => ({
  textDocument: { uri: 'file:///repo/a.ts' },
  range,
  context: { diagnostics, ...(only ? { only } : {}) },
});
const none: LspExtension = LOCAL_ONLY;

describe('codeActionsFor', () => {
  it('offers qualor.showRule for each Qualor diagnostic, with its data as the one argument', () => {
    const d = diag();
    expect(codeActionsFor(params([d]), none)).toEqual([
      {
        title: 'Show the description of qualor:r1',
        kind: 'quickfix',
        command: {
          title: 'Show the description of qualor:r1',
          command: SHOW_RULE_COMMAND,
          arguments: [data],
        },
        diagnostics: [d],
      },
    ]);
    expect(SHOW_RULE_COMMAND).toBe('qualor.showRule');
  });
  it('ignores diagnostics of other sources and data the schema refuses', () => {
    const list = [
      diag({ source: 'eslint' }),
      diag({ data: { ...data, origin: 'cloud' } }),
      diag({ data: undefined }),
    ];
    expect(codeActionsFor(params(list), none)).toEqual([]);
  });
  it('returns nothing when context.only names no quickfix kind', () => {
    expect(codeActionsFor(params([diag()], ['refactor']), none)).toEqual([]);
    expect(codeActionsFor(params([diag()], ['source.fixAll']), none)).toEqual([]);
    expect(codeActionsFor(params([diag()], ['quickfix']), none)).toHaveLength(1);
    expect(codeActionsFor(params([diag()], ['quickfix.qualor']), none)).toHaveLength(1);
    expect(codeActionsFor(params([diag()], ['refactor', 'quickfix']), none)).toHaveLength(1);
  });
  it("appends the extension's actions after showRule", () => {
    const extra: CodeAction = { title: 'Mark', kind: 'quickfix' };
    const seen: QualorDiagnosticData[] = [];
    const ext: LspExtension = {
      ...LOCAL_ONLY,
      codeActions: (d) => {
        seen.push(d);
        return [extra];
      },
    };
    const out = codeActionsFor(params([diag()]), ext);
    expect(out.map((a) => a.title)).toEqual(['Show the description of qualor:r1', 'Mark']);
    expect(seen).toEqual([data]);
  });
});

describe('LOCAL_ONLY', () => {
  const input = (localResult: AnalyzeFileResult | null) =>
    ({
      folder: { uri: 'file:///repo', path: '/repo', root: '/repo' },
      document: { uri: 'file:///repo/a.ts', relPath: 'a.ts' },
      text: 'abc',
      local: localResult,
    }) as unknown as DiagnosticsInput;
  const token = {
    isCancellationRequested: false,
    onCancellationRequested: () => ({ dispose() {} }),
  };
  it('returns the local diagnostics and offers no other action', async () => {
    expect(await LOCAL_ONLY.diagnostics(input(null), token)).toEqual([]);
    const result: AnalyzeFileResult = {
      inScope: true,
      file: { language: 'typescript', kind: 'main' },
      findings: [
        {
          finding: {
            engineId: 'qualor',
            ruleId: 'r1',
            message: 'x',
            location: { path: 'a.ts', startLine: 1 },
          },
          ruleKey: 'qualor:r1',
          quality: 'security',
          kind: 'vulnerability',
          helpUri: null,
          fingerprint: 'f',
          severity: 'low',
          cwe: [],
        } as never,
      ],
      skipped: [],
      timingsMs: {},
      warnings: [],
    };
    const out = await LOCAL_ONLY.diagnostics(input(result), token);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ source: 'Qualor', code: 'qualor:r1', severity: 3 });
    expect(LOCAL_ONLY.codeActions(data, { uri: 'file:///repo/a.ts', line: 0 })).toEqual([]);
  });
});
