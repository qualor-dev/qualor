import { describe, expect, it } from 'vitest';
import { extractLocalDiagnostics } from './local-diagnostics';

describe('extractLocalDiagnostics', () => {
  const FOLDER = 'file:///e:/repo';
  const DOC = 'file:///e:/repo/src/App.cs';

  it('keeps only Qualor diagnostics with origin local (or unset) inside the active folder', () => {
    const entries = extractLocalDiagnostics(
      [
        [
          DOC,
          [
            {
              source: 'Qualor',
              severity: 1, // Warning -> medium
              code: 'qualor:csharp/new-guid-empty',
              message: 'new Guid() is empty',
              range: { start: { line: 12, character: 4 }, end: { line: 12, character: 14 } },
              data: {
                ruleKey: 'qualor:csharp/new-guid-empty',
                engine: 'quality',
                origin: 'local',
                folderUri: 'file:///E:/repo',
              },
            },
            {
              source: 'Qualor',
              severity: 0, // Error -> high
              code: 'qualor:csharp/sql-injection',
              message: 'Already on server',
              range: { start: { line: 20, character: 0 }, end: { line: 20, character: 10 } },
              data: {
                ruleKey: 'qualor:csharp/sql-injection',
                engine: 'qualor',
                origin: 'both',
                issueId: 'srv-1',
                folderUri: FOLDER,
              },
            },
            {
              source: 'Qualor',
              severity: 2, // Information -> low
              code: 'qualor:csharp/weak-hash',
              message: 'Server only',
              range: { start: { line: 30, character: 0 }, end: { line: 30, character: 10 } },
              data: {
                ruleKey: 'qualor:csharp/weak-hash',
                engine: 'qualor',
                origin: 'server',
                issueId: 'srv-2',
                folderUri: FOLDER,
              },
            },
            {
              source: 'csharp',
              severity: 0,
              code: 'CS0825',
              message: 'Not from Qualor',
              range: { start: { line: 1, character: 0 }, end: { line: 1, character: 3 } },
            },
          ],
        ],
        [
          'file:///e:/other/Foo.cs',
          [
            {
              source: 'Qualor',
              severity: 1,
              code: 'qualor:csharp/new-guid-empty',
              message: 'Other folder',
              range: { start: { line: 1, character: 0 }, end: { line: 1, character: 5 } },
              data: {
                ruleKey: 'qualor:csharp/new-guid-empty',
                engine: 'quality',
                origin: 'local',
                folderUri: 'file:///e:/other',
              },
            },
          ],
        ],
      ],
      FOLDER,
      'win32',
    );

    expect(entries).toEqual([
      {
        docUri: DOC,
        path: 'src/App.cs',
        ruleKey: 'qualor:csharp/new-guid-empty',
        engine: 'quality',
        severity: 'medium',
        message: 'new Guid() is empty',
        startLine: 13,
        startColumn: 5,
        endLine: 13,
        endColumn: 14,
        folderUri: 'file:///E:/repo',
      },
    ]);
  });

  it('handles percent-encoded Windows URIs, missing data.folderUri, and excludes sibling prefix folders', () => {
    const entries = extractLocalDiagnostics(
      [
        [
          'file:///e%3A/repo/Sub/File.ts',
          [
            {
              source: 'Qualor',
              severity: 0,
              code: { value: 'sonarjs:S1234' },
              message: 'No data field',
              range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } },
            },
          ],
        ],
        [
          'file:///e%3A/repo-other/File.ts',
          [
            {
              source: 'Qualor',
              severity: 0,
              code: 'sonarjs:S1234',
              message: 'Sibling folder must not match',
              range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } },
            },
          ],
        ],
      ],
      'file:///E:/repo',
      'win32',
    );

    expect(entries).toEqual([
      {
        docUri: 'file:///e%3A/repo/Sub/File.ts',
        path: 'Sub/File.ts',
        ruleKey: 'sonarjs:S1234',
        engine: 'qualor',
        severity: 'high',
        message: 'No data field',
        startLine: 1,
        startColumn: 1,
        endLine: 1,
        endColumn: 5,
        folderUri: 'file:///E:/repo',
      },
    ]);
  });

  it('handles a runtime null diagnostic code without throwing', () => {
    const entries = extractLocalDiagnostics(
      [
        [
          DOC,
          [
            {
              source: 'Qualor',
              severity: 2,
              code: null as unknown as string,
              message: 'Diagnostic with null code',
              range: { start: { line: 4, character: 0 }, end: { line: 4, character: 8 } },
            },
          ],
        ],
      ],
      FOLDER,
      'win32',
    );

    expect(entries).toEqual([
      {
        docUri: DOC,
        path: 'src/App.cs',
        ruleKey: 'qualor',
        engine: 'qualor',
        severity: 'low',
        message: 'Diagnostic with null code',
        startLine: 5,
        startColumn: 1,
        endLine: 5,
        endColumn: 8,
        folderUri: FOLDER,
      },
    ]);
  });
});
