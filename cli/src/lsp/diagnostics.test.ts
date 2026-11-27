import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ReportFinding } from '@qualor/shared';
import { describe, expect, it } from 'vitest';
import type { LocalFinding } from './analyze-file';
import {
  lineIndex,
  lspSeverity,
  normalRelPath,
  qualorDiagnosticDataSchema,
  reportRangeToLsp,
  toDiagnostic,
} from './diagnostics';

const root = path.resolve('/work/repo');

function local(
  over: Partial<LocalFinding> = {},
  finding: Partial<ReportFinding> = {},
): LocalFinding {
  return {
    finding: {
      engineId: 'qualor',
      ruleId: 'r1',
      message: 'Bad thing',
      location: { path: 'src/a.ts', startLine: 1, startColumn: 1, endColumn: 4 },
      ...finding,
    } as ReportFinding,
    ruleKey: 'qualor:r1',
    quality: 'security',
    kind: 'vulnerability',
    helpUri: null,
    fingerprint: 'fp',
    severity: 'high',
    cwe: [],
    ...over,
  } as LocalFinding;
}

const ctx = (text: string) => ({
  index: lineIndex(text),
  documentUri: pathToFileURL(path.join(root, 'src/a.ts')).href,
  folderUri: pathToFileURL(root).href,
  root,
  relPath: 'src/a.ts',
});

describe('lspSeverity', () => {
  it('maps blocker and high to Error, medium to Warning, low to Information and info to Hint', () => {
    expect(
      (['blocker', 'high', 'medium', 'low', 'info'] as const).map((s) => lspSeverity(s)),
    ).toEqual([1, 1, 2, 3, 4]);
  });
});

describe('reportRangeToLsp', () => {
  const idx = lineIndex('one\ntwo two\nthree');
  it('turns an inclusive report range into an LSP range', () => {
    expect(
      reportRangeToLsp(lineIndex('l1\nl2\nabcdefghij\n'), {
        startLine: 3,
        startColumn: 5,
        endLine: 3,
        endColumn: 9,
      }),
    ).toEqual({ start: { line: 2, character: 4 }, end: { line: 2, character: 9 } });
  });
  it('covers the whole line when the finding has no columns', () => {
    expect(reportRangeToLsp(idx, { startLine: 2 })).toEqual({
      start: { line: 1, character: 0 },
      end: { line: 1, character: 7 },
    });
    expect(reportRangeToLsp(idx, { startLine: 1, endLine: 2 })).toEqual({
      start: { line: 0, character: 0 },
      end: { line: 1, character: 7 },
    });
  });
  it('ends at the end of endLine when only a start column is given', () => {
    expect(reportRangeToLsp(idx, { startLine: 2, startColumn: 5 })).toEqual({
      start: { line: 1, character: 4 },
      end: { line: 1, character: 7 },
    });
  });
  it('maps lines through CRLF, a lone CR and astral characters', () => {
    const crlf = lineIndex('ab\r\ncd\r\nef');
    expect(crlf.position(2, 1)).toEqual({ line: 1, character: 0 });
    expect(crlf.position(3, 2)).toEqual({ line: 2, character: 1 });
    // a lone CR is a line break for LSP, not for the report
    const lone = lineIndex('ab\rcd\nef');
    expect(lone.position(1, 5)).toEqual({ line: 1, character: 1 });
    expect(lone.position(2, 1)).toEqual({ line: 2, character: 0 });
    // astral characters are two UTF-16 units, as in the report
    const astral = lineIndex('a\u{1F600}b\nx');
    expect(astral.position(1, 4)).toEqual({ line: 0, character: 3 });
    expect(
      reportRangeToLsp(astral, { startLine: 1, startColumn: 2, endLine: 1, endColumn: 3 }),
    ).toEqual({
      start: { line: 0, character: 1 },
      end: { line: 0, character: 3 },
    });
  });
  it('clamps a column past a CRLF line end to that line, not the next', () => {
    const idx2 = lineIndex('abc\r\ndef\r\n');
    expect(
      reportRangeToLsp(idx2, { startLine: 1, startColumn: 1, endLine: 1, endColumn: 4 }),
    ).toEqual({ start: { line: 0, character: 0 }, end: { line: 0, character: 3 } });
    expect(idx2.position(1, 99)).toEqual({ line: 0, character: 3 });
  });
  it('clamps a line past the end to the last line', () => {
    expect(idx.position(99, 1)).toEqual({ line: 2, character: 0 });
  });
});

describe('toDiagnostic', () => {
  it('sets source Qualor, the rule key as code, and a help link only for http and https', () => {
    const d = toDiagnostic(local({ helpUri: 'https://qualor.dev/rules/r1' }), ctx('abcdef'));
    expect(d.source).toBe('Qualor');
    expect(d.code).toBe('qualor:r1');
    expect(d.message).toBe('Bad thing');
    expect(d.severity).toBe(1);
    expect(d.codeDescription).toEqual({ href: 'https://qualor.dev/rules/r1' });
    for (const bad of ['javascript:alert(1)', 'file:///etc/passwd', 'not a url', null]) {
      expect(toDiagnostic(local({ helpUri: bad }), ctx('abcdef')).codeDescription).toBeUndefined();
    }
  });
  it("adds secondary locations as related information, with the document's own URI for its file", () => {
    const f = local(
      {},
      {
        secondaryLocations: [
          { path: 'src/a.ts', startLine: 1, startColumn: 2, endColumn: 3, message: 'here' },
          { path: 'lib/b.ts', startLine: 4, message: 'there' },
          { path: '../outside.ts', startLine: 1 },
        ],
      },
    );
    const c = ctx('abcdef\n');
    const d = toDiagnostic(f, c);
    expect(d.relatedInformation).toEqual([
      {
        location: {
          uri: c.documentUri,
          range: { start: { line: 0, character: 1 }, end: { line: 0, character: 3 } },
        },
        message: 'here',
      },
      {
        location: {
          uri: pathToFileURL(path.join(root, 'lib/b.ts')).href,
          range: { start: { line: 3, character: 0 }, end: { line: 3, character: 0 } },
        },
        message: 'there',
      },
    ]);
  });
  it('puts ruleKey, engine, origin local and folderUri in data, which the schema accepts', () => {
    const c = ctx('abcdef');
    const d = toDiagnostic(local(), c);
    expect(d.data).toEqual({
      ruleKey: 'qualor:r1',
      engine: 'qualor',
      origin: 'local',
      folderUri: c.folderUri,
    });
    expect(qualorDiagnosticDataSchema.safeParse(d.data).success).toBe(true);
  });
});

describe('qualorDiagnosticDataSchema', () => {
  const ok = {
    ruleKey: 'a:b',
    engine: 'a',
    origin: 'server',
    folderUri: 'file:///x',
    issueId: 'i',
    stale: true,
  };
  it('accepts every C6 field and refuses unknown origins, unknown keys and wrong types', () => {
    expect(qualorDiagnosticDataSchema.safeParse(ok).success).toBe(true);
    expect(qualorDiagnosticDataSchema.safeParse({ ...ok, origin: 'cloud' }).success).toBe(false);
    expect(qualorDiagnosticDataSchema.safeParse({ ...ok, extra: 1 }).success).toBe(false);
    expect(qualorDiagnosticDataSchema.safeParse({ ...ok, stale: 'yes' }).success).toBe(false);
    expect(qualorDiagnosticDataSchema.safeParse({ ruleKey: 'a' }).success).toBe(false);
    expect(qualorDiagnosticDataSchema.safeParse(null).success).toBe(false);
  });
});

describe('positions at the edges, and a secondary location in the document itself', () => {
  it('counts a leading U+FEFF as one character, as the client sent it', () => {
    const idx = lineIndex('\uFEFFabc\nd');
    expect(idx.position(1, 1)).toEqual({ line: 0, character: 0 });
    expect(idx.position(1, 3)).toEqual({ line: 0, character: 2 });
  });
  it('clamps line 0 and column 0 to the start in the document and in other files', () => {
    expect(reportRangeToLsp(lineIndex('abc\n'), { startLine: 0, startColumn: 0 }).start).toEqual({
      line: 0,
      character: 0,
    });
    const d = toDiagnostic(
      local({}, {
        location: { path: 'src/a.ts', startLine: 0 },
        secondaryLocations: [{ path: 'lib/b.ts', startLine: 0, startColumn: 0, endColumn: 0 }],
      } as never),
      ctx('abc\n'),
    );
    expect(d.range.start).toEqual({ line: 0, character: 0 });
    expect(d.relatedInformation?.[0]?.location.range).toEqual({
      start: { line: 0, character: 0 },
      end: { line: 0, character: 0 },
    });
  });
  it("treats a secondary path that normalises to the document's own as the document", () => {
    const c = ctx('abcdef\n');
    const d = toDiagnostic(
      local(
        {},
        {
          secondaryLocations: [
            { path: './src/a.ts', startLine: 1, startColumn: 1, endColumn: 99 },
            { path: 'src//a.ts', startLine: 1 },
          ],
        },
      ),
      c,
    );
    expect(d.relatedInformation?.map((r) => r.location.uri)).toEqual([
      c.documentUri,
      c.documentUri,
    ]);
    expect(d.relatedInformation?.[0]?.location.range.end).toEqual({ line: 0, character: 6 });
  });
});

describe('normalRelPath', () => {
  it('drops ./ and doubled slashes, and takes a backslash for a separator on win32 only', () => {
    for (const platform of ['win32', 'linux', 'darwin'] as const) {
      expect(normalRelPath('./src/a.ts', platform), platform).toBe('src/a.ts');
      expect(normalRelPath('src//a.ts', platform), platform).toBe('src/a.ts');
    }
    expect(normalRelPath('src\\a.ts', 'win32')).toBe('src/a.ts');
    expect(normalRelPath('.\\src\\a.ts', 'win32')).toBe('src/a.ts');
    // On Linux and macOS a backslash is a character of the file name.
    expect(normalRelPath('src\\a.ts', 'linux')).toBe('src\\a.ts');
    expect(normalRelPath('src\\a.ts', 'darwin')).toBe('src\\a.ts');
  });
});
