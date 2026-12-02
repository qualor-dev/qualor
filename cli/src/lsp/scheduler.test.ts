import {
  contextHash,
  lineHash,
  reportFingerprints,
  splitSourceLines,
  type ReportFinding,
} from '@qualor/shared';
import {
  CancellationToken,
  CancellationTokenSource,
  LSPErrorCodes,
  ResponseError,
} from 'vscode-languageserver';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createLogger } from '../log';
import {
  GO_UNSAVED,
  TOO_LARGE,
  toLocalFindings,
  type AnalyzeFileResult,
  type LocalEngine,
  type LocalFinding,
} from './analyze-file';
import {
  AnalysisScheduler,
  carryOver,
  enginesFor,
  LSP_DEBOUNCE_MS,
  MAX_CONCURRENT_DOCUMENTS,
  type DocumentSnapshot,
  type SchedulerOptions,
} from './scheduler';
import { DEFAULT_SETTINGS, type QualorSettings } from './settings';

const URI = 'file:///repo/src/app.js';
const PATH = 'src/app.js';
const ALL: ReadonlySet<LocalEngine> = new Set([
  'qualor',
  'quality',
  'sonarjs',
  'gitleaks',
  'ruff',
  'pmd',
  'staticcheck',
  'govet',
]);
/** A change (securityRulesWhileTyping off): without qualor, PMD, staticcheck and go vet. */
const TYPING: ReadonlySet<LocalEngine> = new Set(['quality', 'sonarjs', 'gitleaks', 'ruff']);
/** A change with securityRulesWhileTyping. */
const TYPING_SECURITY: ReadonlySet<LocalEngine> = new Set([...TYPING, 'qualor']);
/** A change while the document has no qualor and no PMD result yet. */
const FIRST_CHANGE: ReadonlySet<LocalEngine> = new Set([...TYPING, 'qualor', 'pmd']);
const None = CancellationToken.None;
/** Ten different lines. */
const TEXT = 'a();\nb();\neval(x);\nc();\nd();\ne();\nf();\ng();\nh();\ni();\n';
/** Ten lines; lines 3 and 8 hold the same code with the same two lines either side. */
const TWINS = 'a();\nb();\neval(x);\nc();\nd();\na();\nb();\neval(x);\nc();\nd();\n';
/** Five lines that flag their middle one (line 3 of the block). */
const BLOCK = ['d();', 'e();', 'eval(x);', 'g();', 'h();'];
const lines = (...l: string[]): string => `${l.join('\n')}\n`;

function editLine(text: string, line: number, replacement: string): string {
  const lines = text.split('\n');
  lines[line - 1] = replacement;
  return lines.join('\n');
}

/** A finding on `line` of `text`, hashed as the normaliser hashes it (report-format §7.3). */
function located(text: string, engineId: string, ruleId: string, line: number): ReportFinding {
  const lines = splitSourceLines(text);
  return {
    engineId,
    ruleId,
    message: `${ruleId} on line ${line}`,
    location: { path: PATH, startLine: line, startColumn: 1, endLine: line, endColumn: 5 },
    lineHash: lineHash(lines, line, line),
    contextHash: contextHash(lines, line, line),
  };
}

const local = (...findings: ReportFinding[]): LocalFinding[] => toLocalFindings([], findings);

function result(findings: LocalFinding[]): AnalyzeFileResult {
  return {
    inScope: true,
    file: { language: 'javascript', kind: 'main' },
    findings,
    skipped: [],
    timingsMs: {},
    warnings: [],
  };
}

const doc = (version: number, text = TEXT, uri = URI): DocumentSnapshot => ({ uri, version, text });

/** Lets every settled promise run its callbacks (setImmediate is not faked). */
const flush = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

interface RunCall {
  doc: DocumentSnapshot;
  engines: ReadonlySet<LocalEngine>;
  signal: AbortSignal;
  settled: boolean;
  resolve(r: AnalyzeFileResult | null): void;
  reject(e: unknown): void;
}

/** A scheduler whose `run` records each call and settles when the test says so. */
function harness(
  o: {
    settings?: QualorSettings | null;
    run?: SchedulerOptions['run'];
    onSettled?: SchedulerOptions['onSettled'];
    settingsOf?: SchedulerOptions['settingsOf'];
    /** The uri whose run throws instead of returning a promise. */
    throwFor?: string;
  } = {},
) {
  let settings = o.settings === undefined ? DEFAULT_SETTINGS : o.settings;
  const calls: RunCall[] = [];
  const settled: Array<{ uri: string; version: number; waited: boolean }> = [];
  const lines: string[] = [];
  let maxRunning = 0;
  const running = () => calls.filter((c) => !c.settled).length;
  const scheduler = new AnalysisScheduler({
    debounceMs: LSP_DEBOUNCE_MS,
    maxConcurrent: MAX_CONCURRENT_DOCUMENTS,
    log: createLogger('debug', (t) => lines.push(t)),
    settingsOf: o.settingsOf ?? (() => settings),
    run:
      o.run ??
      ((d, engines, signal) => {
        if (d.uri === o.throwFor) throw new Error('no engines directory');
        return new Promise((resolve, reject) => {
          const call: RunCall = {
            doc: d,
            engines,
            signal,
            settled: false,
            resolve: (r) => {
              call.settled = true;
              resolve(r);
            },
            reject: (e) => {
              call.settled = true;
              reject(e);
            },
          };
          calls.push(call);
          maxRunning = Math.max(maxRunning, running());
        });
      }),
    onSettled: (uri, version, waited) => {
      settled.push({ uri, version, waited });
      o.onSettled?.(uri, version, waited);
    },
  });
  const at = (i: number): RunCall => {
    const call = calls[i];
    if (call === undefined) throw new Error(`no run #${i} (${calls.length} so far)`);
    return call;
  };
  return {
    scheduler,
    calls,
    settled,
    lines,
    at,
    maxRunning: () => maxRunning,
    setSettings: (s: QualorSettings | null) => {
      settings = s;
    },
  };
}

/** Records the uncaught exceptions and unhandled rejections of the process until `stop`. */
function watchProcess(): { errors: unknown[]; stop(): void } {
  const errors: unknown[] = [];
  const record = (e: unknown): void => {
    errors.push(e);
  };
  process.on('uncaughtException', record);
  process.on('unhandledRejection', record);
  return {
    errors,
    stop: () => {
      process.off('uncaughtException', record);
      process.off('unhandledRejection', record);
    },
  };
}

const ONLY_QUALOR: QualorSettings = {
  ...DEFAULT_SETTINGS,
  localAnalysis: {
    qualor: true,
    quality: false,
    sonarjs: false,
    gitleaks: false,
    ruff: false,
    pmd: false,
    staticcheck: false,
    govet: false,
  },
};
const ALL_OFF: QualorSettings = {
  ...DEFAULT_SETTINGS,
  localAnalysis: {
    qualor: false,
    quality: false,
    sonarjs: false,
    gitleaks: false,
    ruff: false,
    pmd: false,
    staticcheck: false,
    govet: false,
  },
};
const refreshFails = (): void => {
  throw new Error('refresh failed');
};
const handlingFailed = (uri: string) =>
  `error: handling the local analysis of ${uri} failed: refresh failed\n`;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('enginesFor', () => {
  it('gives open and save every enabled engine, and a change all but the open-and-save engines, and qualor unless securityRulesWhileTyping', () => {
    expect(enginesFor('open', DEFAULT_SETTINGS)).toEqual(ALL);
    expect(enginesFor('save', DEFAULT_SETTINGS)).toEqual(ALL);
    expect(enginesFor('change', DEFAULT_SETTINGS)).toEqual(TYPING);
    expect(enginesFor('change', { ...DEFAULT_SETTINGS, securityRulesWhileTyping: true })).toEqual(
      TYPING_SECURITY,
    );
    const noRuff: QualorSettings = {
      ...DEFAULT_SETTINGS,
      localAnalysis: {
        qualor: true,
        quality: false,
        sonarjs: false,
        gitleaks: true,
        ruff: false,
        pmd: false,
        staticcheck: false,
        govet: false,
      },
    };
    expect(enginesFor('save', noRuff)).toEqual(new Set(['qualor', 'gitleaks']));
    expect(enginesFor('change', noRuff)).toEqual(new Set(['gitleaks']));
  });
});

describe('carryOver', () => {
  it('keeps the findings whose lines and context are unchanged and drops the others', () => {
    const previous = local(
      located(TEXT, 'qualor', 'js.eval', 3),
      located(TEXT, 'qualor', 'js.other', 9),
    );
    // Line 10 is in the context of line 9 (lines 7-10), not of line 3 (lines 1-5).
    const kept = carryOver(previous, editLine(TEXT, 10, 'e();'), 'qualor');
    expect(kept.map((f) => f.ruleKey)).toEqual(['qualor:js.eval']);
    expect(carryOver(previous, editLine(TEXT, 3, 'eval(y);'), 'qualor')).toEqual([
      expect.objectContaining({ ruleKey: 'qualor:js.other' }),
    ]);
  });

  it("keeps only `engine`'s findings and drops one past the end of the text", () => {
    const previous = local(
      located(TEXT, 'gitleaks', 'generic-api-key', 2),
      located(TEXT, 'qualor', 'js.eval', 8),
    );
    expect(carryOver(previous, TEXT, 'qualor').map((f) => f.ruleKey)).toEqual(['qualor:js.eval']);
    expect(carryOver(previous, 'a();\nb();\neval(x);\n', 'qualor')).toEqual([]);
  });

  it('tells the quality findings from the security findings of engine qualor by their source', () => {
    const previous = [
      ...local(located(TEXT, 'qualor', 'js.eval', 3)),
      ...local(located(TEXT, 'qualor', 'js.empty-block', 8)).map((f) => ({
        ...f,
        source: 'quality' as const,
      })),
    ];
    expect(carryOver(previous, TEXT, 'qualor').map((f) => f.ruleKey)).toEqual(['qualor:js.eval']);
    expect(carryOver(previous, TEXT, 'quality').map((f) => f.ruleKey)).toEqual([
      'qualor:js.empty-block',
    ]);
  });

  it('reads a CRLF text as the scan reads the saved CRLF file', () => {
    const crlf = TEXT.replace(/\n/g, '\r\n');
    const previous = local(located(crlf, 'qualor', 'js.eval', 3));
    expect(carryOver(previous, crlf, 'qualor')).toHaveLength(1);
    expect(carryOver(previous, editLine(crlf, 3, 'eval(y);\r'), 'qualor')).toEqual([]);
  });

  it('recomputes the fingerprints of the findings it keeps', () => {
    // Two equal findings: occurrences 0 (line 3) and 1 (line 8) of one fingerprint key.
    const previous = local(
      located(TWINS, 'qualor', 'js.eval', 3),
      located(TWINS, 'qualor', 'js.eval', 8),
    );
    expect(previous[0]?.fingerprint).not.toBe(previous[1]?.fingerprint);
    // Line 1 is in the context of line 3 only: line 8 stays and becomes occurrence 0; line 3's
    // finding cannot take line 8 too.
    const kept = carryOver(previous, editLine(TWINS, 1, 'z();'), 'qualor');
    expect(kept.map((f) => [f.finding.message, f.finding.location?.startLine])).toEqual([
      ['js.eval on line 8', 8],
    ]);
    expect(kept.map((f) => f.fingerprint)).toEqual(reportFingerprints(kept.map((f) => f.finding)));
    expect(kept[0]?.fingerprint).toBe(previous[0]?.fingerprint);
  });

  it('a change above the finding moves it', () => {
    const text = lines('a();', 'b();', 'c();', ...BLOCK, 'i();', 'j();');
    const span: ReportFinding = {
      ...located(text, 'qualor', 'js.span', 6),
      location: { path: PATH, startLine: 6, startColumn: 3, endLine: 7, endColumn: 4 },
      snippet: { startLine: 4, lines: BLOCK },
    };
    const sl = splitSourceLines(text);
    span.lineHash = lineHash(sl, 6, 7);
    span.contextHash = contextHash(sl, 6, 7);
    const previous = local(located(text, 'qualor', 'js.eval', 6), span);

    // A line inserted above: both move down one line, spans and columns kept.
    const inserted = carryOver(previous, `new();\n${text}`, 'qualor');
    expect(inserted.map((f) => f.finding.location)).toEqual([
      { path: PATH, startLine: 7, startColumn: 1, endLine: 7, endColumn: 5 },
      { path: PATH, startLine: 7, startColumn: 3, endLine: 8, endColumn: 4 },
    ]);
    expect(inserted[1]?.finding.snippet).toEqual({ startLine: 5, lines: BLOCK });
    expect(inserted.map((f) => f.fingerprint)).toEqual(
      reportFingerprints(inserted.map((f) => f.finding)),
    );

    // A line deleted above: both move up one line.
    const deleted = carryOver(previous, text.slice('a();\n'.length), 'qualor');
    expect(
      deleted.map((f) => [f.finding.location?.startLine, f.finding.location?.endLine]),
    ).toEqual([
      [5, 5],
      [5, 6],
    ]);
  });

  it('moves a finding to the nearest line where its hashes hold, the line above on a tie', () => {
    const previous = local(
      located(lines('a();', 'b();', 'c();', ...BLOCK), 'qualor', 'js.eval', 6),
    );
    const at = (text: string) =>
      carryOver(previous, text, 'qualor').map((f) => f.finding.location?.startLine);
    // Candidates on lines 4 and 11: 4 is nearer to line 6.
    expect(at(lines('a();', ...BLOCK, 'y();', 'z();', ...BLOCK))).toEqual([4]);
    // Candidates on lines 3 and 9, both 3 lines away: the line above wins.
    expect(at(lines(...BLOCK, 'm();', ...BLOCK))).toEqual([3]);
  });

  it('moves equal findings to different lines, nearest pairs first', () => {
    const previous = local(
      located(TWINS, 'qualor', 'js.eval', 3),
      located(TWINS, 'qualor', 'js.eval', 8),
    );
    const moves = (text: string) =>
      carryOver(previous, text, 'qualor').map((f) => [
        f.finding.message,
        f.finding.location?.startLine,
      ]);
    // A line inserted at the top: both move down.
    expect(moves(`new();\n${TWINS}`)).toEqual([
      ['js.eval on line 3', 4],
      ['js.eval on line 8', 9],
    ]);
    // The first line deleted: the context of the first eval changes, the second moves to line 7;
    // the first does not take it (line 8 is the nearer old line).
    expect(moves(TWINS.slice('a();\n'.length))).toEqual([['js.eval on line 8', 7]]);
  });

  it('drops the same-file secondary locations of a finding it moves', () => {
    const text = lines('a();', 'b();', 'c();', ...BLOCK, 'i();', 'j();');
    const other = { path: 'src/other.js', startLine: 5, message: 'sink' };
    // On win32 'src\app.js' names this file; elsewhere the backslash is part of another file's name.
    const backslashed = { path: 'src\\app.js', startLine: 9, message: 'step' };
    const traced: ReportFinding = {
      ...located(text, 'qualor', 'js.taint', 6),
      secondaryLocations: [{ path: PATH, startLine: 2, message: 'source' }, other, backslashed],
    };
    const previous = local(traced);
    // Kept at its own line: every secondary location stays.
    expect(carryOver(previous, text, 'qualor')[0]?.finding.secondaryLocations).toEqual(
      traced.secondaryLocations,
    );
    // Moved: the ones in this file would point at old lines until the next full run.
    const moved = carryOver(previous, `new();\n${text}`, 'qualor');
    expect(moved[0]?.finding.location?.startLine).toBe(7);
    expect(moved[0]?.finding.secondaryLocations).toEqual(
      process.platform === 'win32' ? [other] : [other, backslashed],
    );
  });

  it('drops a finding whose line is edited, wherever it would have moved', () => {
    const text = lines('a();', 'b();', 'c();', ...BLOCK, 'i();', 'j();');
    const previous = local(located(text, 'qualor', 'js.eval', 6));
    expect(carryOver(previous, editLine(`new();\n${text}`, 7, 'eval(y);'), 'qualor')).toEqual([]);
    expect(carryOver(previous, editLine(text, 6, 'eval(y);'), 'qualor')).toEqual([]);
  });
});

describe('AnalysisScheduler', () => {
  it('analyses an opened document at once with every enabled engine', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    expect(h.calls).toHaveLength(1);
    expect(h.at(0).doc).toEqual(doc(1));
    expect(h.at(0).engines).toEqual(ALL);

    const pending = h.scheduler.resultFor(URI, 1, None);
    const r = result(local(located(TEXT, 'qualor', 'js.eval', 3)));
    h.at(0).resolve(r);
    await expect(pending).resolves.toEqual(r);
    expect(h.settled).toEqual([{ uri: URI, version: 1, waited: true }]);

    const off = harness({
      settings: {
        ...DEFAULT_SETTINGS,
        localAnalysis: {
          qualor: true,
          quality: false,
          sonarjs: false,
          gitleaks: false,
          ruff: true,
          pmd: false,
          staticcheck: false,
          govet: false,
        },
      },
    });
    off.scheduler.opened(doc(1));
    expect(off.at(0).engines).toEqual(new Set(['qualor', 'ruff']));
  });

  it('waits 500 ms after the last change and analyses only the last version', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    h.at(0).resolve(result([]));
    await flush();

    h.scheduler.changed(doc(2, 'v2\n'));
    vi.advanceTimersByTime(200);
    h.scheduler.changed(doc(3, 'v3\n'));
    vi.advanceTimersByTime(200);
    h.scheduler.changed(doc(4, 'v4\n'));
    vi.advanceTimersByTime(499);
    expect(h.calls).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(h.calls).toHaveLength(2);
    expect(h.at(1).doc).toEqual(doc(4, 'v4\n'));
    expect(h.at(1).engines).toEqual(TYPING);
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS * 4);
    expect(h.calls).toHaveLength(2);
  });

  it('aborts the running analysis of a document when it changes again, and drops its result', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const old = h.scheduler.resultFor(URI, 1, None);
    h.scheduler.changed(doc(2, 'v2\n'));
    expect(h.at(0).signal.aborted).toBe(true);
    await expect(old).rejects.toBeInstanceOf(ResponseError);
    // The aborted run still resolves: its result is neither stored nor served.
    h.at(0).resolve(result(local(located(TEXT, 'ruff', 'F821', 1))));
    await flush();
    expect(h.settled).toEqual([]);

    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    const pending = h.scheduler.resultFor(URI, 2, None);
    // An aborted run that rejects (as analyzeFile does) is no failure: nothing logged or settled.
    h.scheduler.changed(doc(3, 'v3\n'));
    expect(h.at(1).signal.aborted).toBe(true);
    h.at(1).reject(h.at(1).signal.reason);
    await expect(pending).rejects.toBeInstanceOf(ResponseError);
    await flush();
    expect(h.settled).toEqual([]);
    expect(h.lines).toEqual([]);

    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    const fresh = result([]);
    const latest = h.scheduler.resultFor(URI, 3, None);
    h.at(2).resolve(fresh);
    await expect(latest).resolves.toEqual(fresh);
    expect(h.settled).toEqual([{ uri: URI, version: 3, waited: true }]);
  });

  it('answers a request waiting for a superseded version with ServerCancelled and retriggerRequest', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const waiting = h.scheduler.resultFor(URI, 1, None);
    const ahead = h.scheduler.resultFor(URI, 2, None); // not seen yet: it waits
    h.scheduler.changed(doc(2));

    const error = await waiting.catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ResponseError);
    expect(error).toMatchObject({
      code: LSPErrorCodes.ServerCancelled,
      data: { retriggerRequest: true },
    });
    // A request for an older version than the latest is answered at once.
    await expect(h.scheduler.resultFor(URI, 1, None)).rejects.toMatchObject({
      code: LSPErrorCodes.ServerCancelled,
      data: { retriggerRequest: true },
    });

    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    const r = result([]);
    h.at(1).resolve(r);
    await expect(ahead).resolves.toEqual(r);
  });

  it('runs the qualor engine on open and save only when securityRulesWhileTyping is false, and keeps its findings while their hashes hold', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    expect(h.at(0).engines).toEqual(ALL);
    h.at(0).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
    await flush();

    // A change outside lines 1-5 keeps the qualor finding of line 3.
    const far = editLine(TEXT, 10, 'e();');
    h.scheduler.changed(doc(2, far));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(1).engines).toEqual(TYPING);
    h.at(1).resolve(result(local(located(far, 'ruff', 'F821', 10))));
    const kept = await h.scheduler.resultFor(URI, 2, None);
    expect(kept?.findings.map((f) => f.ruleKey)).toEqual(['ruff:F821', 'qualor:js.eval']);

    // An edit of its line drops it.
    h.scheduler.changed(doc(3, editLine(TEXT, 3, 'eval(y);')));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    h.at(2).resolve(result([]));
    expect((await h.scheduler.resultFor(URI, 3, None))?.findings).toEqual([]);

    // The carry-over starts from the qualor run, not from the last result: undoing the edit
    // brings the finding back, and with a line inserted above it moves down with its line.
    const moved = `new();\n${far}`;
    h.scheduler.changed(doc(4, moved));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    h.at(3).resolve(result([]));
    const back = await h.scheduler.resultFor(URI, 4, None);
    expect(back?.findings.map((f) => [f.ruleKey, f.finding.location?.startLine])).toEqual([
      ['qualor:js.eval', 4],
    ]);

    h.scheduler.saved(doc(4, moved));
    expect(h.at(4).engines).toEqual(ALL);
    h.at(4).resolve(result([]));
    await flush();

    // While typing, qualor runs only with securityRulesWhileTyping, and nothing is carried over.
    h.setSettings({ ...DEFAULT_SETTINGS, securityRulesWhileTyping: true });
    h.scheduler.changed(doc(5));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(5).engines).toEqual(TYPING_SECURITY);
    const own = result(local(located(TEXT, 'gitleaks', 'generic-api-key', 2)));
    h.at(5).resolve(own);
    await expect(h.scheduler.resultFor(URI, 5, None)).resolves.toEqual(own);
  });

  it('serves the carry-over alone, without a run, when no other engine is enabled', async () => {
    const h = harness({
      settings: {
        ...DEFAULT_SETTINGS,
        localAnalysis: {
          qualor: true,
          quality: false,
          sonarjs: false,
          gitleaks: false,
          ruff: false,
          pmd: false,
          staticcheck: false,
          govet: false,
        },
      },
    });
    h.scheduler.opened(doc(1));
    h.at(0).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
    await flush();

    h.scheduler.changed(doc(2, editLine(TEXT, 10, 'e();')));
    const pending = h.scheduler.resultFor(URI, 2, None);
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.calls).toHaveLength(1);
    const carried = await pending;
    expect(carried?.inScope).toBe(true);
    expect(carried?.findings.map((f) => f.ruleKey)).toEqual(['qualor:js.eval']);
    expect(h.settled).toEqual([
      { uri: URI, version: 1, waited: false },
      { uri: URI, version: 2, waited: true },
    ]);

    // Every engine off: no run and no result.
    const off = harness({
      settings: {
        ...DEFAULT_SETTINGS,
        localAnalysis: {
          qualor: false,
          quality: false,
          sonarjs: false,
          gitleaks: false,
          ruff: false,
          pmd: false,
          staticcheck: false,
          govet: false,
        },
      },
    });
    off.scheduler.opened(doc(1));
    expect(off.calls).toHaveLength(0);
    await expect(off.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
  });

  it('recomputes the fingerprints of the findings it keeps', async () => {
    const h = harness();
    h.scheduler.opened(doc(1, TWINS));
    const before = local(
      located(TWINS, 'qualor', 'js.eval', 3),
      located(TWINS, 'qualor', 'js.eval', 8),
    );
    h.at(0).resolve(result(before));
    await flush();

    // Line 1 is in the context of line 3 only: line 8's finding stays, now occurrence 0.
    const edited = editLine(TWINS, 1, 'z();');
    h.scheduler.changed(doc(2, edited));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    h.at(1).resolve(result(local(located(edited, 'gitleaks', 'generic-api-key', 1))));
    const r = await h.scheduler.resultFor(URI, 2, None);
    const findings = r?.findings ?? [];
    expect(findings.map((f) => [f.ruleKey, f.finding.location?.startLine])).toEqual([
      ['gitleaks:generic-api-key', 1],
      ['qualor:js.eval', 8],
    ]);
    expect(findings.map((f) => f.fingerprint)).toEqual(
      reportFingerprints(findings.map((f) => f.finding)),
    );
    expect(findings[1]?.fingerprint).not.toBe(before[1]?.fingerprint);
  });

  it('never runs more than two documents at once', async () => {
    const h = harness();
    const [a, b, c, d] = ['a', 'b', 'c', 'd'].map((n) => `file:///repo/${n}.js`) as [
      string,
      string,
      string,
      string,
    ];
    for (const uri of [a, b, c, d]) h.scheduler.opened(doc(1, TEXT, uri));
    expect(h.calls.map((x) => x.doc.uri)).toEqual([a, b]);

    // An aborted run keeps its slot until it settles; its document's next run queues behind c, d.
    h.scheduler.changed(doc(2, 'a2\n', a));
    expect(h.at(0).signal.aborted).toBe(true);
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.calls).toHaveLength(2);

    h.at(0).reject(h.at(0).signal.reason);
    await flush();
    expect(h.calls.map((x) => x.doc.uri)).toEqual([a, b, c]);
    h.at(1).resolve(result([]));
    await flush();
    expect(h.calls.map((x) => x.doc.uri)).toEqual([a, b, c, d]);
    h.at(2).resolve(result([]));
    await flush();
    expect(h.at(4).doc).toEqual(doc(2, 'a2\n', a));
    // a's open run was aborted before any qualor result: its change runs qualor (and PMD) too.
    expect(h.at(4).engines).toEqual(FIRST_CHANGE);
    expect(h.maxRunning()).toBe(MAX_CONCURRENT_DOCUMENTS);
  });

  it('replaces the snapshot of a document waiting for a slot when it changes', async () => {
    const h = harness();
    const [a, b, c] = ['a', 'b', 'c'].map((n) => `file:///repo/${n}.js`) as [
      string,
      string,
      string,
    ];
    for (const uri of [a, b, c]) h.scheduler.opened(doc(1, TEXT, uri));
    const old = h.scheduler.resultFor(c, 1, None);
    h.scheduler.changed(doc(2, 'c2\n', c));
    h.scheduler.changed(doc(3, 'c3\n', c));
    await expect(old).rejects.toMatchObject({ code: LSPErrorCodes.ServerCancelled });
    // No debounce: c keeps its place in the queue and its open analysis, of the newest text.
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS * 2);
    expect(h.calls).toHaveLength(2);
    h.at(0).resolve(result([]));
    await flush();
    expect(h.calls).toHaveLength(3);
    expect(h.at(2).doc).toEqual(doc(3, 'c3\n', c));
    expect(h.at(2).engines).toEqual(ALL);
  });

  it('closing a document aborts its run and forgets its result', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const waiting = h.scheduler.resultFor(URI, 1, None);
    const ahead = h.scheduler.resultFor(URI, 3, None);
    h.scheduler.closed(URI);
    expect(h.at(0).signal.aborted).toBe(true);
    await expect(waiting).resolves.toBeNull();
    await expect(ahead).resolves.toBeNull();
    h.at(0).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
    await flush();
    expect(h.settled).toEqual([]);
    await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
    expect(h.calls).toHaveLength(1);

    // A pending change is dropped with the document.
    h.scheduler.opened(doc(1));
    h.at(1).resolve(result([]));
    await flush();
    h.scheduler.changed(doc(2));
    expect(vi.getTimerCount()).toBe(1);
    h.scheduler.closed(URI);
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.calls).toHaveLength(2);
  });

  it('invalidate drops results so the next request analyses again', async () => {
    const h = harness();
    const other = 'file:///repo/src/other.js';
    h.scheduler.opened(doc(1));
    h.scheduler.opened(doc(1, TEXT, other));
    h.at(0).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
    h.at(1).resolve(result([]));
    await flush();

    h.scheduler.invalidate(URI);
    expect(h.calls).toHaveLength(2);
    await expect(h.scheduler.resultFor(other, 1, None)).resolves.toEqual(result([]));
    expect(h.calls).toHaveLength(2);
    const again = h.scheduler.resultFor(URI, 1, None);
    expect(h.calls).toHaveLength(3);
    expect(h.at(2).engines).toEqual(ALL);
    const fresh = result([]);
    h.at(2).resolve(fresh);
    await expect(again).resolves.toEqual(fresh);

    // Without a uri every document; a run in flight is aborted and, with a request waiting,
    // started again at once.
    h.scheduler.saved(doc(1, TEXT, other));
    const waiting = h.scheduler.resultFor(other, 1, None);
    h.scheduler.invalidate();
    expect(h.at(3).signal.aborted).toBe(true);
    expect(h.calls).toHaveLength(5);
    expect(h.at(4).doc.uri).toBe(other);
    expect(h.at(4).engines).toEqual(ALL);
    h.at(3).reject(h.at(3).signal.reason);
    h.at(4).resolve(fresh);
    await expect(waiting).resolves.toEqual(fresh);
    await flush();
    const first = h.scheduler.resultFor(URI, 1, None);
    expect(h.calls).toHaveLength(6);
    h.at(5).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
    await first;
    await flush();

    // The qualor findings go with the results: nothing is carried over, and the next change runs
    // qualor too; the change after it does not.
    h.scheduler.invalidate(URI);
    h.scheduler.changed(doc(2, editLine(TEXT, 10, 'e();')));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(6).engines).toEqual(FIRST_CHANGE);
    h.at(6).resolve(result([]));
    expect((await h.scheduler.resultFor(URI, 2, None))?.findings).toEqual([]);
    h.scheduler.changed(doc(3, editLine(TEXT, 9, 'e();')));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(7).engines).toEqual(TYPING);
  });

  it('a failed run resolves its waiting request with null and logs once', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const waiting = h.scheduler.resultFor(URI, 1, None);
    const error = new Error('opengrep exited with code 2');
    h.at(0).reject(error);
    await expect(waiting).resolves.toBeNull();
    expect(h.settled).toEqual([{ uri: URI, version: 1, waited: true }]);
    // The null is the version's result: a pull does not run it again.
    await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
    expect(h.calls).toHaveLength(1);

    h.scheduler.saved(doc(1));
    h.at(1).reject(new Error('opengrep exited with code 3'));
    await flush();
    const line = `warn: local analysis of ${URI} failed: opengrep exited with code 2\n`;
    expect(h.lines).toEqual([line]);

    // Logged again only after a successful run, and per document.
    h.scheduler.saved(doc(1));
    h.at(2).resolve(result([]));
    await flush();
    h.scheduler.saved(doc(1));
    h.at(3).reject(new Error('ruff crashed'));
    const other = 'file:///repo/src/other.js';
    h.scheduler.opened(doc(1, TEXT, other));
    h.at(4).reject(new Error('gitleaks crashed'));
    await flush();
    expect(h.lines).toEqual([
      line,
      `warn: local analysis of ${URI} failed: ruff crashed\n`,
      `warn: local analysis of ${other} failed: gitleaks crashed\n`,
    ]);
    expect(h.lines.join('')).not.toContain('    at ');
    expect(h.lines.join('')).not.toContain('eval(x)');

    // A run that throws instead of rejecting fails the same way.
    const throwing = harness({
      run: () => {
        throw new Error('no engines directory');
      },
    });
    throwing.scheduler.opened(doc(1));
    await expect(throwing.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
    expect(throwing.lines).toEqual([
      `warn: local analysis of ${URI} failed: no engines directory\n`,
    ]);
  });

  it('dispose aborts every run and waits for them to settle', async () => {
    const h = harness();
    const [a, b, c, d] = ['a', 'b', 'c', 'd'].map((n) => `file:///repo/${n}.js`) as [
      string,
      string,
      string,
      string,
    ];
    h.scheduler.opened(doc(1, TEXT, a));
    h.scheduler.opened(doc(1, TEXT, b));
    h.scheduler.opened(doc(1, TEXT, c));
    h.at(1).resolve(result([]));
    await flush();
    expect(h.calls.map((x) => x.doc.uri)).toEqual([a, b, c]);
    h.scheduler.changed(doc(2, TEXT, b));
    h.scheduler.opened(doc(1, TEXT, d)); // waits for a slot
    expect(vi.getTimerCount()).toBe(1);
    const waiting = h.scheduler.resultFor(a, 1, None);

    let done = false;
    const disposed = h.scheduler.dispose().then(() => {
      done = true;
    });
    expect(h.at(0).signal.aborted).toBe(true);
    expect(h.at(2).signal.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    await expect(waiting).resolves.toBeNull();
    await flush();
    expect(done).toBe(false);
    h.at(0).reject(h.at(0).signal.reason);
    await flush();
    expect(done).toBe(false);
    h.at(2).resolve(result([]));
    await disposed;
    expect(h.calls).toHaveLength(3);
    expect(h.settled).toEqual([{ uri: b, version: 1, waited: false }]);

    // Calls after dispose are ignored.
    h.scheduler.opened(doc(1, TEXT, 'file:///repo/e.js'));
    h.scheduler.changed(doc(3, TEXT, b));
    h.scheduler.saved(doc(1, TEXT, a));
    h.scheduler.invalidate();
    h.scheduler.closed(a);
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS * 2);
    expect(h.calls).toHaveLength(3);
    await expect(h.scheduler.resultFor(a, 1, None)).resolves.toBeNull();
    await h.scheduler.dispose();
    expect(h.lines).toEqual([]);
  });

  it('rejects a request whose token is cancelled with RequestCancelled', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const source = new CancellationTokenSource();
    const pending = h.scheduler.resultFor(URI, 1, source.token);
    source.cancel();
    await expect(pending).rejects.toMatchObject({ code: LSPErrorCodes.RequestCancelled });
    await expect(h.scheduler.resultFor(URI, 1, source.token)).rejects.toMatchObject({
      code: LSPErrorCodes.RequestCancelled,
    });
    // The run goes on; no request waits for its result any more.
    expect(h.at(0).signal.aborted).toBe(false);
    h.at(0).resolve(result([]));
    await flush();
    expect(h.settled).toEqual([{ uri: URI, version: 1, waited: false }]);
  });

  it('a pull after workspace/diagnostic/refresh for the same version does not analyze again', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const r = result(local(located(TEXT, 'qualor', 'js.eval', 3)));
    h.at(0).resolve(r);
    await flush();
    expect(h.settled).toEqual([{ uri: URI, version: 1, waited: false }]);
    await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toEqual(r);
    await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toEqual(r);
    expect(h.calls).toHaveLength(1);
    expect(h.settled).toHaveLength(1);
  });

  it("a pull during a save run returns that run's result with the qualor findings", async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    h.at(0).resolve(result([]));
    await flush();
    h.scheduler.changed(doc(2));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    const typed = result([]);
    h.at(1).resolve(typed);
    await expect(h.scheduler.resultFor(URI, 2, None)).resolves.toEqual(typed);

    h.scheduler.saved(doc(2));
    expect(h.at(2).engines).toEqual(ALL);
    const pending = h.scheduler.resultFor(URI, 2, None);
    const saved = result(local(located(TEXT, 'qualor', 'js.eval', 3)));
    h.at(2).resolve(saved);
    await expect(pending).resolves.toEqual(saved);
    expect(h.settled.slice(1)).toEqual([
      { uri: URI, version: 2, waited: true },
      { uri: URI, version: 2, waited: true },
    ]);
  });

  it('logs an onSettled that throws and keeps scheduling', async () => {
    const h = harness({
      onSettled: () => {
        throw new Error('refresh failed');
      },
    });
    const [a, b, c] = ['a', 'b', 'c'].map((n) => `file:///repo/${n}.js`) as [
      string,
      string,
      string,
    ];
    for (const uri of [a, b, c]) h.scheduler.opened(doc(1, TEXT, uri));
    const r = result([]);
    const pending = h.scheduler.resultFor(a, 1, None);
    h.at(0).resolve(r);
    await expect(pending).resolves.toEqual(r);
    await flush();
    expect(h.calls.map((x) => x.doc.uri)).toEqual([a, b, c]);
    expect(h.lines).toEqual([
      `error: handling the local analysis of ${a} failed: refresh failed\n`,
    ]);
  });

  it('serves null, without a run, for a document whose settings are unknown', async () => {
    const h = harness({ settings: null });
    h.scheduler.opened(doc(1));
    expect(h.calls).toHaveLength(0);
    await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
    await expect(h.scheduler.resultFor('file:///repo/unknown.js', 1, None)).resolves.toBeNull();
  });

  it('guards an onSettled that throws when a result settles without a run', async () => {
    const watch = watchProcess();
    try {
      // No settings: settled at once, inside opened().
      const none = harness({ settings: null, onSettled: refreshFails });
      expect(() => none.scheduler.opened(doc(1))).not.toThrow();
      await expect(none.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
      expect(none.lines).toEqual([handlingFailed(URI)]);

      // No engine enabled.
      const off = harness({ settings: ALL_OFF, onSettled: refreshFails });
      expect(() => off.scheduler.opened(doc(1))).not.toThrow();
      await expect(off.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();

      // From the debounce timer: the carry-over alone.
      const h = harness({ settings: ONLY_QUALOR, onSettled: refreshFails });
      h.scheduler.opened(doc(1));
      h.at(0).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
      await flush();
      const far = editLine(TEXT, 10, 'e();');
      h.scheduler.changed(doc(2, far));
      expect(() => vi.advanceTimersByTime(LSP_DEBOUNCE_MS)).not.toThrow();
      const carried = await h.scheduler.resultFor(URI, 2, None);
      expect(carried?.findings.map((f) => f.ruleKey)).toEqual(['qualor:js.eval']);
      // Scheduling goes on.
      h.scheduler.saved(doc(2, far));
      expect(h.calls).toHaveLength(2);
      await flush();
      expect(watch.errors).toEqual([]);
    } finally {
      watch.stop();
    }
  });

  it('guards an onSettled that throws when a queued document settles without a run', async () => {
    const watch = watchProcess();
    try {
      const [a, b, c, d] = ['a', 'b', 'c', 'd'].map((n) => `file:///repo/${n}.js`) as [
        string,
        string,
        string,
        string,
      ];
      const h = harness({
        settingsOf: (uri) => (uri === c ? null : DEFAULT_SETTINGS),
        onSettled: refreshFails,
      });
      for (const uri of [a, b, c]) h.scheduler.opened(doc(1, TEXT, uri));
      // c starts (and settles without a run) when a's slot frees.
      h.at(0).resolve(result([]));
      await flush();
      await expect(h.scheduler.resultFor(c, 1, None)).resolves.toBeNull();
      h.scheduler.opened(doc(1, TEXT, d));
      expect(h.calls.map((x) => x.doc.uri)).toEqual([a, b, d]);
      expect(h.lines).toEqual([handlingFailed(a), handlingFailed(c)]);
      expect(watch.errors).toEqual([]);
    } finally {
      watch.stop();
    }
  });

  it('treats a settingsOf that throws as no settings and logs it once per document', async () => {
    const watch = watchProcess();
    try {
      const [a, b] = ['a', 'b'].map((n) => `file:///repo/${n}.js`) as [string, string];
      const h = harness({
        settingsOf: (uri) => {
          if (uri === URI) throw new Error('no folder for the document');
          return DEFAULT_SETTINGS;
        },
      });
      h.scheduler.opened(doc(1, TEXT, a));
      h.scheduler.opened(doc(1, TEXT, b));
      expect(() => h.scheduler.opened(doc(1))).not.toThrow(); // queued
      h.at(0).resolve(result([]));
      await flush();
      await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
      expect(() => h.scheduler.saved(doc(1))).not.toThrow();
      await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toBeNull();
      expect(h.lines).toEqual([
        `error: reading the settings for ${URI} failed: no folder for the document\n`,
      ]);
      h.scheduler.saved(doc(1, TEXT, a));
      expect(h.calls).toHaveLength(3);
      await flush();
      expect(watch.errors).toEqual([]);
    } finally {
      watch.stop();
    }
  });

  it('a change runs quality without the security rules when securityRulesWhileTyping is off, and carries only the security findings over', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const security = located(TEXT, 'qualor', 'js.eval', 3);
    const quality = {
      ...located(TEXT, 'qualor', 'js.empty-block', 5),
      message: 'a quality finding',
    };
    const findings = [
      ...local(security),
      ...local(quality).map((f) => ({
        ...f,
        source: 'quality' as const,
        quality: 'maintainability' as const,
      })),
    ];
    h.at(0).resolve(result(findings));
    await flush();
    h.scheduler.changed(doc(2, editLine(TEXT, 10, 'e();')));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(1).engines).toEqual(TYPING);
    expect(h.at(1).engines.has('quality')).toBe(true);
    expect(h.at(1).engines.has('qualor')).toBe(false);
    // The run's own quality finding stays; the security one is carried over, the old quality one is not.
    const own = local(located(TEXT, 'qualor', 'js.empty-block', 5)).map((f) => ({
      ...f,
      source: 'quality' as const,
    }));
    h.at(1).resolve(result(own));
    const r = await h.scheduler.resultFor(URI, 2, None);
    expect(r?.findings.map((f) => f.ruleKey)).toEqual(['qualor:js.empty-block', 'qualor:js.eval']);
  });

  it('a change runs sonarjs, and so does every other trigger', () => {
    for (const trigger of ['open', 'change', 'save'] as const) {
      expect(enginesFor(trigger, DEFAULT_SETTINGS).has('sonarjs'), trigger).toBe(true);
    }
    const off = {
      ...DEFAULT_SETTINGS,
      localAnalysis: { ...DEFAULT_SETTINGS.localAnalysis, sonarjs: false },
    };
    expect(enginesFor('change', off).has('sonarjs')).toBe(false);
  });

  it('includes the qualor engine in a change while the document has no qualor findings yet', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    // Typing before the open run finishes: the change runs qualor too.
    h.scheduler.changed(doc(2));
    expect(h.at(0).signal.aborted).toBe(true);
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(1).engines).toEqual(FIRST_CHANGE);
    h.at(1).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
    await flush();
    // Once there are qualor findings, a change carries them over instead.
    const far = editLine(TEXT, 10, 'e();');
    h.scheduler.changed(doc(3, far));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(2).engines).toEqual(TYPING);
    h.at(2).resolve(result([]));
    const r = await h.scheduler.resultFor(URI, 3, None);
    expect(r?.findings.map((f) => f.ruleKey)).toEqual(['qualor:js.eval']);

    // Without the qualor engine enabled, a change never runs it (PMD, with no result yet, it does).
    const off = harness({
      settings: {
        ...DEFAULT_SETTINGS,
        localAnalysis: {
          qualor: false,
          quality: true,
          sonarjs: true,
          gitleaks: true,
          ruff: true,
          pmd: true,
          staticcheck: true,
          govet: true,
        },
      },
    });
    off.scheduler.opened(doc(1));
    off.scheduler.changed(doc(2));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(off.at(1).engines).toEqual(new Set([...TYPING, 'pmd']));
  });

  it('answers every request waiting for a version with one result', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const first = h.scheduler.resultFor(URI, 1, None);
    const second = h.scheduler.resultFor(URI, 1, None);
    const r = result([]);
    h.at(0).resolve(r);
    await expect(first).resolves.toEqual(r);
    await expect(second).resolves.toEqual(r);
    expect(h.settled).toEqual([{ uri: URI, version: 1, waited: true }]);
  });

  it('frees the slot of a run that throws for a queued document', async () => {
    const [a, b, c] = ['a', 'b', 'c'].map((n) => `file:///repo/${n}.js`) as [
      string,
      string,
      string,
    ];
    const h = harness({ throwFor: a });
    for (const uri of [a, b, c]) h.scheduler.opened(doc(1, TEXT, uri));
    expect(h.calls.map((x) => x.doc.uri)).toEqual([b]);
    await flush();
    expect(h.calls.map((x) => x.doc.uri)).toEqual([b, c]);
    await expect(h.scheduler.resultFor(a, 1, None)).resolves.toBeNull();
    expect(h.lines).toEqual([`warn: local analysis of ${a} failed: no engines directory\n`]);
  });

  it('answers a request that waited during a change run with the save run of that version', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    h.at(0).resolve(result([]));
    await flush();
    h.scheduler.changed(doc(2));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    const pending = h.scheduler.resultFor(URI, 2, None);
    h.scheduler.saved(doc(2));
    expect(h.at(1).signal.aborted).toBe(true);
    expect(h.at(2).engines).toEqual(ALL);
    h.at(1).resolve(result(local(located(TEXT, 'ruff', 'F821', 1))));
    const saved = result(local(located(TEXT, 'qualor', 'js.eval', 3)));
    h.at(2).resolve(saved);
    await expect(pending).resolves.toEqual(saved);
    expect(h.settled.slice(1)).toEqual([{ uri: URI, version: 2, waited: true }]);
  });

  it('starts over when a document already open is opened again', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    const waiting = h.scheduler.resultFor(URI, 1, None);
    h.scheduler.opened(doc(1, 'reopened();\n'));
    expect(h.at(0).signal.aborted).toBe(true);
    await expect(waiting).resolves.toBeNull();
    expect(h.at(1).doc).toEqual(doc(1, 'reopened();\n'));
    expect(h.at(1).engines).toEqual(ALL);
    const r = result([]);
    h.at(0).resolve(result(local(located(TEXT, 'qualor', 'js.eval', 3))));
    h.at(1).resolve(r);
    await flush();
    await expect(h.scheduler.resultFor(URI, 1, None)).resolves.toEqual(r);
    expect(h.settled).toEqual([{ uri: URI, version: 1, waited: false }]);
  });

  it('never runs the open-and-save engines on a change', async () => {
    const h = harness({ settings: { ...DEFAULT_SETTINGS, securityRulesWhileTyping: false } });
    h.scheduler.opened(doc(1));
    expect(h.at(0).engines).toEqual(ALL);
    h.at(0).resolve(result([]));
    await flush();
    h.scheduler.changed(doc(2, 'v2\n'));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(1).engines).toEqual(new Set(['quality', 'sonarjs', 'gitleaks', 'ruff']));
    h.at(1).resolve(result([]));
    await flush();
    h.scheduler.saved(doc(2, 'v2\n'));
    expect(h.at(2).engines).toEqual(ALL);
  });

  it("carries each open-and-save engine's findings while typing", async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    h.at(0).resolve(
      result(
        local(located(TEXT, 'pmd', 'UnusedLocalVariable', 3), located(TEXT, 'govet', 'printf', 8)),
      ),
    );
    await flush();

    // A line inserted above both: each moves down one line, re-fingerprinted.
    const inserted = `new();\n${TEXT}`;
    h.scheduler.changed(doc(2, inserted));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(1).engines).toEqual(TYPING);
    h.at(1).resolve(result(local(located(inserted, 'ruff', 'F821', 1))));
    const moved = (await h.scheduler.resultFor(URI, 2, None))?.findings ?? [];
    expect(moved.map((f) => [f.ruleKey, f.finding.location?.startLine])).toEqual([
      ['ruff:F821', 1],
      ['pmd:UnusedLocalVariable', 4],
      ['govet:printf', 9],
    ]);
    expect(moved.map((f) => f.fingerprint)).toEqual(
      reportFingerprints(moved.map((f) => f.finding)),
    );

    // Deleting the PMD finding's line drops only that one.
    const deleted = inserted.replace('eval(x);\n', '');
    h.scheduler.changed(doc(3, deleted));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    h.at(2).resolve(result([]));
    const kept = (await h.scheduler.resultFor(URI, 3, None))?.findings ?? [];
    expect(kept.map((f) => [f.ruleKey, f.finding.location?.startLine])).toEqual([
      ['govet:printf', 8],
    ]);
  });

  it('runs PMD on a change only until it has a result', async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    // Typing before the open run finishes: the change runs PMD and qualor, never the Go engines.
    h.scheduler.changed(doc(2));
    expect(h.at(0).signal.aborted).toBe(true);
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(1).engines).toEqual(new Set([...TYPING, 'qualor', 'pmd']));
    expect(h.at(1).engines.has('staticcheck')).toBe(false);
    expect(h.at(1).engines.has('govet')).toBe(false);
    h.at(1).resolve(result(local(located(TEXT, 'pmd', 'UnusedLocalVariable', 3))));
    await flush();

    // With a PMD result, a change carries its findings over instead.
    h.scheduler.changed(doc(3, editLine(TEXT, 10, 'e();')));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(2).engines).toEqual(TYPING);
    h.at(2).resolve(result([]));
    const r = await h.scheduler.resultFor(URI, 3, None);
    expect(r?.findings.map((f) => f.ruleKey)).toEqual(['pmd:UnusedLocalVariable']);

    // A PMD that could not run has a result too: the next change does not run it again.
    const failing = harness();
    failing.scheduler.opened(doc(1));
    failing.scheduler.changed(doc(2));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    failing.at(1).resolve({ ...result([]), skipped: [{ engine: 'pmd', reason: 'no Java' }] });
    await flush();
    failing.scheduler.changed(doc(3));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(failing.at(2).engines).toEqual(TYPING);
  });

  it('shows no finding for a buffer over 1 MiB, carried ones included', async () => {
    const tooLarge = (engines: ReadonlySet<LocalEngine>): AnalyzeFileResult => ({
      ...result([]),
      skipped: [...engines].map((engine) => ({ engine, reason: TOO_LARGE })),
    });
    const h = harness();
    h.scheduler.opened(doc(1));
    h.at(0).resolve(
      result(
        local(
          located(TEXT, 'pmd', 'UnusedLocalVariable', 3),
          located(TEXT, 'govet', 'printf', 8),
          located(TEXT, 'quality', 'q1', 1),
        ),
      ),
    );
    await flush();

    // Typing makes the buffer too large: what the open run found is not carried into it.
    h.scheduler.changed(doc(2));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    expect(h.at(1).engines).toEqual(TYPING);
    h.at(1).resolve(tooLarge(h.at(1).engines));
    expect((await h.scheduler.resultFor(URI, 2, None))?.findings).toEqual([]);

    // Saved that large, every engine answers so: their findings are gone, for the changes after it too.
    h.scheduler.saved(doc(3));
    expect(h.at(2).engines).toEqual(ALL);
    h.at(2).resolve(tooLarge(h.at(2).engines));
    expect((await h.scheduler.resultFor(URI, 3, None))?.findings).toEqual([]);
    h.scheduler.changed(doc(4));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    h.at(3).resolve(result([]));
    expect((await h.scheduler.resultFor(URI, 4, None))?.findings).toEqual([]);
  });

  it("keeps an engine's findings across a run that skipped it", async () => {
    const h = harness();
    h.scheduler.opened(doc(1));
    h.at(0).resolve(result(local(located(TEXT, 'govet', 'printf', 8))));
    await flush();

    // A run that skipped govet still serves its finding, moved with its line.
    const moved = `new();\n${TEXT}`;
    const unsaved: AnalyzeFileResult = {
      ...result([]),
      skipped: [{ engine: 'govet', reason: GO_UNSAVED }],
    };
    h.scheduler.saved(doc(2, moved));
    expect(h.at(1).engines.has('govet')).toBe(true);
    h.at(1).resolve(unsaved);
    const kept = await h.scheduler.resultFor(URI, 2, None);
    expect(kept?.findings.map((f) => [f.ruleKey, f.finding.location?.startLine])).toEqual([
      ['govet:printf', 9],
    ]);
    expect(kept?.skipped).toEqual(unsaved.skipped);

    // A later save where govet ran with no findings clears it, for the changes after it too.
    h.scheduler.saved(doc(3, moved));
    h.at(2).resolve({ ...result([]), timingsMs: { govet: 12 } });
    expect((await h.scheduler.resultFor(URI, 3, None))?.findings).toEqual([]);
    h.scheduler.changed(doc(4, `${moved}j();\n`));
    vi.advanceTimersByTime(LSP_DEBOUNCE_MS);
    h.at(3).resolve(result([]));
    expect((await h.scheduler.resultFor(URI, 4, None))?.findings).toEqual([]);

    // invalidate() drops the carried findings with the results: a run that skips govet then has
    // none to keep.
    const again = harness();
    again.scheduler.opened(doc(1));
    again.at(0).resolve(result(local(located(TEXT, 'govet', 'printf', 8))));
    await flush();
    again.scheduler.invalidate(URI);
    const pending = again.scheduler.resultFor(URI, 1, None);
    again.at(1).resolve(unsaved);
    expect((await pending)?.findings).toEqual([]);
  });
});
