import {
  cutAtGrapheme,
  LONE_SURROGATE_SOURCE,
  REDACT_MAX_CHARS,
  REDACTED,
  redactText,
  snapshotPathProblem,
  type OmissionReason,
} from '@qualor/shared';
import { z } from 'zod';
import type { LlmToolCall, LlmToolSpec } from '../llm/providers/types';
import { excludedPathMatcher } from '../llm/settings';
import { MaskedFiles, type MaskedFile, type MaskedText } from './masked-files';
import type { Masker } from './masker';
import { compilePathGlob, MAX_GLOB_WILDCARDS, type PathGlob } from './path-glob';
import type { SnapshotReader } from './snapshot-reader';

/*
 * The three read-only tools the model reviews with, over the repository snapshot: `read_file`,
 * `grep` and `list_files`. What a model sends is untrusted: its arguments are checked against a
 * schema, its paths against the snapshot's path rule (so `..`, a leading `/`, a backslash or a NUL
 * is refused before anything is read), its search text is only ever compared as text, and its glob
 * is matched in JavaScript. What the tools answer passes the server's secret redaction (llm.md
 * §5.2) before it leaves, and never shows a path the administrator excluded (llm.md §3.2).
 *
 * The lines of a file are masked as part of the whole file, never a slice at a time (masked-files.ts),
 * in a worker thread and within a time for each file (masker.ts), and `grep` finds a needle in the
 * masked lines only: the text it matches is the text the model could read, so the number of hits
 * cannot tell it what a mask hides.
 */

export const TOOL_LIMITS = {
  /** Lines of a file one `read_file` returns. */
  readLines: 400,
  /** Characters of a file (line ends counted) one `read_file` returns. */
  readChars: 40_000,
  /** Matching lines one `grep` returns. */
  grepHits: 50,
  /** Characters of a matching line `grep` shows. */
  grepLineChars: 200,
  grepNeedleMin: 2,
  grepNeedleMax: 200,
  /** Entries one `list_files` returns. */
  listEntries: 500,
  /** Tool calls, and of them searches, one review may make. */
  callsPerReview: 120,
  grepsPerReview: 40,
  /**
   * The tool calls and searches a verification (the second check) always starts with, though the
   * reviewers used up the review's shared budget: a review makes at most
   * `callsPerReview + 5 * verifyCallsFloor` calls.
   */
  verifyCallsFloor: 8,
  verifyGrepsFloor: 3,
  /**
   * Bytes of file text one review may have masked, all its files together: a file masked again
   * (the masked files kept are bounded, masked-files.ts) is counted again.
   */
  maskedBytesPerReview: 256 * 1024 * 1024,
} as const;

/** The longest `path_glob`, as long as an `excludePaths` glob may be. */
const GLOB_MAX_CHARS = 200;
/**
 * The most hits, and entries, asked of the reader to make up a full answer when excluded paths
 * took a share of what it returned. Past it the answer says there is more.
 */
const MAX_FETCHED_HITS = 2_000;
const MAX_FETCHED_ENTRIES = 10_000;

export const REVIEW_TOOLS: readonly LlmToolSpec[] = [
  {
    name: 'read_file',
    description:
      "Read a file of the repository as the merge request's head commit has it, with numbered lines. " +
      `One call returns at most ${TOOL_LIMITS.readLines} lines or ${TOOL_LIMITS.readChars} characters: ` +
      'ask for the rest with from and to. A file the review cannot show (binary, too large, ' +
      'excluded) is answered with the reason.',
    parameters: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description:
            'The file, relative to the repository root, with / separators, such as src/app/main.ts.',
        },
        from: { type: 'integer', minimum: 1, description: 'The first line to read (1-based).' },
        to: { type: 'integer', minimum: 1, description: 'The last line to read, inclusive.' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'grep',
    description:
      'Search the repository for a fixed piece of text: not a regular expression, case-sensitive, ' +
      `${TOOL_LIMITS.grepNeedleMin} to ${TOOL_LIMITS.grepNeedleMax} characters, within one line. ` +
      `Returns the matching lines as path:line: text, at most ${TOOL_LIMITS.grepHits}, in path order. ` +
      'Use path_glob to search only some paths.',
    parameters: {
      type: 'object',
      properties: {
        pattern: {
          type: 'string',
          minLength: TOOL_LIMITS.grepNeedleMin,
          maxLength: TOOL_LIMITS.grepNeedleMax,
          description:
            'The text to find, taken literally: characters such as . * ( ) | \\ have no special meaning.',
        },
        path_glob: {
          type: 'string',
          maxLength: GLOB_MAX_CHARS,
          description:
            'Search only the paths that match: * matches within one path segment, ** across ' +
            'segments, ? one character; for example src/**/*.ts. At most ' +
            `${MAX_GLOB_WILDCARDS} wildcards; braces and character classes are not supported. ` +
            'Default: every file.',
        },
      },
      required: ['pattern'],
      additionalProperties: false,
    },
  },
  {
    name: 'list_files',
    description:
      'List what is directly in a directory of the repository: file names, and directory names ' +
      `ending in /, sorted, at most ${TOOL_LIMITS.listEntries} entries. Leave dir out for the repository root.`,
    parameters: {
      type: 'object',
      properties: {
        dir: {
          type: 'string',
          description:
            'The directory, relative to the repository root, without a trailing /, such as src/app. Leave out for the root.',
        },
      },
      additionalProperties: false,
    },
  },
];

/**
 * What a review may still ask, and the paths it may not see. `budget` is counted down by every
 * call: the caller starts it at `callsPerReview`, `grepsPerReview` and `maskedBytesPerReview` and
 * shares it between all the conversations of one review.
 */
export interface ToolPolicy {
  /** The administrator's `excludePaths` globs (llm.md §3.2). */
  excludePaths: readonly string[];
  budget: {
    /** Tool calls left. */
    calls: number;
    /** Searches left. */
    greps: number;
    /** Bytes of file text left to mask (see `MaskBudget`). */
    maskedBytes: number;
  };
  /**
   * The masked files of the review (see `MaskedFiles`): made by the first call, for the reader it
   * is given, and kept in the policy, so that a file is masked once for all the calls that share it.
   */
  masked?: MaskedFiles;
  /**
   * The masker of the review (see `Masker`), which the files are masked with and which the review's
   * caller closes. Without one each set of masked files makes its own, which stops when idle.
   */
  masker?: Masker;
}

/** Lines `from` to `to` (1-based, inclusive) of the file `path`, as an answer shows them. */
export interface ShownLines {
  path: string;
  from: number;
  to: number;
}

interface ToolAnswer {
  /** What the model is told. */
  text: string;
  /** Secrets masked in it. */
  redactions: number;
  /**
   * The files whose replacements `redactions` holds (`MaskedFiles` hands them out once): given
   * back when the answer is never sent (`MaskedFiles.giveBack`).
   */
  masked?: readonly string[];
  /**
   * The lines of files the answer shows, when it shows any: what the call really read, which its
   * text says nothing certain of. A `read_file` shows the lines its answer numbers, a range of its
   * own (the caps of a call cut what was asked for, and a range past the end of the file ends
   * where the file does); a `grep` shows each matching line it lists, one range for each. A line
   * that was masked is a line. A refusal, a path that is not there, an empty file or a range past
   * its end, a search with no match, and a listing show none, and leave it out.
   */
  read?: readonly ShownLines[];
}

const INVALID_PATH = 'invalid path';
const BUDGET_USED_UP = 'tool budget used up; answer now with what you have';
const NO_SUCH_FILE = "no such file in this merge request's snapshot";
const NO_SUCH_DIRECTORY = "no such directory in this merge request's snapshot";
const EXCLUDED = 'not available: excluded by the administrator';
const NOT_MASKED_IN_TIME = 'not available: it could not be masked in time';
const NO_MATCHES = 'no matches';
/** The first line of a search that finds the review's time for masking already spent. */
const MASKING_SPENT =
  "note: the review's masking budget is used up; only files masked already can match";
const MORE_MATCHES = '… more matches; narrow path_glob';
const MORE_ENTRIES = '… more entries; list a subdirectory to see them';

const OMISSIONS_IN_WORDS: Record<OmissionReason, string> = {
  binary: 'binary file',
  too_large: 'file too large',
  excluded: "excluded from the snapshot by the project's source excludes",
  credentials: 'credentials file, never sent',
  symlink: 'symbolic link',
  submodule: 'submodule',
  limit: 'left out to keep the snapshot within its size limits',
  not_utf8: 'not valid UTF-8 text',
};

// ─── Redaction ───────────────────────────────────────────────────────────────

/** An answer in the tool's own words, with nothing of the snapshot in it: no redaction. */
const fixed = (text: string): ToolAnswer => ({ text, redactions: 0 });

/**
 * The redaction of llm.md §5.2 for the names and paths of an answer, which belong to no file's
 * text: it masks a text of 64 KiB or more as a whole, so a longer answer goes through in pieces of
 * whole lines, each under that bound. A single line too long to scan is masked itself. The lines
 * stay as many as they were.
 */
function redactInPieces(text: string): { text: string; count: number } {
  if (text.length < REDACT_MAX_CHARS) return redactText(text);
  const lines: string[] = [];
  let count = 0;
  let piece: string[] = [];
  let size = 0;
  const flush = () => {
    if (piece.length === 0) return;
    const redacted = redactText(piece.join('\n'));
    lines.push(...redacted.text.split('\n'));
    count += redacted.count;
    piece = [];
    size = 0;
  };
  for (const line of text.split('\n')) {
    // The redaction counts a line and its line end against its bound.
    if (line.length + 1 > REDACT_MAX_CHARS) {
      flush();
      lines.push(REDACTED);
      count += 1;
      continue;
    }
    if (size + line.length + 1 > REDACT_MAX_CHARS) flush();
    piece.push(line);
    size += line.length + 1;
  }
  flush();
  return { text: lines.join('\n'), count };
}

/**
 * The answer with its names and paths redacted. `counted` are the replacements made when the files
 * it shows lines of were masked (see `MaskedFiles`), reported with the call that masked them.
 */
function redactedAnswer(text: string, counted = 0): ToolAnswer {
  const result = redactInPieces(text);
  return { text: result.text, redactions: counted + result.count };
}

// ─── Arguments ───────────────────────────────────────────────────────────────

const LONE_SURROGATE = new RegExp(LONE_SURROGATE_SOURCE);

/** Text of 2 to 200 characters (code points) on one line, that PostgreSQL can compare. */
function isSearchText(text: string): boolean {
  if (text.length > 2 * TOOL_LIMITS.grepNeedleMax) return false;
  const characters = Array.from(text).length;
  if (characters < TOOL_LIMITS.grepNeedleMin || characters > TOOL_LIMITS.grepNeedleMax) {
    return false;
  }
  return !/[\n\r]/.test(text) && !text.includes('\u0000') && !LONE_SURROGATE.test(text);
}

const lineNumber = z.number().int().min(1).nullish();

const readFileArguments = z
  .strictObject({ path: z.string(), from: lineNumber, to: lineNumber })
  .refine(({ from, to }) => typeof from !== 'number' || typeof to !== 'number' || to >= from, {
    path: ['to'],
    message: 'to is before from',
  });
const grepArguments = z.strictObject({
  pattern: z.string().refine(isSearchText, 'not 2 to 200 characters within one line'),
  path_glob: z
    .string()
    .max(GLOB_MAX_CHARS)
    .refine((glob) => compilePathGlob(glob).wildcards <= MAX_GLOB_WILDCARDS, 'too many wildcards')
    .nullish(),
});
const listFilesArguments = z.strictObject({ dir: z.string().nullish() });

const ARGUMENT_HINTS: Record<string, string> = {
  path: 'a file path, as a string',
  from: 'a line number, a whole number from 1',
  to: 'a line number, a whole number from 1, not before from',
  pattern: `text of ${TOOL_LIMITS.grepNeedleMin} to ${TOOL_LIMITS.grepNeedleMax} characters within one line`,
  path_glob: `a glob of at most ${GLOB_MAX_CHARS} characters and ${MAX_GLOB_WILDCARDS} wildcards`,
  dir: 'a directory path, as a string',
};

/** The arguments an issue names, each with what it should be. */
function namedArguments(issue: z.core.$ZodIssue): { name: string; hint: string | undefined }[] {
  if (issue.code === 'unrecognized_keys') {
    return issue.keys.map((key) => ({
      name: key.slice(0, 40).replace(/[^\w-]/g, '?'),
      hint: 'not an argument of this tool',
    }));
  }
  const name = issue.path[0];
  const text = typeof name === 'string' ? name : '';
  return [{ name: text, hint: ARGUMENT_HINTS[text] }];
}

/** `invalid arguments: <which>`: the names of the arguments that do not match, never their values. */
function invalidArguments(error: z.ZodError): ToolAnswer {
  const named = error.issues.flatMap(namedArguments);
  const [only] = named;
  if (named.length === 1 && only !== undefined) {
    if (only.name === '') return fixed('invalid arguments: expected an object');
    const hint = only.hint === undefined ? '' : ` (${only.hint})`;
    return fixed(`invalid arguments: ${only.name}${hint}`);
  }
  const names = [...new Set(named.map((n) => n.name || 'expected an object'))];
  return fixed(`invalid arguments: ${names.join(', ')}`);
}

// ─── The tools ───────────────────────────────────────────────────────────────

/**
 * The first `want` results of `keep`, over the items of a reader that returns at most `limit` of
 * them, in the same order each time it is asked. The reader does not know which hits are masked
 * away (nor, for a listing, which entries the administrator excluded), and `keep` answers null for
 * those. When items were dropped and the reader had more, it is asked again for more, up to
 * `maxFetch`, instead of letting the dropped items use up the cap; `keep` is called once for each
 * item, in order, and the items after the `want`th result are not looked at.
 *
 * `over` says that there are more than `want` results. `cut` says that the search stopped with
 * items the reader had left unlooked at (it came to `maxFetch`, or the reader could not give more
 * than it did): whether any of them would have been a result is not known. A search over text
 * must not tell, as the items it dropped are lines of text the model may not see.
 */
async function takeKept<T, U>(
  want: number,
  maxFetch: number,
  load: (limit: number) => Promise<{ items: T[]; truncated: boolean }>,
  keep: (item: T) => U | null | Promise<U | null>,
): Promise<{ items: U[]; over: boolean; cut: boolean }> {
  const items: U[] = [];
  /** The items of the reader looked at so far. */
  let seen = 0;
  let limit = want + 1;
  for (;;) {
    const page = await load(limit);
    const looked = await keepFrom(page.items, seen, keep, items, want);
    seen = looked.seen;
    if (looked.over) return { items: items.slice(0, want), over: true, cut: false };
    if (!page.truncated) return { items, over: false, cut: false };
    // Fewer items than asked for, and more to come: the reader cannot find more (a search it ended
    // early), and asking for more would give the same answer.
    if (page.items.length < limit) return { items, over: false, cut: true };
    if (limit >= maxFetch) return { items, over: false, cut: true };
    limit = Math.min(limit * 4, maxFetch);
  }
}

/**
 * Looks at the items of a page from `from` on, in order, and adds what `keep` makes of them to
 * `items`: where it got to, and whether there are now more than `want` results (it stops there).
 */
async function keepFrom<T, U>(
  page: readonly T[],
  from: number,
  keep: (item: T) => U | null | Promise<U | null>,
  items: U[],
  want: number,
): Promise<{ seen: number; over: boolean }> {
  let seen = from;
  for (; seen < page.length; seen += 1) {
    const item = page[seen];
    if (item === undefined) break;
    const kept = await keep(item);
    if (kept !== null) items.push(kept);
    if (items.length > want) return { seen, over: true };
  }
  return { seen, over: false };
}

const withoutCr = (line: string): string => (line.endsWith('\r') ? line.slice(0, -1) : line);

/**
 * A line of a file as `read_file` shows it: without its carriage return, and cut to `max`
 * characters. Only the first line of an answer can be cut: the others were chosen to fit.
 */
function shownLine(line: string, max: number): string {
  const text = withoutCr(line);
  return text.length > max ? cutAtGrapheme(text, max) : text;
}

/**
 * Lines `from` to `to` (1-based, inclusive) of a masked file, numbered, within the caps of one
 * call, and which lines of the file that shows: `from` to the last one the caps left (null for an
 * empty file or a range past its end, which are answered in words). The lines are the file's,
 * masked as a whole: nothing is masked here. The character cap counts everything shown of a line:
 * the number and the `│ ` before it, and its line end.
 */
function numberedLines(
  file: MaskedText,
  from: number,
  to: number | null,
): { text: string; shown: { from: number; to: number } | null } {
  const total = file.lineCount;
  if (total === 0) return { text: 'the file is empty', shown: null };
  if (from > total) {
    return { text: `the file has ${total} lines; from is past its end`, shown: null };
  }
  const asked = Math.min(to ?? total, total);
  let last = Math.min(asked, from + TOOL_LIMITS.readLines - 1);
  // The widest the numbers of this answer can be: they are as wide as the last, which is not
  // wider.
  const prefix = String(last).length + 2;
  let chars = 0;
  for (let n = from; n <= last; n += 1) {
    const size = prefix + Math.min(file.lineLength(n - 1), TOOL_LIMITS.readChars) + 1;
    // At least the first line is shown (cut, if it is over the cap by itself).
    if (n > from && chars + size > TOOL_LIMITS.readChars) {
      last = n - 1;
      break;
    }
    chars += size;
  }
  const width = String(last).length;
  const room = TOOL_LIMITS.readChars - width - 2;
  const numbered: string[] = [];
  for (let n = from; n <= last; n += 1) {
    numbered.push(`${String(n).padStart(width)}│ ${shownLine(file.line(n - 1), room)}`);
  }
  if (last < asked) {
    numbered.push(`… lines ${from}–${last} of ${total}; ask for more with from/to`);
  }
  return { text: numbered.join('\n'), shown: { from, to: last } };
}

async function readFile(
  masked: MaskedFiles,
  budget: ToolPolicy['budget'],
  rawArguments: unknown,
  excluded: (path: string) => boolean,
): Promise<ToolAnswer> {
  const parsed = readFileArguments.safeParse(rawArguments ?? {});
  if (!parsed.success) return invalidArguments(parsed.error);
  const { path, from, to } = parsed.data;
  if (snapshotPathProblem(path) !== null) return fixed(INVALID_PATH);
  // Whether or not the snapshot holds the path: the answer says nothing about it.
  if (excluded(path)) return fixed(EXCLUDED);
  const file = await masked.file(path, budget);
  switch (file.kind) {
    case 'absent':
      return fixed(NO_SUCH_FILE);
    case 'omitted':
      return fixed(`not available: ${OMISSIONS_IN_WORDS[file.reason]}`);
    case 'budget':
      return fixed(BUDGET_USED_UP);
    case 'timeout':
      return fixed(NOT_MASKED_IN_TIME);
    case 'text': {
      const lines = numberedLines(file.text, from ?? 1, to ?? null);
      // Whatever the answer, the call that masked the file reports what was masked in it.
      return {
        text: lines.text,
        redactions: file.redactions,
        ...(file.redactions > 0 ? { masked: [path] } : {}),
        ...(lines.shown === null ? {} : { read: [{ path, ...lines.shown }] }),
      };
    }
  }
}

/**
 * Whether the exclusions cover everything under the directory `dir`, as far as they can be asked:
 * the directory, a file in it and a file deeper in it are all excluded. `secrets/**` covers
 * `secrets`; the name `secrets`, which is the one path, and `secrets/*`, which is what is directly
 * in it, do not. The exclusions are globs for files, and a directory is hidden only when no file
 * under it can be seen.
 */
function directoryExcluded(dir: string, excluded: (path: string) => boolean): boolean {
  return excluded(dir) && excluded(`${dir}/x`) && excluded(`${dir}/x/y`);
}

/**
 * Whether every path a glob matches is excluded, as far as the exclusions can tell: it names one
 * path and that is excluded, or the directory its literal prefix ends in (`secrets` in
 * `secrets/*.key`) is covered by them. A glob that starts with a wildcard, or in the root, is not:
 * the reader leaves the excluded paths out of what it searches.
 */
function namesOnlyExcluded(
  compiled: PathGlob,
  glob: string,
  excluded: (path: string) => boolean,
): boolean {
  if (compiled.wildcards === 0) return excluded(glob);
  const slash = compiled.prefix.lastIndexOf('/');
  return slash > 0 && directoryExcluded(compiled.prefix.slice(0, slash), excluded);
}

/**
 * The reader finds the lines that hold the needle in the text as the snapshot stores it. That text
 * only narrows the search: a hit is a line whose masked text holds the needle, and what is shown
 * of it is that masked line. So a needle that lies inside what a mask hides finds nothing, and
 * the hits cannot be counted to tell what the mask hides.
 */
async function grep(
  reader: SnapshotReader,
  masked: MaskedFiles,
  rawArguments: unknown,
  excluded: (path: string) => boolean,
  budget: ToolPolicy['budget'],
): Promise<ToolAnswer> {
  const parsed = grepArguments.safeParse(rawArguments ?? {});
  if (!parsed.success) return invalidArguments(parsed.error);
  const { pattern } = parsed.data;
  // An empty glob is no filter, as a missing one.
  const glob = parsed.data.path_glob === '' ? null : (parsed.data.path_glob ?? null);
  if (glob !== null && snapshotPathProblem(glob) !== null) return fixed(INVALID_PATH);
  // A glob that can name only excluded paths is refused as a path is, whether or not there are any.
  if (glob !== null && namesOnlyExcluded(compilePathGlob(glob), glob, excluded)) {
    return fixed(EXCLUDED);
  }
  if (budget.greps <= 0) return fixed(BUDGET_USED_UP);
  budget.greps -= 1;
  // Known before anything is searched, so that it is the same for every needle: once the time is
  // spent no file is masked, and a search finds nothing in any file.
  const maskingSpent = masked.maskingSpent;

  let counted = 0;
  /** The files whose replacements `counted` holds. */
  const maskedPaths: string[] = [];
  /** The file the hits looked at last: the reader gives the hits of a file one after the other. */
  let current: { path: string; file: MaskedFile } | null = null;
  const found = await takeKept(
    TOOL_LIMITS.grepHits,
    MAX_FETCHED_HITS,
    async (limit) => {
      const result = await reader.grep(pattern, glob, limit, excluded);
      return { items: result.hits, truncated: result.truncated };
    },
    async (hit) => {
      if (excluded(hit.path)) return null;
      // A file is masked once for the search, however many hits it has and however many times the
      // reader is asked, whether or not the masked files are kept.
      if (current?.path !== hit.path) {
        const file = await masked.file(hit.path, budget);
        if (file.kind === 'text' && file.redactions > 0) {
          counted += file.redactions;
          maskedPaths.push(hit.path);
        }
        current = { path: hit.path, file };
      }
      const { file } = current;
      // A file that cannot be masked (it took too long, or the review has no budget left for it) is
      // left out of the search, and the answer says nothing of it: the reader found it on the text
      // as stored, so a note, a count or a "more matches" would tell the model that the needle is
      // in text it may not see.
      if (file.kind !== 'text') return null;
      const line = file.text.line(hit.line - 1);
      if (!line.includes(pattern)) return null;
      // Twice what is shown: enough for the cut to land on the right character, and a minified
      // line of a megabyte is not taken apart for it.
      return {
        path: hit.path,
        line: hit.line,
        text: withoutCr(line).slice(0, 2 * TOOL_LIMITS.grepLineChars),
      };
    },
  );
  const lines = found.items.map(
    (hit) => `${hit.path}:${hit.line}: ${cutAtGrapheme(hit.text, TOOL_LIMITS.grepLineChars)}`,
  );
  // Only the lines the model can see are counted: a search the reader cut short says nothing.
  if (lines.length === 0) lines.push(NO_MATCHES);
  else if (found.over) lines.push(MORE_MATCHES);
  if (maskingSpent) lines.unshift(MASKING_SPENT);
  // The lines shown, one range each, in the order of the hits.
  const read = found.items.map((hit) => ({ path: hit.path, from: hit.line, to: hit.line }));
  return {
    ...redactedAnswer(lines.join('\n'), counted),
    ...(maskedPaths.length > 0 ? { masked: maskedPaths } : {}),
    ...(read.length > 0 ? { read } : {}),
  };
}

async function listFiles(
  reader: SnapshotReader,
  rawArguments: unknown,
  excluded: (path: string) => boolean,
): Promise<ToolAnswer> {
  const parsed = listFilesArguments.safeParse(rawArguments ?? {});
  if (!parsed.success) return invalidArguments(parsed.error);
  // The root has no path of its own, so it is left out or empty.
  const dir = parsed.data.dir ?? '';
  if (dir !== '' && snapshotPathProblem(dir) !== null) return fixed(INVALID_PATH);
  // A directory the exclusions cover whole is refused as an excluded file is, whether or not the
  // snapshot holds it, and nothing is read.
  if (dir !== '' && directoryExcluded(dir, excluded)) return fixed(EXCLUDED);
  // The exclusions are globs for files (read_file and grep enforce them file by file). So the
  // listing hides a directory only when they cover everything under it, and a file when they name
  // it; any other directory is listed, and the files in it one by one.
  let hidden = 0;
  const found = await takeKept(
    TOOL_LIMITS.listEntries,
    MAX_FETCHED_ENTRIES,
    async (limit) => {
      const result = await reader.list(dir, limit);
      return { items: result.entries, truncated: result.truncated };
    },
    (entry) => {
      const path = dir === '' ? entry.name : `${dir}/${entry.name}`;
      if (entry.kind === 'dir' ? directoryExcluded(path, excluded) : excluded(path)) {
        hidden += 1;
        return null;
      }
      return entry;
    },
  );
  const more = found.over || found.cut;
  if (found.items.length === 0 && !more) {
    // A directory with nothing in it but excluded entries is answered as an excluded file is.
    if (hidden > 0) return fixed(EXCLUDED);
    return fixed(dir === '' ? 'the snapshot holds no files' : NO_SUCH_DIRECTORY);
  }
  const lines = found.items.map((entry) => (entry.kind === 'dir' ? `${entry.name}/` : entry.name));
  if (more) lines.push(MORE_ENTRIES);
  return redactedAnswer(lines.join('\n'));
}

/**
 * Runs one tool call of the model over the snapshot, and answers what to tell it: the answer is
 * always text, also for a call that cannot be run (a refusal is an answer the model can act on).
 * The call counts against the budget first; past it nothing runs and nothing is read. Throws when
 * the reader does, and when the masker rejects: it is closed, its signal has aborted, or its worker
 * cannot be started. A file the masker could not mask in time is an answer, not a throw.
 */
export async function runReviewTool(
  reader: SnapshotReader,
  call: LlmToolCall,
  policy: ToolPolicy,
): Promise<ToolAnswer> {
  if (policy.budget.calls <= 0) return fixed(BUDGET_USED_UP);
  policy.budget.calls -= 1;
  const excluded = excludedPathMatcher(policy.excludePaths);
  // A cache serves one reader: the policy of a review keeps it from call to call.
  let masked = policy.masked;
  if (masked?.reader !== reader) {
    masked = new MaskedFiles(reader, { masker: policy.masker });
    policy.masked = masked;
  }
  switch (call.name) {
    case 'read_file':
      return readFile(masked, policy.budget, call.arguments, excluded);
    case 'grep':
      return grep(reader, masked, call.arguments, excluded, policy.budget);
    case 'list_files':
      return listFiles(reader, call.arguments, excluded);
    default:
      return fixed('unknown tool; use read_file, grep or list_files');
  }
}
