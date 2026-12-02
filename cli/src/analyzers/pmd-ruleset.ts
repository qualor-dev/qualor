import { lstatSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { isUrl } from '@qualor/shared';
import { real, staysInside, within } from './binary';
import { shown } from './reason';

/** A ruleset PMD resolves from its own classpath (`category/java/…`, `rulesets/java/…`). */
const CLASSPATH_RULESET = /^(category|rulesets)\/[A-Za-z0-9_./-]+\.xml$/;

/** A ruleset file larger than this is not read (PMD rulesets are a few KiB). */
export const MAX_RULESET_BYTES = 4 * 1024 * 1024;
/** At most this many repository rulesets are followed through `ref`s. */
const MAX_RULESETS = 256;

/** A plain PMD built-in ruleset name: no `..` segment can make it reach a file. */
export function isClasspathRuleset(name: string): boolean {
  return CLASSPATH_RULESET.test(name) && !name.split('/').includes('..');
}

const ENCODINGS = /^(utf-?8|us-ascii|ascii|iso-8859-1|latin1)$/i;

/** Comments, CDATA sections and processing instructions: nothing in them is an element. */
const NON_MARKUP: readonly { open: string; close: string }[] = [
  { open: '<!--', close: '-->' },
  { open: '<![CDATA[', close: ']]>' },
  { open: '<?', close: '?>' },
];

/**
 * `text` with every comment, CDATA section and processing instruction replaced by spaces of the
 * same length. A scanner, not `/<!--[\s\S]*?-->/g`: that regex rescans to the end of the text
 * from every unterminated `<!--` (quadratic). A closer missing once is missing for every later
 * opener of its kind, so it is searched for once.
 */
export function blankNonMarkup(text: string): string {
  const noCloser = new Set<string>();
  const parts: string[] = [];
  let copied = 0;
  let at = text.indexOf('<');
  while (at !== -1) {
    const kind = NON_MARKUP.find((k) => text.startsWith(k.open, at) && !noCloser.has(k.open));
    const close = kind === undefined ? -1 : text.indexOf(kind.close, at + kind.open.length);
    if (kind !== undefined && close === -1) noCloser.add(kind.open);
    if (kind === undefined || close === -1) {
      at = text.indexOf('<', at + 1);
      continue;
    }
    const end = close + kind.close.length;
    parts.push(text.slice(copied, at), ' '.repeat(end - at));
    copied = end;
    at = text.indexOf('<', end);
  }
  parts.push(text.slice(copied));
  return parts.join('');
}
/** An element name; the part before a `:` is its namespace prefix. */
const XML_NAME = String.raw`[A-Za-z_][\w.-]*`;
/** The start of a `rule` element, with or without a namespace prefix. */
const RULE_START = new RegExp(String.raw`<(?:${XML_NAME}:)?rule(?=[\s/>])`, 'g');
/** One attribute: a name (no space, `=`, `/` or `>`) and a quoted value. */
const ATTRIBUTE_SOURCE = String.raw`[^\s=/>]+\s*=\s*(?:"[^"]*"|'[^']*')`;
/** A complete, well-formed start tag (attribute values may contain `>`). */
const START_TAG = new RegExp(
  String.raw`<(?:${XML_NAME}:)?rule((?:\s+${ATTRIBUTE_SOURCE})*)\s*/?>`,
  'y',
);
const ATTRIBUTE = /([^\s=/>]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;

/** XML attribute-value decoding without a DTD: the five predefined entities and char refs. */
function decodeAttribute(raw: string): string | null {
  let bad = false;
  const decoded = raw.replace(/&([^;&\s]*);|&/g, (m, name: string | undefined) => {
    if (name === undefined) {
      bad = true;
      return m;
    }
    const named: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
    const value = named[name];
    if (value !== undefined) return value;
    const code = /^#x([0-9A-Fa-f]{1,6})$/.exec(name)?.[1] ?? /^#(\d{1,7})$/.exec(name)?.[1];
    const radix = name.startsWith('#x') ? 16 : 10;
    const cp = code === undefined ? NaN : Number.parseInt(code, radix);
    if (!Number.isInteger(cp) || cp > 0x10ffff) {
      bad = true;
      return m;
    }
    return String.fromCodePoint(cp);
  });
  // Attribute-value normalisation turns tab and line breaks into spaces.
  return bad ? null : decoded.replace(/[\t\r\n]/g, ' ');
}

/**
 * The `ref` attributes of every `rule` element of a PMD ruleset, read without any DTD support
 * (PMD's own parser refuses a DOCTYPE too). Anything this reader cannot check with certainty
 * (another encoding, a DOCTYPE, a `rule` tag it cannot parse, an unknown entity) is an error,
 * never a pass.
 */
export function rulesetRefs(bytes: Buffer): { refs: string[] } | { error: string } {
  const decoded = rulesetText(bytes);
  if ('error' in decoded) return decoded;
  const markup = blankNonMarkup(decoded.text);
  if (/<!DOCTYPE|<!ENTITY/i.test(markup)) return { error: 'declares a DOCTYPE' };
  const refs: string[] = [];
  for (const m of markup.matchAll(RULE_START)) {
    START_TAG.lastIndex = m.index;
    const tag = START_TAG.exec(markup);
    if (tag === null) return { error: 'has a rule element that cannot be checked' };
    const found = ruleTagRefs(tag[1] ?? '');
    if ('error' in found) return found;
    refs.push(...found.refs);
  }
  return { refs };
}

/** A UTF-16 byte order mark, in either byte order. */
function hasUtf16Bom(bytes: Buffer): boolean {
  return (
    bytes.length >= 2 &&
    ((bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe))
  );
}

/** A ruleset's text without its byte order mark, or why it is not a UTF-8 ruleset. */
function rulesetText(bytes: Buffer): { text: string } | { error: string } {
  if (hasUtf16Bom(bytes)) return { error: 'is not UTF-8 (only UTF-8 rulesets are checked)' };
  if (bytes.includes(0)) return { error: 'is not UTF-8 (only UTF-8 rulesets are checked)' };
  let text = bytes.toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  // An XML parser detects EBCDIC (and other encodings without zero bytes) from the first bytes
  // (`<?xml` is 4C 6F A7 94 in EBCDIC), which UTF-8 decoding here would misread. A ruleset must
  // therefore start with `<` or ASCII whitespace, after an optional byte order mark.
  if (!/^[<\t\n\r ]/.test(text)) {
    return { error: 'does not start with < (only UTF-8 rulesets are checked)' };
  }
  const declared = /^\s*<\?xml\s[^>]*?encoding\s*=\s*["']([^"']*)["']/.exec(text)?.[1];
  if (declared !== undefined && !ENCODINGS.test(declared)) {
    return { error: `declares the encoding ${shown(declared)} (only UTF-8 rulesets are checked)` };
  }
  return { text };
}

/** The `ref` values among the attributes of one `rule` start tag, or why they cannot be checked. */
function ruleTagRefs(attributes: string): { refs: string[] } | { error: string } {
  const refs: string[] = [];
  const seen = new Set<string>();
  for (const a of attributes.matchAll(ATTRIBUTE)) {
    const name = a[1] ?? '';
    if (seen.has(name)) return { error: 'has a rule element with a duplicate attribute' };
    seen.add(name);
    if (name !== 'ref') continue;
    const value = decodeAttribute(a[2] ?? a[3] ?? '');
    if (value === null) return { error: 'has a rule ref with an entity that cannot be checked' };
    refs.push(value);
  }
  return { refs };
}

/** `ref="…"`: the ruleset part of a reference, or null for a rule of the same ruleset. */
function rulesetPart(ref: string): string | null | { error: string } {
  if (ref.endsWith('.xml')) return ref;
  const slash = ref.lastIndexOf('/');
  if (slash > 0 && ref.slice(0, slash).endsWith('.xml')) return ref.slice(0, slash);
  if (/^[A-Za-z0-9_$.-]+$/.test(ref)) return null;
  return { error: 'is neither a ruleset nor a rule name' };
}

function exists(file: string): boolean {
  try {
    lstatSync(file);
    return true;
  } catch {
    return false;
  }
}

/**
 * Ruling V4: a repository's PMD ruleset may reference only other repository rulesets (followed
 * recursively) and PMD's built-in `category/…` and `rulesets/…` rulesets. A reference with a URL
 * scheme (PMD would download it), an absolute path, a backslash, or a path outside the
 * repository is a configuration error. PMD resolves a relative reference both against the
 * working directory (the repository root) and against the referencing ruleset's directory, so
 * every existing candidate is checked; a candidate outside the repository is an error when it
 * exists, or when no candidate exists at all. Returns the error message, or null.
 */
export function checkRulesetTree(root: string, top: string): string | null {
  const queue = [top];
  const visited = new Set<string>();
  const rel = (file: string) => path.relative(root, file).split(path.sep).join('/');
  while (queue.length > 0) {
    const file = queue.shift() as string;
    const key = real(file);
    if (visited.has(key)) continue;
    visited.add(key);
    if (visited.size > MAX_RULESETS) {
      return `ruleset ${shown(rel(top))} references more than ${MAX_RULESETS} rulesets`;
    }
    const followed = referencedRulesets(root, file, `ruleset ${shown(rel(file))}`);
    if ('problem' in followed) return followed.problem;
    queue.push(...followed.next);
  }
  return null;
}

/** Either the files to follow next or why the check stops (a message for the caller). */
type Followed = { next: string[] } | { problem: string };

/** One ruleset of the tree (`name` in messages): the repository rulesets it references. */
function referencedRulesets(root: string, file: string, name: string): Followed {
  let bytes: Buffer;
  try {
    if (statSync(file).size > MAX_RULESET_BYTES) {
      return { problem: `${name} is larger than ${MAX_RULESET_BYTES / 1024 / 1024} MiB` };
    }
    bytes = readFileSync(file);
  } catch {
    return { problem: `${name} cannot be read` };
  }
  const parsed = rulesetRefs(bytes);
  if ('error' in parsed) return { problem: `${name} ${parsed.error}` };
  const next: string[] = [];
  for (const ref of parsed.refs) {
    const followed = followRef(root, file, name, ref);
    if ('problem' in followed) return followed;
    next.push(...followed.next);
  }
  return { next };
}

/** One `ref` of a ruleset: the repository rulesets it names (none for a rule of the same one). */
function followRef(root: string, file: string, name: string, ref: string): Followed {
  const bad = (why: string) => ({ problem: `${name}: rule ref "${shown(ref)}" ${why}` });
  const v = ref.trim();
  if (v === '') return bad('is empty');
  if (isUrl(v)) return bad('is a URL (PMD would download it)');
  if (path.isAbsolute(v) || path.posix.isAbsolute(v) || path.win32.isAbsolute(v)) {
    return bad('is an absolute path (only repository and PMD built-in rulesets)');
  }
  if (v.includes('\\')) return bad('has a backslash (use / in rule references)');
  const part = rulesetPart(v);
  if (part === null) return { next: [] };
  if (typeof part !== 'string') return bad(part.error);
  return rulesetCandidates(root, file, part, bad);
}

/**
 * The existing repository files a ruleset reference names, resolved against the root and against
 * the referencing ruleset's directory; none for a PMD built-in ruleset.
 */
function rulesetCandidates(
  root: string,
  file: string,
  part: string,
  bad: (why: string) => { problem: string },
): Followed {
  const candidates = [path.resolve(root, part), path.resolve(path.dirname(file), part)];
  const next: string[] = [];
  let outside = false;
  for (const candidate of candidates) {
    if (!within(path.resolve(root), candidate)) {
      // `../x.xml` from a subdirectory is outside only against the root: a candidate
      // outside the repository is an error when PMD could actually read it.
      if (exists(candidate)) return bad('is outside the repository');
      outside = true;
      continue;
    }
    if (!exists(candidate)) continue;
    if (!staysInside(root, candidate)) return bad('is outside the repository');
    next.push(candidate);
  }
  if (next.length > 0) return { next };
  if (outside) return bad('is outside the repository');
  if (!isClasspathRuleset(part)) {
    return bad('is neither a repository file nor a PMD built-in ruleset');
  }
  return { next };
}
