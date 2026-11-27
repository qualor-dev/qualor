import { MAX_MARKDOWN_CHARS } from './limits';

// Bidi and zero-width characters, and control characters other than \n and \t. The private-use pair
// is the placeholder delimiter below, so it must not occur in the input.
const DROPPED =
  // eslint-disable-next-line no-control-regex
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff\ue000\ue001]/g;
const FENCE = /^ {0,3}(`{3,}|~{3,})/;
const CODE_SPAN = /(`+)(?!`)[\s\S]*?(?<!`)\1(?!`)/g;
// A destination may hold one level of balanced parentheses: `[t](javascript:alert(1))`.
const IMAGE = /!\[([^\]\n]*)\]\(((?:[^()\n]|\([^()\n]*\))*)\)/g;
const LINK = /\[([^\]\n]*)\]\(((?:[^()\n]|\([^()\n]*\))*)\)/g;
const REFERENCE_DEFINITION = /^ {0,3}\[[^\]\n]+\]:[ \t]*<?([^\s>]*)>?.*$/gm;
const PLACEHOLDER = /\ue000(\d+)\ue001/g;

/** Only these schemes survive; a relative or obfuscated target is not on the list either. */
function allowedTarget(target: string): boolean {
  return /^(?:https?:|mailto:)/i.test(target.trim());
}

/** The destination of an inline link: its first token, as markdown reads it (a title may follow). */
function destination(raw: string): string {
  return raw.trim().split(/\s/)[0] ?? '';
}

function cleanProse(run: string): string {
  const spans: string[] = [];
  let s = run.replace(REFERENCE_DEFINITION, (line, target: string) =>
    allowedTarget(target) ? line : '',
  );
  s = s.replace(CODE_SPAN, (span) => `\ue000${spans.push(span) - 1}\ue001`);
  s = s.replace(IMAGE, (_m, alt: string) => alt);
  s = s.replace(LINK, (m, text: string, target: string) =>
    allowedTarget(destination(target)) ? m : text,
  );
  s = s.replaceAll('<', '&lt;');
  return s.replace(PLACEHOLDER, (_m, i: string) => spans[Number(i)] ?? '');
}

/** Cleans server text for a webview that renders markdown without HTML. */
export function sanitizeMarkdown(md: string, maxChars: number = MAX_MARKDOWN_CHARS): string {
  const text = md.slice(0, maxChars + 1).replace(DROPPED, '');
  const out: string[] = [];
  let prose: string[] = [];
  let fence: string | null = null;
  const flush = (): void => {
    if (prose.length > 0) out.push(cleanProse(prose.join('\n')));
    prose = [];
  };
  for (const line of text.split('\n')) {
    const marker = FENCE.exec(line)?.[1] ?? null;
    if (fence === null) {
      if (marker === null) {
        prose.push(line);
        continue;
      }
      flush();
      fence = marker;
    } else if (
      marker !== null &&
      marker[0] === fence[0] &&
      marker.length >= fence.length &&
      line.trim() === marker
    ) {
      fence = null;
    }
    out.push(line);
  }
  flush();
  const result = out.join('\n');
  return result.length > maxChars ? `${result.slice(0, Math.max(maxChars - 1, 0))}\u2026` : result;
}
