/** Controls (C0, C1) and format characters (bidi overrides, invisible characters). */
const CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}]/gu;
/** The controls that break a line or space words: they become a space, not nothing. */
const SPACING_CONTROL = /[\t\n\v\f\r\u0085]/;

/**
 * Text from the server or the AI model, made safe for a notification, which renders
 * `[label](command:…)` as a link that runs the command: controls and format characters removed,
 * whitespace collapsed, `](` split and a `command:` scheme broken.
 */
export function plainNotice(text: string): string {
  return text
    .replace(CONTROL_OR_FORMAT, (c) => (SPACING_CONTROL.test(c) ? ' ' : ''))
    .replace(/\s+/g, ' ')
    .trim()
    .replaceAll('](', '] (')
    .replace(/(command):/gi, '$1 :');
}
