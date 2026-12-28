const NAME = /^@?[\p{L}_][\p{L}\p{N}_]*$/u;

/** Whether the text of a C#, Java or Kotlin file declares a type of this name. */
export function declaresType(text: string, type: string): boolean {
  if (!NAME.test(type)) return false;
  const kinds = String.raw`class|struct|record|interface|enum|object|typealias|delegate\s+\S+`;
  // Not \b after the name: it knows only ASCII letters.
  return new RegExp(String.raw`\b(?:${kinds})\s+${type}(?![\p{L}\p{N}_])`, 'u').test(text);
}
