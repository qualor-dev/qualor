/** Case and the separators `-`, `_` and `.` do not matter: rather one name too many kept back. */
const folded = (text: string): string => text.toLowerCase().replace(/[-_.]/g, '-');

/** Whether a name matches a pattern, given as the texts between its `*`. Linear: no backtracking. */
function matches(name: string, parts: readonly string[]): boolean {
  const first = parts[0] ?? '';
  const last = parts.at(-1) ?? '';
  if (parts.length === 1) return name === first;
  if (name.length < first.length + last.length) return false;
  if (!name.startsWith(first) || !name.endsWith(last)) return false;
  const end = name.length - last.length;
  let at = first.length;
  for (const part of parts.slice(1, -1)) {
    const found = name.indexOf(part, at);
    if (found < 0 || found + part.length > end) return false;
    at = found + part.length;
  }
  return true;
}

/** A test for the names that are never sent; `*` in a pattern stands for any text. */
export function excluder(patterns: readonly string[]): (name: string) => boolean {
  const compiled = patterns.map((pattern) => folded(pattern).split('*'));
  return (name) => {
    const text = folded(name);
    return compiled.some((parts) => matches(text, parts));
  };
}
