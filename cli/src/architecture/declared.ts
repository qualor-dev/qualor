const NAME = String.raw`@?[\p{L}_][\p{L}\p{N}_]*`;
const DOTTED = String.raw`${NAME}(?:\.${NAME})*`;

/**
 * What matters in a C#, Java or Kotlin file, from left to right: comments and strings, so that
 * nothing in them counts, then braces and declarations. A comment or a string without an end
 * takes the rest of the file, so no text is read twice.
 */
const TOKEN = new RegExp(
  [
    String.raw`\/\/[^\n]*`,
    String.raw`\/\*(?:[^]*?\*\/|[^]*)`,
    String.raw`@\$*"[^"]*(?:""[^"]*)*"?`,
    String.raw`"""(?:[^]*?"""|[^]*)`,
    String.raw`"[^"\\\n]*(?:\\[^][^"\\\n]*)*"?`,
    String.raw`'(?:[^'\\\n]|\\[^\n][^'\n]{0,8})'`,
    String.raw`^[ \t]*#[^\n]*`, // a C# directive: `#region it's here`
    String.raw`(?<mark>[{};])`,
    String.raw`\b(?<space>namespace|package)\s+(?<path>${DOTTED})`,
    String.raw`\b(?:class|struct|record|interface|enum|object|typealias|delegate\s+\S+)\s+(?:(?:class|struct)\s+)?(?<type>${NAME})`,
  ].join('|'),
  'gmu',
);

/**
 * The types a file declares, by their namespace or package (`''` = none). A nested type counts to
 * the namespace too. A package is there even without types, a namespace only with one, except when
 * the file has no type at all.
 */
export function declaredTypes(text: string): Map<string, Set<string>> {
  const found = new Map<string, Set<string>>();
  const typesOf = (space: string): Set<string> => {
    const types = found.get(space) ?? new Set<string>();
    found.set(space, types);
    return types;
  };
  /** The open braces: a namespace's name, or '' for any other block. */
  const open: string[] = [];
  /** `namespace A.B;` and `package a.b`: for the rest of the file. */
  let ofFile = '';
  let pending: string | undefined;
  let last: string | undefined;
  const current = () => [ofFile, ...open].filter((name) => name !== '').join('.');
  for (const { groups = {} } of text.matchAll(TOKEN)) {
    const { mark, space } = groups;
    const path = groups.path?.replaceAll('@', '');
    const type = groups.type?.replace('@', '');
    if (space === 'package') {
      ofFile = path ?? '';
      typesOf(ofFile);
    } else if (space === 'namespace') {
      pending = path;
    } else if (type !== undefined) {
      typesOf(current()).add(type);
    } else if (mark === '{') {
      open.push(pending ?? '');
    } else if (mark === '}') {
      open.pop();
    } else if (mark === ';' && pending !== undefined) {
      ofFile = pending;
    }
    if (mark !== undefined && pending !== undefined) {
      last = current();
      pending = undefined;
    }
  }
  if (found.size === 0 && last !== undefined) typesOf(last);
  return found;
}
