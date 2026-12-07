const MAX_SLUG = 60;

const PLAIN: Record<string, string> = { é: 'e', è: 'e', à: 'a', ü: 'u', ö: 'o' };

/** Turns an article title into a URL slug. */
export function slugify(title: string): string {
  const plain = title.toLowerCase().replace(/[éèàüö]/g, (letter) => PLAIN[letter] ?? letter);
  const hyphenated = plain.replace(/[^a-z0-9]+/g, '-');
  const trimmed = hyphenated.replace(/^-+|-+$/g, '');
  return trimmed.slice(0, MAX_SLUG).replace(/-+$/g, '');
}
