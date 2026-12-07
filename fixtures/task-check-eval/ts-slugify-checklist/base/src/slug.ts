/** Turns an article title into a URL slug. */
export function slugify(title: string): string {
  return title.toLowerCase().replace(/ /g, '-');
}
