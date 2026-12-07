export interface Item {
  id: number;
  createdAt: number;
}

export interface Page {
  items: Item[];
  next: string | null;
}

const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 100;

/** The limit asked for: absent means DEFAULT_LIMIT, otherwise a whole number from 1 to MAX_LIMIT. */
export function limitOf(raw: string | undefined): number {
  if (raw === undefined) return DEFAULT_LIMIT;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > MAX_LIMIT) {
    throw new RangeError(`limit must be 1 to ${MAX_LIMIT}`);
  }
  return n;
}

/** One page of the items, newest first, after the cursor. */
export function page(all: Item[], limit: number, cursor?: string): Page {
  const sorted = [...all].sort((a, b) => b.createdAt - a.createdAt);
  const start = cursor === undefined ? 0 : Number(Buffer.from(cursor, 'base64url').toString());
  const items = sorted.slice(start, start + limit);
  const end = start + items.length;
  const next = end < sorted.length ? Buffer.from(String(end)).toString('base64url') : null;
  return { items, next };
}
