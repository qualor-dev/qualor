export interface Item {
  id: number;
  createdAt: number;
}

/** All the items, in the order they were stored. */
export function page(all: Item[]): Item[] {
  return all;
}
