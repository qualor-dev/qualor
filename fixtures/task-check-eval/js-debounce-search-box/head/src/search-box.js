import { debounce } from './debounce.js';

const WAIT_MS = 300;

export function searchBox(search) {
  return debounce((text) => {
    const query = text.trim();
    if (query === '') return;
    search(query);
  }, WAIT_MS);
}
