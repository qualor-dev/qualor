import { readFileSync } from 'node:fs';

export function readConfig(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}
