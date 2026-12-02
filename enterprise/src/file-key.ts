// SPDX-License-Identifier: LicenseRef-Qualor-Enterprise
/**
 * A scope key as a file-name part: lower case, every run of characters outside [a-z0-9-] becomes
 * one dash, and dashes at either end are cut. The ends are trimmed by index, not by a regex
 * (`/^-+|-+$/`), which backtracks quadratically on a long run of dashes. Empty if nothing is left.
 */
export function fileNamePart(key: string): string {
  const dashed = key.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
  let start = 0;
  let end = dashed.length;
  while (start < end && dashed[start] === '-') start += 1;
  while (end > start && dashed[end - 1] === '-') end -= 1;
  return dashed.slice(start, end);
}
