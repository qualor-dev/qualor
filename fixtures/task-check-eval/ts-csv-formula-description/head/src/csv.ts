const FORMULA_START = /^[=+\-@]/;

/** One cell as CSV text: formula-safe, quoted when it needs it. */
export function cell(value: string): string {
  const safe = FORMULA_START.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

/** The rows as CSV: the header first, then one line for each row. */
export function toCsv(header: string[], rows: string[][]): string {
  return [header, ...rows].map((row) => row.map(cell).join(',')).join('\n');
}
