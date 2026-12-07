/** Money is whole cents. */
export type Cents = number;

/** The invoice total: the sum of the lines. */
export function invoiceTotal(lines: Cents[]): Cents {
  return lines.reduce((sum, line) => sum + line, 0);
}
