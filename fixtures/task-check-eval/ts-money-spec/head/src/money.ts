/** Money is whole cents. */
export type Cents = number;

/** Applies a percentage discount (0-100) to an amount, rounding half to even to the nearest cent. */
export function discounted(amount: Cents, percent: number): Cents {
  const exact = (amount * (100 - percent)) / 100;
  const floor = Math.floor(exact);
  const diff = exact - floor;
  if (diff > 0.5) return floor + 1;
  if (diff < 0.5) return floor;
  return floor % 2 === 0 ? floor : floor + 1;
}

/** The invoice total: the sum of the lines less the discount, never below zero. */
export function invoiceTotal(lines: Cents[], discountCents: Cents): Cents {
  const subtotal = lines.reduce((sum, line) => sum + line, 0);
  return Math.max(0, subtotal - discountCents);
}

/** 1250 becomes "12.50". */
export function formatCents(amount: Cents): string {
  const whole = Math.floor(amount / 100);
  const part = String(amount % 100).padStart(2, '0');
  return `${whole}.${part}`;
}
