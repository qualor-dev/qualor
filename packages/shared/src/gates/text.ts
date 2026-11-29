import { resolveMetricKey } from '../metrics';

/** The catalog's name (metrics.ts); `new_x` reads "<name> on new code", as in the UI. */
export function metricLabel(key: string): string {
  const resolved = resolveMetricKey(key);
  if (!resolved) return key;
  return resolved.scope === 'new'
    ? `${resolved.definition.name} on new code`
    : resolved.definition.name;
}

const RATING_LETTERS = ['A', 'B', 'C', 'D', 'E'];

export function metricValue(key: string, value: number | null): string {
  if (value === null) return 'no value';
  const type = resolveMetricKey(key)?.definition.type;
  if (type === 'rating') return RATING_LETTERS[Math.round(value) - 1] ?? String(value);
  const shown = Number.isInteger(value) ? String(value) : value.toFixed(1);
  return type === 'percent' ? `${shown}%` : shown;
}

const RATING_OPERATORS = { gt: 'worse than', lt: 'better than' } as const;
const NUMBER_OPERATORS = { gt: 'greater than', lt: 'less than' } as const;

/** The operator in words: "greater than 0", "less than 80%", "worse than A". */
export function failsWhen(c: { metric: string; operator: 'gt' | 'lt'; threshold: number }): string {
  const rating = resolveMetricKey(c.metric)?.definition.type === 'rating';
  const word = (rating ? RATING_OPERATORS : NUMBER_OPERATORS)[c.operator];
  return `${word} ${metricValue(c.metric, c.threshold)}`;
}

/** One condition as a line: "Coverage on new code: 61.5% (fails when less than 80%)". */
export function conditionText(c: {
  metric: string;
  operator: 'gt' | 'lt';
  threshold: number;
  value: number | null;
}): string {
  return `${metricLabel(c.metric)}: ${metricValue(c.metric, c.value)} (fails when ${failsWhen(c)})`;
}
