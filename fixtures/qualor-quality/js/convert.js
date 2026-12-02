export function toNumbers(values) {
  return values.map(parseInt);
}

export function toDecimals(values) {
  return values.map((v) => Number.parseInt(v, 10));
}
