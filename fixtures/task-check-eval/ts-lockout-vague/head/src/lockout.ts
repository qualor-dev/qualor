const MAX_FAILURES = 5;

const failures = new Map<string, number>();

/** Records a failed login and says whether the account is now locked. */
export function recordFailure(account: string): boolean {
  const count = (failures.get(account) ?? 0) + 1;
  failures.set(account, count);
  return count >= MAX_FAILURES;
}

/** A successful login clears the count. */
export function recordSuccess(account: string): void {
  failures.delete(account);
}

export function isLocked(account: string): boolean {
  return (failures.get(account) ?? 0) >= MAX_FAILURES;
}
