import { isLocked, recordFailure, recordSuccess } from './lockout';

export function login(account: string, passwordOk: boolean): 'ok' | 'locked' | 'denied' {
  if (isLocked(account)) return 'locked';
  if (passwordOk) {
    recordSuccess(account);
    return 'ok';
  }
  recordFailure(account);
  return 'denied';
}
