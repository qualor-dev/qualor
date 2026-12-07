export function login(_account: string, passwordOk: boolean): 'ok' | 'denied' {
  return passwordOk ? 'ok' : 'denied';
}
