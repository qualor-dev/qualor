const NOT_RUNNING = "Qualor's analysis is not running.";

/**
 * What to tell the user about a failed request. A client that is not running, or an error that
 * says the connection is gone, is "not running"; anything else shows its own message only.
 */
export function failureMessage(clientState: string, error: unknown): string {
  const message = error instanceof Error ? error.message : '';
  if (
    clientState !== 'running' ||
    /not running|connection (got )?(disposed|closed)|client is stopped/i.test(message)
  ) {
    return NOT_RUNNING;
  }
  return message === '' ? 'The request failed.' : message;
}
