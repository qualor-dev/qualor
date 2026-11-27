import { describe, expect, it } from 'vitest';
import { failureMessage } from './failure';

const NOT_RUNNING = "Qualor's analysis is not running.";

describe('failureMessage', () => {
  it.each(['stopped', 'starting', 'unavailable'])(
    'says the analysis is not running when %s',
    (s) => {
      expect(failureMessage(s, new Error('anything'))).toBe(NOT_RUNNING);
    },
  );

  it('says it when the error says the connection is gone', () => {
    expect(failureMessage('running', new Error(NOT_RUNNING))).toBe(NOT_RUNNING);
    expect(
      failureMessage(
        'running',
        new Error('Pending response rejected since connection got disposed'),
      ),
    ).toBe(NOT_RUNNING);
  });

  it('shows any other message as it is', () => {
    expect(failureMessage('running', new Error('Request failed: 502'))).toBe('Request failed: 502');
    expect(failureMessage('running', 'boom')).toBe('The request failed.');
  });
});
