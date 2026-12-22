import { describe, expect, it } from 'vitest';
import { noticeByExitCode } from './hook-host';

describe('noticeByExitCode', () => {
  it('is true only for a hook that GitHub Copilot itself runs', () => {
    expect(noticeByExitCode({ COPILOT_CLI: '1' }, { stop_reason: 'end_turn' })).toBe(true);
  });

  it('is false for Claude Code or Codex started from a Copilot shell, where exit 2 blocks', () => {
    expect(noticeByExitCode({ COPILOT_CLI: '1' }, { session_id: 's' })).toBe(false);
  });

  it('is false outside Copilot, whatever the input says', () => {
    expect(noticeByExitCode({}, { stop_reason: 'end_turn' })).toBe(false);
    expect(noticeByExitCode({ COPILOT_CLI: '0' }, { stop_reason: 'end_turn' })).toBe(false);
  });
});
