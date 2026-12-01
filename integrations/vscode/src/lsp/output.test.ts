import type * as vscode from 'vscode';
import { describe, expect, it } from 'vitest';
import { RedactingChannel } from './output';

// Built at run time so the repository's own Gitleaks check does not flag the source.
const TOKEN = `qlr_oat_${'9f8e7d6c5b4a'}`;

/** The channel VS Code would create, recording what reaches it. */
function fakeChannel(): { channel: vscode.LogOutputChannel; writes: string[] } {
  const writes: string[] = [];
  const write =
    (kind: string) =>
    (...args: unknown[]): void => {
      writes.push([kind, ...args.filter((a) => a !== undefined)].map(String).join(' '));
    };
  const channel = {
    name: 'Qualor',
    logLevel: 1,
    onDidChangeLogLevel: () => ({ dispose: () => undefined }),
    append: write('append'),
    appendLine: write('appendLine'),
    replace: write('replace'),
    clear: write('clear'),
    trace: write('trace'),
    debug: write('debug'),
    info: write('info'),
    warn: write('warn'),
    error: write('error'),
    show: write('show'),
    hide: write('hide'),
    dispose: write('dispose'),
  } as unknown as vscode.LogOutputChannel;
  return { channel, writes };
}

describe('RedactingChannel', () => {
  it('redacts every write, the trace and log arguments included', () => {
    const { channel, writes } = fakeChannel();
    const out = new RedactingChannel(channel, false);
    out.append(`a ${TOKEN}`);
    out.appendLine(`Authorization: Bearer ${TOKEN}`);
    out.replace(TOKEN);
    out.trace(`[Trace] Sending notification 'qualor/setToken'.`, {
      accessToken: TOKEN,
    });
    out.debug(TOKEN);
    out.info('token', TOKEN);
    out.warn(TOKEN);
    out.error(new Error(`failed with ${TOKEN}`));
    expect(writes).toHaveLength(8);
    for (const w of writes) expect(w).not.toContain('9f8e7d6c5b4a');
    expect(writes[3]).toBe(
      `trace [Trace] Sending notification 'qualor/setToken'. {"accessToken":"qlr_oat_***"}`,
    );
    expect(writes[1]).toBe('appendLine Authorization: Bearer ***');
  });

  it('keeps the redacted text only in test mode', () => {
    const kept = new RedactingChannel(fakeChannel().channel, true);
    kept.append('one ');
    kept.appendLine(TOKEN);
    kept.trace('two', { token: TOKEN });
    expect(kept.text()).toBe('one qlr_oat_***\ntwo {"token":"qlr_oat_***"}\n');
    kept.replace('three');
    expect(kept.text()).toBe('three');

    const dropped = new RedactingChannel(fakeChannel().channel, false);
    dropped.appendLine('one');
    expect(dropped.text()).toBe('');
  });

  it('passes show, hide and dispose through', () => {
    const { channel, writes } = fakeChannel();
    const out = new RedactingChannel(channel, false);
    out.show(true);
    out.hide();
    out.dispose();
    expect(writes).toEqual(['show true', 'hide', 'dispose']);
    expect(out.name).toBe('Qualor');
  });
});
