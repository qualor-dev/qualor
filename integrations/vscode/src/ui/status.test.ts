import { describe, expect, it } from 'vitest';
import { noProjectMessage } from '../../../../cli/src/lsp/connected/binding';
import type { QualorBinding } from '../protocol';
import { statusView } from './status';

const HOST = 'q.example.com';

function binding(over: Partial<QualorBinding> = {}): QualorBinding {
  return {
    folderUri: 'file:///work/app',
    state: 'connected',
    serverUrl: `https://${HOST}`,
    serverVersion: '1.2.0',
    project: { id: 'p1', key: 'app', name: 'The App' },
    branch: { id: 'b1', name: 'main', source: 'branch' },
    lastAnalysisAt: null,
    aiAvailable: false,
    gate: null,
    message: null,
    ...over,
  };
}

describe('statusView', () => {
  it('shows every row of the status table', () => {
    const view = (gate: Parameters<typeof statusView>[0]['gate'], b: QualorBinding | null = null) =>
      statusView({ gate, binding: b, stopReason: 'No CLI here.', serverHost: HOST });

    expect(view('unavailable')).toEqual({
      text: '$(circle-slash) Qualor',
      tooltip: 'No CLI here.',
      command: 'qualor.showOutput',
    });
    expect(view('starting')).toEqual({
      text: '$(sync~spin) Qualor',
      tooltip: 'Starting Qualor…',
      command: 'qualor.showOutput',
    });
    expect(statusView({ gate: 'stopped', binding: null })).toEqual({
      text: '$(error) Qualor',
      tooltip: "Qualor's analysis stopped. Click to restart it.",
      command: 'qualor.refresh',
    });
    expect(view('noFolder')).toEqual({
      text: '$(circle-outline) Qualor: local only',
      tooltip: 'Qualor checks these files locally. Open a folder to connect a Qualor server.',
      command: null,
    });
    expect(view('untrusted')).toEqual({
      text: '$(shield) Qualor: local only',
      tooltip: 'Qualor connects to your server after you trust this workspace.',
      command: 'workbench.trust.manage',
    });
    expect(view('unconfirmed')).toEqual({
      text: '$(warning) Qualor: confirm server',
      tooltip: `This workspace names the Qualor server ${HOST}. Click to use it.`,
      command: 'qualor.signIn',
    });
    expect(view(null, binding({ state: 'local', serverUrl: null }))).toEqual({
      text: '$(circle-outline) Qualor: local only',
      tooltip: 'No Qualor server is set. Click to connect one.',
      command: 'qualor.signIn',
    });
    expect(view(null, binding({ state: 'signedOut' }))).toEqual({
      text: '$(account) Qualor: sign in',
      tooltip: `Sign in to ${HOST} to see its issues.`,
      command: 'qualor.signIn',
    });
    expect(view(null, binding())).toEqual({
      text: '$(check) Qualor: app · main',
      tooltip: `${HOST} · The App · main`,
      command: 'qualor.selectProject',
    });
    expect(view(null, binding({ state: 'limited' }))).toEqual({
      text: '$(warning) Qualor: limited',
      tooltip: 'Connected mode is limited until the server is upgraded.',
      command: 'qualor.showOutput',
    });
    expect(view(null, binding({ state: 'limited', message: 'Upgrade to 0.18.' })).tooltip).toBe(
      'Upgrade to 0.18.',
    );
    // A folder with no project is one click from the picker.
    expect(
      view(
        null,
        binding({
          state: 'error',
          message: noProjectMessage('https://q.example.com'),
        }),
      ).command,
    ).toBe('qualor.selectProject');
    expect(view(null, binding({ state: 'error' }))).toEqual({
      text: '$(error) Qualor',
      tooltip: 'Qualor could not reach the server.',
      command: 'qualor.showOutput',
    });
    expect(view(null, binding({ state: 'error', message: 'Timed out.' })).tooltip).toBe(
      'Timed out.',
    );
  });

  it('says when a connected folder shows the main branch', () => {
    const b = binding({ branch: { id: 'b0', name: 'main', source: 'mainFallback' } });
    expect(statusView({ gate: null, binding: b, serverHost: HOST }).text).toBe(
      '$(check) Qualor: app · main (showing main)',
    );
  });

  it('adds the last analysis in the editor locale and the server message to the tooltip', () => {
    const iso = '2026-11-20T10:30:00.000Z';
    const b = binding({ lastAnalysisAt: iso, message: 'Analysis is older than a week.' });
    expect(statusView({ gate: null, binding: b, serverHost: HOST }).tooltip).toBe(
      [
        `${HOST} · The App · main`,
        `Last analysis: ${new Date(iso).toLocaleString()}`,
        'Analysis is older than a week.',
      ].join('\n'),
    );
  });

  it('leaves out an unparseable last analysis', () => {
    const b = binding({ lastAnalysisAt: 'yesterday' });
    expect(statusView({ gate: null, binding: b, serverHost: HOST }).tooltip).toBe(
      `${HOST} · The App · main`,
    );
  });

  it('says why the analysis stopped, when it knows', () => {
    const refused =
      "Qualor's analysis stopped: qualor.cliPath runs Qualor 1.1.4, and this extension (1.2.0) needs 1.2.x.";
    expect(statusView({ gate: 'stopped', binding: null, stopReason: refused })).toEqual({
      text: '$(error) Qualor',
      tooltip: `${refused} Click to restart it.`,
      command: 'qualor.refresh',
    });
  });

  it('shows the starting state until the LSP reports a binding', () => {
    expect(statusView({ gate: null, binding: null }).text).toBe('$(sync~spin) Qualor');
  });
});
