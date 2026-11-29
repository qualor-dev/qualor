import { describe, expect, it, vi } from 'vitest';
import type * as vscode from 'vscode';
import { RevealOutputChannelOn } from 'vscode-languageclient/node';
import { QualorClient, type QualorClientDeps } from './client';
import type { RedactingChannel } from './output';

/** The options of every LanguageClient the client created. */
const created = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock('vscode', () => ({ env: { uriScheme: 'vscode' } }));

/** Enough of vscode-languageclient for one start; the real one loads `vscode`. */
vi.mock('vscode-languageclient/node', () => {
  const disposable = { dispose: () => undefined };
  class LanguageClient {
    state = 1;
    constructor(_id: string, _name: string, _server: unknown, options: Record<string, unknown>) {
      created.push(options);
    }
    start = () => Promise.resolve();
    stop = () => Promise.resolve();
    dispose = () => Promise.resolve();
    onNotification = () => disposable;
    onRequest = () => disposable;
    onDidChangeState = () => disposable;
  }
  return {
    LanguageClient,
    CloseAction: { DoNotRestart: 1, Restart: 2 },
    ErrorAction: { Continue: 1, Shutdown: 2 },
    State: { Stopped: 1, Running: 2, Starting: 3, StartFailed: 4 },
    ResponseError: class extends Error {},
    DidChangeConfigurationNotification: { type: { method: 'workspace/didChangeConfiguration' } },
    RevealOutputChannelOn: { Debug: 0, Info: 1, Warn: 2, Error: 3, Never: 4 },
  };
});

function deps(): QualorClientDeps {
  const none = (): void => undefined;
  return {
    context: {} as vscode.ExtensionContext,
    output: { warn: none, error: none, info: none } as unknown as RedactingChannel,
    command: () => ({ ok: true, command: '/ext/bin/qualor', args: [], env: {}, cli: 'bundled' }),
    settingsFor: () => {
      throw new Error('not asked in this test');
    },
    onBinding: none,
    onEngines: none,
    onTokenExpired: none,
    onSelectProject: () => Promise.reject(new Error('not asked in this test')),
    onRunning: none,
    onStopped: none,
    expectVersion: '1.2.0',
  };
}

describe('QualorClient', () => {
  it("keeps languageclient's messages in the output channel, with no popup of its own", async () => {
    await new QualorClient(deps()).start();
    expect(created).toHaveLength(1);
    // Its "Request X failed." popup would show the error's data, which the channel redacts.
    expect(created[0]?.revealOutputChannelOn).toBe(RevealOutputChannelOn.Never);
  });
});
