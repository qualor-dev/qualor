import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createProtocolConnection,
  ExitNotification,
  InitializedNotification,
  InitializeRequest,
  ShutdownRequest,
  StreamMessageReader,
  StreamMessageWriter,
  type ProtocolConnection,
} from 'vscode-languageserver-protocol/node';
import { silentLogger, type Logger } from '../log';
import { createLspConnection, type LspConnection } from './connection';

interface Harness {
  server: LspConnection;
  client: ProtocolConnection;
  toServer: PassThrough;
  fromServer: PassThrough;
}

const open: Harness[] = [];

function start(
  opts: { parentCheckMs?: number; isAlive?: (pid: number) => boolean; log?: Logger } = {},
): Harness {
  const toServer = new PassThrough();
  const fromServer = new PassThrough();
  const server = createLspConnection({
    input: toServer,
    output: fromServer,
    log: silentLogger,
    ...opts,
  });
  server.connection.onInitialize(() => ({ capabilities: {} }));
  server.connection.listen();
  const client = createProtocolConnection(
    new StreamMessageReader(fromServer),
    new StreamMessageWriter(toServer),
  );
  client.listen();
  const h = { server, client, toServer, fromServer };
  open.push(h);
  return h;
}

async function initialize(c: ProtocolConnection, processId: number | null = null): Promise<void> {
  await c.sendRequest(InitializeRequest.type, { processId, rootUri: null, capabilities: {} });
  await c.sendNotification(InitializedNotification.type, {});
}

afterEach(() => {
  for (const h of open.splice(0)) {
    h.server.dispose();
    h.client.dispose();
  }
  vi.restoreAllMocks();
});

describe('createLspConnection', () => {
  it('resolves exited with 0 after shutdown and exit, and never calls process.exit', async () => {
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('process.exit called');
    });
    const { server, client } = start();
    await initialize(client);
    await client.sendRequest(ShutdownRequest.type);
    expect(server.shutdownReceived()).toBe(true);
    await client.sendNotification(ExitNotification.type);
    expect(await server.exited).toBe(0);
    expect(exitSpy).not.toHaveBeenCalled();
  });

  it('resolves exited with 1 on exit without shutdown', async () => {
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('process.exit called');
    });
    const { server, client } = start();
    await initialize(client);
    await client.sendNotification(ExitNotification.type);
    expect(await server.exited).toBe(1);
    expect(exitSpy).not.toHaveBeenCalled();
  });

  it('resolves exited with 1 when the input stream ends', async () => {
    const { server, client, toServer } = start();
    await initialize(client);
    toServer.end();
    expect(await server.exited).toBe(1);
  });

  it('resolves exited with 1 when the parent process named in initialize is gone', async () => {
    const isAlive = vi.fn(() => false);
    const { server, client } = start({ parentCheckMs: 10, isAlive });
    await initialize(client, 4242);
    expect(await server.exited).toBe(1);
    expect(isAlive).toHaveBeenCalledWith(4242);
  });

  it('leaves no unhandled rejection when a request is answered after dispose', async () => {
    const rejections: unknown[] = [];
    const record = (e: unknown): void => {
      rejections.push(e);
    };
    process.on('unhandledRejection', record);
    try {
      // A log whose every line throws, as sending to a client that is gone did.
      const fail = (): never => {
        throw new Error('the connection is disposed');
      };
      const log: Logger = { level: 'debug', error: fail, warn: fail, info: fail, debug: fail };
      const { server, client, fromServer } = start({ log });
      let answer: (() => void) | undefined;
      server.connection.onRequest(
        'test/slow',
        () =>
          new Promise<null>((resolve) => {
            answer = () => resolve(null);
          }),
      );
      await initialize(client);
      void client.sendRequest('test/slow').catch(() => undefined);
      await vi.waitFor(() => expect(answer).toBeDefined());
      server.dispose();
      // The reply cannot be written: the protocol connection logs that, after dispose.
      fromServer.destroy();
      answer?.();
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(rejections).toEqual([]);
    } finally {
      process.off('unhandledRejection', record);
    }
  });

  it('dispose destroys the input stream, and twice is harmless', () => {
    const { server, toServer } = start();
    server.dispose();
    expect(toServer.destroyed).toBe(true);
    expect(() => server.dispose()).not.toThrow();
  });
});
