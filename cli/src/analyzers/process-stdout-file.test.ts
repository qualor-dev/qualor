import { Writable } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import { silentLogger } from '../log';
import { sanitizeAnalyzerEnv } from './env';
import { runProcess } from './process';

// A stream whose write fails after it was handed over, as a full disk or an I/O error does.
vi.mock('node:fs', async (importActual) => {
  const actual = (await importActual()) as Record<string, unknown>;
  return {
    ...actual,
    createWriteStream: () =>
      new Writable({
        write(_chunk, _encoding, done) {
          setTimeout(() => done(new Error('EIO')), 50);
        },
      }),
  };
});

describe('runProcess stdoutFile write errors', () => {
  it('marks the file incomplete when the last write, flushed by end(), fails', async () => {
    const r = await runProcess(
      {
        command: process.execPath,
        args: ['-e', "process.stdout.write('last line')"],
        cwd: process.cwd(),
        env: sanitizeAnalyzerEnv(process.env),
        timeoutMs: 10_000,
        stdoutFile: 'ignored',
      },
      silentLogger,
    );
    expect(r).toMatchObject({ exitCode: 0, timedOut: false, stdoutFileIncomplete: true });
  });
});
