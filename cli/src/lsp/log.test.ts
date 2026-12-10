import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CliError, EXIT } from '../errors';
import { LOG_FILE_MAX_BYTES, LspLog, maskLogLine, MAX_LOG_SECRETS } from './log';

const dirs: string[] = [];
const tmp = (): string => {
  const d = mkdtempSync(path.join(os.tmpdir(), 'qualor-lsplog-'));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
const fixed = () => new Date('2026-11-27T10:00:00.000Z');

describe('maskLogLine', () => {
  it('masks registered secrets, Qualor tokens, Bearer and Authorization values', () => {
    const token = 'qlr_pat_' + 'a'.repeat(32);
    const out = maskLogLine(`got ${token} Authorization: Bearer xyz`, ['s3cr3t-value']);
    expect(out).not.toContain(token);
    expect(out).not.toContain('xyz');
    expect(out).toContain('«redacted»');
    const out2 = maskLogLine('x s3cr3t-value y bearer abc123', ['s3cr3t-value']);
    expect(out2).not.toContain('s3cr3t-value');
    expect(out2).not.toContain('abc123');
  });

  it('masks organization tokens built at runtime', () => {
    const orgToken = ['qlr_org_', 'c'.repeat(32)].join('');
    const out = maskLogLine(`using ${orgToken} for upload`, []);
    expect(out).not.toContain(orgToken);
    expect(out).not.toContain('qlr_org_');
    expect(out).toContain('«redacted»');
  });

  it('strips control characters and cuts to 2000 characters after masking', () => {
    const secret = 'S'.repeat(30);
    const line = 'a'.repeat(1980) + secret + '\nnext\u001b[31m';
    const out = maskLogLine(line, [secret]);
    expect([...out].some((c) => c.charCodeAt(0) < 32)).toBe(false);
    expect(out.length).toBeLessThanOrEqual(2000);
    expect(out).not.toContain('SSSS');
  });
});

describe('maskLogLine ordering', () => {
  const secret = 'abcdefgh-secret';
  it('masks a qlr_ token with a NUL inside', () => {
    const out = maskLogLine('t qlr_pat_AAAA\u0000BBBB end', []);
    expect(out).not.toContain('BBBB');
  });
  it('masks a registered secret split by ESC, by a zero-width character, or coloured', () => {
    for (const line of [
      'x abcdefgh\u001b-secret y',
      'x abcdefgh\u200b-secret y',
      'x \u001b[31m' + secret + '\u001b[0m y',
    ]) {
      const out = maskLogLine(line, [secret]);
      expect(out).not.toContain('secret');
      expect(out).toContain('«redacted»');
    }
  });
  it('masks JSON-style Authorization values', () => {
    const basic = maskLogLine('{"authorization":"Basic dXNlcjpwYXNz","x":1}', []);
    expect(basic).not.toContain('dXNlcjpwYXNz');
    expect(basic).toContain('"x":1');
    const tok = maskLogLine("{'Authorization': 'Token abc999'}", []);
    expect(tok).not.toContain('abc999');
  });
});

describe('LspLog', () => {
  it('writes timestamped lines to the file and, once attached, to window/logMessage', () => {
    const file = path.join(tmp(), 'lsp.log');
    const log = new LspLog({ level: 'info', file, now: fixed });
    log.info('before');
    const sent: [string, string][] = [];
    log.attach((l, m) => sent.push([l, m]));
    log.warn('after');
    log.close();
    const text = readFileSync(file, 'utf8');
    expect(text).toContain('2026-11-27T10:00:00.000Z');
    expect(text).toContain('before');
    expect(text).toContain('after');
    expect(sent).toEqual([['warn', expect.stringContaining('after')]]);
  });

  it('masks what it writes and sends, including added secrets', () => {
    const file = path.join(tmp(), 'lsp.log');
    const log = new LspLog({ level: 'info', file });
    const sent: string[] = [];
    log.attach((_l, m) => sent.push(m));
    log.addSecrets(['', 'short', 'hunter2-hunter2']);
    log.info('leak hunter2-hunter2 and qlr_oat_' + 'b'.repeat(20));
    log.close();
    const all = readFileSync(file, 'utf8') + sent.join('\n');
    expect(all).not.toContain('hunter2-hunter2');
    expect(all).not.toContain('qlr_oat_');
  });

  it('keeps at most MAX_LOG_SECRETS, the newest', () => {
    const file = path.join(tmp(), 'lsp.log');
    const log = new LspLog({ level: 'info', file });
    const secrets = Array.from(
      { length: MAX_LOG_SECRETS + 5 },
      (_, i) => `secret-${String(i).padStart(6, '0')}`,
    );
    log.addSecrets(secrets);
    log.info('old secret-000000 new secret-001004');
    log.close();
    const text = readFileSync(file, 'utf8');
    expect(text).toContain('secret-000000');
    expect(text).not.toContain('secret-001004');
  });

  it('never evicts a pinned secret, however many found secrets follow, nor counts it against MAX_LOG_SECRETS', () => {
    const file = path.join(tmp(), 'lsp.log');
    const log = new LspLog({ level: 'info', file });
    const sent: string[] = [];
    log.attach((_l, m) => sent.push(m));
    log.addPinnedSecrets(['', 'short', 'pinned-access-token']);
    const found = Array.from(
      { length: MAX_LOG_SECRETS + 1 },
      (_, i) => `found-${String(i).padStart(6, '0')}`,
    );
    log.addSecrets(found);
    log.info('pinned-access-token found-000000 found-000001 found-001000 short');
    log.close();
    const text = readFileSync(file, 'utf8');
    expect(text).not.toContain('pinned-access-token');
    expect(sent.join('\n')).not.toContain('pinned-access-token');
    // The found ones keep their own cap: the oldest is evicted, the newest MAX_LOG_SECRETS stay.
    expect(text).toContain('found-000000');
    expect(text).not.toContain('found-000001');
    expect(text).not.toContain('found-001000');
    // Pinned or found, a text under 8 characters is never a secret.
    expect(text).toContain('short');
  });

  it('keeps the newest secrets across batches whatever their lengths', () => {
    const file = path.join(tmp(), 'lsp.log');
    const log = new LspLog({ level: 'info', file });
    log.addSecrets(['first-batch-secret']);
    const fill = Array.from(
      { length: MAX_LOG_SECRETS - 1 },
      (_, i) => `f${String(i).padStart(7, '0')}`,
    );
    log.addSecrets([...fill, 'z'.repeat(40)]);
    log.addSecrets(['newest-1', 'newest-long-secret-2']);
    log.info('first-batch-secret f0000000 ' + 'z'.repeat(40) + ' newest-long-secret-2 newest-1');
    log.close();
    const text = readFileSync(file, 'utf8');
    expect(text).toContain('first-batch-secret');
    expect(text).not.toContain('newest-long-secret-2');
    expect(text).not.toContain('zzzzzzzz');
  });

  it('records a once-key only when the line is emitted', () => {
    const file = path.join(tmp(), 'lsp.log');
    const log = new LspLog({ level: 'info', file });
    log.once('k', 'debug', 'hidden');
    log.once('k', 'info', 'shown');
    log.close();
    expect(readFileSync(file, 'utf8')).toContain('shown');
  });

  it('logs a once-key only once', () => {
    const file = path.join(tmp(), 'lsp.log');
    const log = new LspLog({ level: 'info', file });
    log.once('k', 'warn', 'engine missing');
    log.once('k', 'warn', 'engine missing');
    log.once('k2', 'warn', 'engine missing');
    log.close();
    expect(readFileSync(file, 'utf8').match(/engine missing/g)).toHaveLength(2);
  });

  it('rotates the file to <file>.1 when it passes 10 MiB', () => {
    const file = path.join(tmp(), 'lsp.log');
    writeFileSync(file, 'x'.repeat(LOG_FILE_MAX_BYTES - 10));
    writeFileSync(`${file}.1`, 'old');
    const log = new LspLog({ level: 'info', file });
    log.info('this line crosses the limit');
    log.close();
    expect(readFileSync(`${file}.1`, 'utf8').startsWith('xxx')).toBe(true);
    const fresh = readFileSync(file, 'utf8');
    expect(fresh).toContain('this line crosses the limit');
    expect(fresh.length).toBeLessThan(1000);
  });

  it('refuses a log file it cannot open with exit 2', () => {
    const file = path.join(tmp(), 'no-such-dir', 'deeper', 'lsp.log');
    try {
      new LspLog({ level: 'info', file });
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(CliError);
      expect((e as CliError).exitCode).toBe(EXIT.USAGE);
      expect((e as CliError).message).toContain(file);
    }
  });

  it('writes debug lines only at QUALOR_LOG_LEVEL=debug', () => {
    const dir = tmp();
    const info = new LspLog({ level: 'info', file: path.join(dir, 'a.log') });
    const sentInfo: string[] = [];
    info.attach((_l, m) => sentInfo.push(m));
    info.debug('hidden');
    info.info('shown');
    info.close();
    expect(info.level).toBe('info');
    expect(readFileSync(path.join(dir, 'a.log'), 'utf8')).not.toContain('hidden');
    expect(sentInfo.join()).not.toContain('hidden');
    const dbg = new LspLog({ level: 'debug', file: path.join(dir, 'b.log') });
    const sentDbg: string[] = [];
    dbg.attach((_l, m) => sentDbg.push(m));
    dbg.debug('visible');
    dbg.close();
    expect(dbg.level).toBe('debug');
    expect(readFileSync(path.join(dir, 'b.log'), 'utf8')).toContain('visible');
    expect(sentDbg.join()).toContain('visible');
  });

  it('works without a file, close is idempotent and a write after close is dropped', () => {
    const log = new LspLog({ level: 'info', file: null });
    const sent: string[] = [];
    log.attach((_l, m) => sent.push(m));
    log.info('x');
    log.close();
    log.close();
    expect(() => log.info('y')).not.toThrow();
    expect(sent).toHaveLength(1);
    expect(existsSync('')).toBe(false);
  });
});
