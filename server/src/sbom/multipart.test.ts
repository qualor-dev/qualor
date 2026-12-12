import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { ProblemError } from '../http/problem';
import { decodeSbomUtf8, gzipOf } from './ingest';
import {
  DT_JSON_BODY_MAX_BYTES,
  DT_MAX_FIELD_BYTES,
  DT_MAX_PART_HEADER_BYTES,
  DT_MAX_PARTS,
  DT_MULTIPART_BODY_MAX_BYTES,
  decodeBomBase64,
  parseMultipartBoundary,
  readJsonBom,
  readMultipartBom,
} from './multipart';
import { SBOM_BODY_MAX_BYTES } from './upload';

const MiB = 1024 * 1024;
const KiB = 1024;

async function* chunks(...parts: Buffer[]): AsyncIterable<Buffer> {
  for (const part of parts) yield part;
}

async function refused(
  run: () => unknown,
): Promise<{ status: number; code: string; title: string; detail?: string; errors?: unknown[] }> {
  try {
    await run();
  } catch (err) {
    if (err instanceof ProblemError) {
      return {
        status: err.status,
        code: err.code,
        title: err.message,
        detail: err.detail,
        errors: err.errors,
      };
    }
    throw err;
  }
  throw new Error('not refused');
}

function multipartBody(
  boundary: string,
  parts: readonly {
    headers: string[];
    body: string | Buffer;
  }[],
  opts: { preamble?: string; epilogue?: string; trailingCrlf?: boolean } = {},
): Buffer {
  const pieces: Buffer[] = [];
  if (opts.preamble !== undefined) {
    pieces.push(Buffer.from(`${opts.preamble}\r\n`));
  }
  for (const part of parts) {
    pieces.push(Buffer.from(`--${boundary}\r\n${part.headers.join('\r\n')}\r\n\r\n`));
    pieces.push(typeof part.body === 'string' ? Buffer.from(part.body) : part.body);
    pieces.push(Buffer.from('\r\n'));
  }
  pieces.push(
    Buffer.from(
      `--${boundary}--${opts.trailingCrlf === false ? '' : '\r\n'}${opts.epilogue ?? ''}`,
    ),
  );
  return Buffer.concat(pieces);
}

describe('gzipOf', () => {
  it('accepts absent, empty, or identity encodings as plain', () => {
    expect(gzipOf(undefined)).toBe(false);
    expect(gzipOf('')).toBe(false);
    expect(gzipOf('   ')).toBe(false);
    expect(gzipOf('identity')).toBe(false);
    expect(gzipOf('  IDENTITY  ')).toBe(false);
  });

  it('accepts gzip case-insensitively with optional whitespace', () => {
    expect(gzipOf('gzip')).toBe(true);
    expect(gzipOf('GZIP')).toBe(true);
    expect(gzipOf('  GzIp  ')).toBe(true);
  });

  it('refuses unsupported encodings with 415 UNSUPPORTED_ENCODING', async () => {
    for (const bad of ['deflate', 'br', 'zstd', 'gzip, deflate', 'x-gzip']) {
      expect(await refused(() => gzipOf(bad))).toMatchObject({
        status: 415,
        code: 'UNSUPPORTED_ENCODING',
        title: 'Send the SBOM plain or with Content-Encoding: gzip',
      });
    }
  });
});

describe('decodeSbomUtf8', () => {
  it('decodes UTF-8 and drops a leading BOM', () => {
    const plain = Buffer.from('{"bomFormat":"CycloneDX"}', 'utf8');
    expect(decodeSbomUtf8(plain)).toBe('{"bomFormat":"CycloneDX"}');
    const withBom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), plain]);
    expect(decodeSbomUtf8(withBom)).toBe('{"bomFormat":"CycloneDX"}');
  });

  it('refuses non-UTF-8 bytes with 422 SBOM_INVALID', async () => {
    const latin1 = Buffer.from([0x7b, 0x22, 0xe9, 0x22, 0x7d]);
    expect(await refused(() => decodeSbomUtf8(latin1))).toMatchObject({
      status: 422,
      code: 'SBOM_INVALID',
      detail: 'The SBOM is not UTF-8 text.',
    });
    expect(await refused(() => decodeSbomUtf8(Buffer.from([0x80])))).toMatchObject({
      status: 422,
      code: 'SBOM_INVALID',
      detail: 'The SBOM is not UTF-8 text.',
    });
  });

  it('gives the default or custom gzip hint when given gzipped bytes', async () => {
    const zipped = gzipSync(Buffer.from('{}'));
    expect(await refused(() => decodeSbomUtf8(zipped))).toMatchObject({
      status: 422,
      code: 'SBOM_INVALID',
      detail: 'The body is gzip. Send it with Content-Encoding: gzip, or send the plain JSON.',
    });
    expect(
      await refused(() =>
        decodeSbomUtf8(zipped, {
          gzipHint: 'The bom file is gzip. Send the plain JSON SBOM in the bom field.',
        }),
      ),
    ).toMatchObject({
      status: 422,
      code: 'SBOM_INVALID',
      detail: 'The bom file is gzip. Send the plain JSON SBOM in the bom field.',
    });
  });
});

describe('parseMultipartBoundary', () => {
  it('parses unquoted and quoted boundaries case-insensitively', () => {
    expect(parseMultipartBoundary('multipart/form-data; boundary=----WebKitBoundary123')).toBe(
      '----WebKitBoundary123',
    );
    expect(parseMultipartBoundary('MULTIPART/FORM-DATA; BOUNDARY=abc')).toBe('abc');
    expect(parseMultipartBoundary('  multipart/form-data ; charset=utf-8 ; boundary=xyz ; ')).toBe(
      'xyz',
    );
    expect(parseMultipartBoundary('multipart/form-data; boundary="quoted-1"')).toBe('quoted-1');
  });

  it('accepts RFC 2046 bcharsnospace and internal spaces inside quoted boundaries', () => {
    const bchars = "09AZaz'()+_,-./:=?";
    expect(parseMultipartBoundary(`multipart/form-data; boundary=${bchars}`)).toBe(bchars);
    expect(parseMultipartBoundary('multipart/form-data; boundary="my boundary"')).toBe(
      'my boundary',
    );
    expect(parseMultipartBoundary(`multipart/form-data; boundary=${'a'.repeat(70)}`)).toBe(
      'a'.repeat(70),
    );
  });

  it('respects quoted strings and backslash escapes without splitting on semicolons', () => {
    expect(
      parseMultipartBoundary('multipart/form-data; foo="x;boundary=fake"; boundary=real'),
    ).toBe('real');
    expect(
      parseMultipartBoundary('multipart/form-data; foo="x\\\\\\";boundary=fake"; boundary=real'),
    ).toBe('real');
    expect(parseMultipartBoundary('multipart/form-data; boundary="a;b\\"c\\\\d"')).toBe('a;b"c\\d');
    expect(parseMultipartBoundary('multipart/form-data; foo="x\\\\"; boundary=real')).toBe('real');
  });

  it('rejects missing, non-form-data, duplicate, overlong, or malformed boundaries', () => {
    const invalid = [
      undefined,
      '',
      'application/json',
      'multipart/mixed; boundary=abc',
      'multipart/form-data',
      'multipart/form-data; charset=utf-8',
      'multipart/form-data; boundary=',
      'multipart/form-data; boundary=""',
      'multipart/form-data; boundary=a; boundary=b',
      'multipart/form-data; boundary=a; BOUNDARY=b',
      'multipart/form-data; foo="x\\\\"; boundary=a"; boundary=b',
      `multipart/form-data; boundary=${'a'.repeat(71)}`,
      `multipart/form-data; boundary="${'a'.repeat(71)}"`,
      'multipart/form-data; boundary="abc "',
      'multipart/form-data; boundary=" "',
      'multipart/form-data; boundary= abc',
      'multipart/form-data; boundary=a b',
      'multipart/form-data; boundary=a;b',
      'multipart/form-data; boundary=a{b}',
      'multipart/form-data; boundary="a\rb"',
      'multipart/form-data; boundary="a\nb"',
      'multipart/form-data; boundary="a\0b"',
      'multipart/form-data; boundary="a\tb"',
      'multipart/form-data; boundary="unclosed',
      'multipart/form-data; boundary="abc"extra',
      'multipart/form-data; boundary =abc',
      'multipart/form-data; badparam; boundary=abc',
    ];
    for (const ct of invalid) {
      expect(parseMultipartBoundary(ct), `Content-Type: ${String(ct)}`).toBeNull();
    }
  });
});

describe('readMultipartBom', () => {
  const B = '----QualorBoundary123';

  it('exports expected DT upload bounds', () => {
    expect(DT_MULTIPART_BODY_MAX_BYTES).toBe(SBOM_BODY_MAX_BYTES + 256 * KiB);
    expect(DT_JSON_BODY_MAX_BYTES).toBe(48 * MiB);
    expect(DT_MAX_PARTS).toBe(32);
    expect(DT_MAX_PART_HEADER_BYTES).toBe(8 * KiB);
    expect(DT_MAX_FIELD_BYTES).toBe(16 * KiB);
  });

  it('reads bom and optional metadata fields, trimming and defaulting autoCreate to false', async () => {
    const body = multipartBody(B, [
      {
        headers: ['Content-Disposition: form-data; name="project"'],
        body: '  0190a6c2-0000-7000-8000-000000000001  ',
      },
      {
        headers: ['Content-Disposition: form-data; name="projectName"'],
        body: '  acme/shop  ',
      },
      {
        headers: ['Content-Disposition: form-data; name="projectVersion"'],
        body: '  1.4.0  ',
      },
      {
        headers: ['Content-Disposition: form-data; name="autoCreate"'],
        body: ' TRUE ',
      },
      {
        headers: [
          'Content-Disposition: form-data; name="bom"; filename="bom.json"',
          'Content-Type: application/json',
        ],
        body: '{"bomFormat":"CycloneDX"}',
      },
    ]);

    const parsed = await readMultipartBom(chunks(body.subarray(0, 40), body.subarray(40)), {
      boundary: B,
      gzip: false,
    });
    expect(parsed).toEqual({
      project: '0190a6c2-0000-7000-8000-000000000001',
      projectName: 'acme/shop',
      projectVersion: '1.4.0',
      autoCreate: true,
      bomText: '{"bomFormat":"CycloneDX"}',
    });
  });

  it('treats blank metadata fields as undefined and supports false/blank autoCreate', async () => {
    const body = multipartBody(B, [
      { headers: ['Content-Disposition: form-data; name="project"'], body: '   ' },
      { headers: ['Content-Disposition: form-data; name="projectName"'], body: '' },
      { headers: ['Content-Disposition: form-data; name="projectVersion"'], body: '\t' },
      { headers: ['Content-Disposition: form-data; name="autoCreate"'], body: '  ' },
      { headers: ['Content-Disposition: form-data; name=bom'], body: '{}' },
    ]);
    expect(await readMultipartBom(chunks(body), { boundary: B, gzip: false })).toEqual({
      project: undefined,
      projectName: undefined,
      projectVersion: undefined,
      autoCreate: false,
      bomText: '{}',
    });

    const bodyFalse = multipartBody(B, [
      { headers: ['Content-Disposition: form-data; name="autoCreate"'], body: 'FaLsE' },
      { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
    ]);
    expect(
      (await readMultipartBom(chunks(bodyFalse), { boundary: B, gzip: false })).autoCreate,
    ).toBe(false);
  });

  it('ignores unknown optional DT fields, including repeated ones, after size and UTF-8 checks', async () => {
    const body = multipartBody(B, [
      { headers: ['Content-Disposition: form-data; name="parentName"'], body: 'parent' },
      { headers: ['Content-Disposition: form-data; name="parentVersion"'], body: '1.0.0' },
      { headers: ['Content-Disposition: form-data; name="parentUUID"'], body: 'uuid' },
      { headers: ['Content-Disposition: form-data; name="isLatest"'], body: 'true' },
      { headers: ['Content-Disposition: form-data; name="projectTags"'], body: 'tag-a' },
      { headers: ['Content-Disposition: form-data; name="projectTags"'], body: 'tag-b' },
      { headers: ['Content-Disposition: form-data; name="bom"'], body: '{"a":1}' },
    ]);
    expect(await readMultipartBom(chunks(body), { boundary: B, gzip: false })).toEqual({
      project: undefined,
      projectName: undefined,
      projectVersion: undefined,
      autoCreate: false,
      bomText: '{"a":1}',
    });
  });

  it('supports gzipped multipart bodies, preamble, epilogue, LWSP, folded headers, and binary transfer encoding', async () => {
    const raw = Buffer.concat([
      Buffer.from('preamble before boundary\r\n'),
      Buffer.from(
        `--${B} \t\r\n` +
          'CONTENT-DISPOSITION: FORM-DATA;\r\n NAME="bom";\r\n\tfilename="a;name=\\"fake\\""\r\n' +
          'Content-Transfer-Encoding: BINARY\r\n\r\n',
      ),
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from(`{"note":"\\r\\n--${B}not-a-boundary\\r\\n--${B}--still-body"}`),
      Buffer.from(`\r\n--${B}-- \t\r\nepilogue`),
    ]);
    const parsed = await readMultipartBom(chunks(gzipSync(raw)), { boundary: B, gzip: true });
    expect(parsed.bomText).toBe(`{"note":"\\r\\n--${B}not-a-boundary\\r\\n--${B}--still-body"}`);

    // Real embedded CRLF + --boundary + extra text inside part body must not split prematurely
    const embeddedBoundary = multipartBody(
      B,
      [
        {
          headers: ['Content-Disposition: form-data; name="bom"'],
          body: `{"a":"\r\n--${B}extra\r\n--${B}--extra"}`,
        },
      ],
      { trailingCrlf: false },
    );
    const parsedEmbedded = await readMultipartBom(chunks(embeddedBoundary), {
      boundary: B,
      gzip: false,
    });
    expect(parsedEmbedded.bomText).toBe(`{"a":"\r\n--${B}extra\r\n--${B}--extra"}`);

    for (const cte of ['7bit', '8bit', 'binary']) {
      const cteBody = multipartBody(B, [
        {
          headers: [
            'Content-Disposition: form-data; name="bom"',
            `Content-Transfer-Encoding: ${cte}`,
          ],
          body: '{}',
        },
      ]);
      expect((await readMultipartBom(chunks(cteBody), { boundary: B, gzip: false })).bomText).toBe(
        '{}',
      );
    }
  });

  it('returns empty bomText when bom part is present with 0 bytes', async () => {
    const body = multipartBody(B, [
      { headers: ['Content-Disposition: form-data; name="bom"'], body: '' },
    ]);
    expect((await readMultipartBom(chunks(body), { boundary: B, gzip: false })).bomText).toBe('');
  });

  it('refuses oversized body, gzip bomb, invalid gzip, and client abort', async () => {
    const body = multipartBody(B, [
      { headers: ['Content-Disposition: form-data; name="bom"'], body: 'x'.repeat(100) },
    ]);
    expect(
      await refused(() =>
        readMultipartBom(chunks(body), { boundary: B, gzip: false, maxBodyBytes: 50 }),
      ),
    ).toMatchObject({ status: 413, code: 'SBOM_TOO_LARGE' });

    const bomb = gzipSync(
      multipartBody(B, [
        { headers: ['Content-Disposition: form-data; name="bom"'], body: ' '.repeat(10_000) },
      ]),
    );
    expect(
      await refused(() =>
        readMultipartBom(chunks(bomb), { boundary: B, gzip: true, maxBodyBytes: 1_000 }),
      ),
    ).toMatchObject({ status: 413, code: 'SBOM_TOO_LARGE' });

    expect(
      await refused(() =>
        readMultipartBom(chunks(Buffer.from('not-gzip')), { boundary: B, gzip: true }),
      ),
    ).toMatchObject({ status: 422, code: 'SBOM_INVALID' });

    async function* aborted(): AsyncIterable<Buffer> {
      yield Buffer.from(`--${B}\r\n`);
      throw Object.assign(new Error('reset'), { code: 'ECONNRESET' });
    }
    expect(
      await refused(() => readMultipartBom(aborted(), { boundary: B, gzip: false })),
    ).toMatchObject({
      status: 499,
      code: 'CLIENT_ABORTED',
    });
  });

  it('refuses bom part over maxBomBytes with 413 and gzipped/non-UTF-8 bom with 422 SBOM_INVALID', async () => {
    const bigBom = multipartBody(B, [
      { headers: ['Content-Disposition: form-data; name="bom"'], body: 'x'.repeat(51) },
    ]);
    expect(
      await refused(() =>
        readMultipartBom(chunks(bigBom), {
          boundary: B,
          gzip: false,
          maxBodyBytes: 1_000,
          maxBomBytes: 50,
        }),
      ),
    ).toMatchObject({ status: 413, code: 'SBOM_TOO_LARGE' });

    const gzipBom = multipartBody(B, [
      {
        headers: ['Content-Disposition: form-data; name="bom"'],
        body: gzipSync(Buffer.from('{}')),
      },
    ]);
    expect(
      await refused(() => readMultipartBom(chunks(gzipBom), { boundary: B, gzip: false })),
    ).toMatchObject({
      status: 422,
      code: 'SBOM_INVALID',
      detail: 'The bom file is gzip. Send the plain JSON SBOM in the bom field.',
    });

    const badUtf8Bom = multipartBody(B, [
      {
        headers: ['Content-Disposition: form-data; name="bom"'],
        body: Buffer.from([0x7b, 0xe9, 0x7d]),
      },
    ]);
    expect(
      await refused(() => readMultipartBom(chunks(badUtf8Bom), { boundary: B, gzip: false })),
    ).toMatchObject({ status: 422, code: 'SBOM_INVALID' });
  });

  it('refuses missing bom, duplicates, bad autoCreate, oversize metadata, NUL, and malformed multipart', async () => {
    const cases: {
      name: string;
      buf: Buffer;
      opts?: { maxParts?: number; maxFieldBytes?: number; maxPartHeaderBytes?: number };
    }[] = [
      { name: 'empty multipart', buf: Buffer.from(`--${B}--\r\n`) },
      {
        name: 'missing bom part',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="projectName"'], body: 'shop' },
        ]),
      },
      {
        name: 'duplicate bom',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'duplicate known field project even when first is blank',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="project"'], body: ' ' },
          { headers: ['Content-Disposition: form-data; name="project"'], body: 'abc' },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'duplicate known field projectName',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="projectName"'], body: 'shop-a' },
          { headers: ['Content-Disposition: form-data; name="projectName"'], body: 'shop-b' },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'invalid autoCreate value',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="autoCreate"'], body: 'yes' },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'NUL in project field',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="project"'], body: 'a\0b' },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'non-UTF-8 metadata field',
        buf: multipartBody(B, [
          {
            headers: ['Content-Disposition: form-data; name="projectName"'],
            body: Buffer.from([0xff, 0xfe]),
          },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'metadata field over maxFieldBytes',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="projectName"'], body: 'a'.repeat(21) },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
        opts: { maxFieldBytes: 20 },
      },
      {
        name: 'unknown field over maxFieldBytes',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="parentName"'], body: 'a'.repeat(21) },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
        opts: { maxFieldBytes: 20 },
      },
      {
        name: 'unsupported Content-Transfer-Encoding',
        buf: multipartBody(B, [
          {
            headers: [
              'Content-Disposition: form-data; name="bom"',
              'Content-Transfer-Encoding: base64',
            ],
            body: 'e30=',
          },
        ]),
      },
      {
        name: 'missing Content-Disposition',
        buf: multipartBody(B, [{ headers: ['Content-Type: application/json'], body: '{}' }]),
      },
      {
        name: 'wrong disposition type',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: attachment; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'missing name parameter (only inside quoted filename)',
        buf: multipartBody(B, [
          {
            headers: ['Content-Disposition: form-data; filename="x;name=\\"bom\\""'],
            body: '{}',
          },
        ]),
      },
      {
        name: 'duplicate name parameter',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="a"; name="bom"'], body: '{}' },
        ]),
      },
      {
        name: 'empty name parameter',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name=""'], body: '{}' },
        ]),
      },
      {
        name: 'too many parts',
        buf: multipartBody(B, [
          { headers: ['Content-Disposition: form-data; name="a"'], body: '1' },
          { headers: ['Content-Disposition: form-data; name="b"'], body: '2' },
          { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
        ]),
        opts: { maxParts: 2 },
      },
      {
        name: 'part headers over maxPartHeaderBytes',
        buf: multipartBody(B, [
          {
            headers: ['Content-Disposition: form-data; name="bom"', `X-Long: ${'a'.repeat(100)}`],
            body: '{}',
          },
        ]),
        opts: { maxPartHeaderBytes: 80 },
      },
      {
        name: 'missing closing boundary',
        buf: Buffer.from(`--${B}\r\nContent-Disposition: form-data; name="bom"\r\n\r\n{}`),
      },
      {
        name: 'LF-only boundaries',
        buf: Buffer.from(`--${B}\nContent-Disposition: form-data; name="bom"\n\n{}\n--${B}--\n`),
      },
      {
        name: 'missing blank line after headers',
        buf: Buffer.from(`--${B}\r\nContent-Disposition: form-data; name="bom"\r\n--${B}--\r\n`),
      },
      {
        name: 'no boundary at all',
        buf: Buffer.from('not multipart'),
      },
    ];

    for (const c of cases) {
      expect(
        await refused(() =>
          readMultipartBom(chunks(c.buf), { boundary: B, gzip: false, ...c.opts }),
        ),
        c.name,
      ).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    }
  });

  it('accepts exact maxPartHeaderBytes, maxFieldBytes, and maxParts boundaries and rejects one over', async () => {
    const header = 'Content-Disposition: form-data; name="bom"';
    const okHeaderBody = multipartBody(B, [{ headers: [header], body: '{}' }]);
    expect(
      (
        await readMultipartBom(chunks(okHeaderBody), {
          boundary: B,
          gzip: false,
          maxPartHeaderBytes: header.length,
        })
      ).bomText,
    ).toBe('{}');
    expect(
      await refused(() =>
        readMultipartBom(chunks(okHeaderBody), {
          boundary: B,
          gzip: false,
          maxPartHeaderBytes: header.length - 1,
        }),
      ),
    ).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });

    const twoParts = multipartBody(B, [
      { headers: ['Content-Disposition: form-data; name="projectName"'], body: '12345' },
      { headers: ['Content-Disposition: form-data; name="bom"'], body: '{}' },
    ]);
    expect(
      await readMultipartBom(chunks(twoParts), {
        boundary: B,
        gzip: false,
        maxParts: 2,
        maxFieldBytes: 5,
      }),
    ).toMatchObject({ projectName: '12345', bomText: '{}' });
  });
});

describe('decodeBomBase64', () => {
  it('decodes valid base64 with 0, 1, or 2 padding characters and MIME whitespace', () => {
    expect(decodeBomBase64(Buffer.from('abc').toString('base64')).toString('utf8')).toBe('abc');
    expect(decodeBomBase64(Buffer.from('ab').toString('base64')).toString('utf8')).toBe('ab');
    expect(decodeBomBase64(Buffer.from('a').toString('base64')).toString('utf8')).toBe('a');

    const raw = '{"bomFormat":"CycloneDX","components":[]}';
    const b64 = Buffer.from(raw, 'utf8').toString('base64');
    const wrapped = ` \r\n${b64.slice(0, 12)}\r\n\t${b64.slice(12, 24)} ${b64.slice(24)}\n`;
    expect(decodeBomBase64(wrapped).toString('utf8')).toBe(raw);
  });

  it('allocates an exact-sized backing ArrayBuffer for whitespace-padded base64', () => {
    const raw = Buffer.from('a'.repeat(20_000));
    const padded = `${' \r\n'.repeat(5_000)}${raw.toString('base64')}`;
    const decoded = decodeBomBase64(padded);
    expect(decoded.equals(raw)).toBe(true);
    expect(decoded.buffer.byteLength).toBe(raw.length);
  });

  it('accepts canonical padding bits and rejects non-zero trailing padding bits', async () => {
    expect(decodeBomBase64('QQ==').equals(Buffer.from([0x41]))).toBe(true);
    expect(decodeBomBase64('YWI=').equals(Buffer.from([0x61, 0x62]))).toBe(true);
    expect(decodeBomBase64('/w==').equals(Buffer.from([0xff]))).toBe(true);
    expect(decodeBomBase64('//8=').equals(Buffer.from([0xff, 0xff]))).toBe(true);

    for (const nonCanonical of ['QR==', 'YWK=', '//==', '///=']) {
      expect(await refused(() => decodeBomBase64(nonCanonical)), nonCanonical).toMatchObject({
        status: 422,
        code: 'SBOM_INVALID',
      });
    }
  });

  it('refuses invalid base64 with 422 SBOM_INVALID', async () => {
    for (const bad of [
      '',
      '   \r\n\t',
      'abc',
      'ab_d',
      'ab-d',
      'a!cd',
      'QQ=A',
      '====',
      'A===',
      'QQ==\x0b',
    ]) {
      expect(await refused(() => decodeBomBase64(bad)), JSON.stringify(bad)).toMatchObject({
        status: 422,
        code: 'SBOM_INVALID',
      });
    }
  });

  it('refuses payloads whose decoded byte length exceeds maxBytes with 413 SBOM_TOO_LARGE', async () => {
    const exact1 = Buffer.from('a').toString('base64'); // 'YQ==' -> 1 byte
    expect(decodeBomBase64(exact1, 1).equals(Buffer.from('a'))).toBe(true);
    expect(await refused(() => decodeBomBase64(exact1, 0))).toMatchObject({
      status: 413,
      code: 'SBOM_TOO_LARGE',
    });

    const exact2 = Buffer.from('ab').toString('base64'); // 'YWI=' -> 2 bytes
    expect(decodeBomBase64(exact2, 2).equals(Buffer.from('ab'))).toBe(true);
    expect(await refused(() => decodeBomBase64(exact2, 1))).toMatchObject({
      status: 413,
      code: 'SBOM_TOO_LARGE',
    });

    const exact3 = Buffer.from('abc').toString('base64'); // 'YWJj' -> 3 bytes
    expect(decodeBomBase64(exact3, 3).equals(Buffer.from('abc'))).toBe(true);
    expect(await refused(() => decodeBomBase64(exact3, 2))).toMatchObject({
      status: 413,
      code: 'SBOM_TOO_LARGE',
    });
  });
});

describe('readJsonBom', () => {
  it('decodes a valid JSON BOM envelope with optional metadata and ignores unknown fields', async () => {
    const sbom = '{"bomFormat":"CycloneDX"}';
    const payload = JSON.stringify({
      project: ' 0190a6c2-0000-7000-8000-000000000001 ',
      projectName: ' acme/shop ',
      projectVersion: ' 1.4.0 ',
      autoCreate: true,
      bom: Buffer.from(sbom, 'utf8').toString('base64'),
      parentName: 'ignored',
      parentVersion: '1.0.0',
      parentUUID: 'ignored',
      isLatest: true,
      projectTags: [{ name: 'api' }],
    });

    expect(
      await readJsonBom(chunks(Buffer.from(payload.slice(0, 20)), Buffer.from(payload.slice(20))), {
        gzip: false,
      }),
    ).toEqual({
      project: '0190a6c2-0000-7000-8000-000000000001',
      projectName: 'acme/shop',
      projectVersion: '1.4.0',
      autoCreate: true,
      bomText: sbom,
    });
  });

  it('supports null/omitted/blank metadata, UTF-8 BOM inside decoded bom, and gzipped outer body', async () => {
    const sbomWithBom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{}')]);
    const json = JSON.stringify({
      project: null,
      projectName: '   ',
      projectVersion: undefined,
      autoCreate: null,
      bom: sbomWithBom.toString('base64'),
    });
    expect(await readJsonBom(chunks(gzipSync(Buffer.from(json))), { gzip: true })).toEqual({
      project: undefined,
      projectName: undefined,
      projectVersion: undefined,
      autoCreate: false,
      bomText: '{}',
    });
  });

  it('refuses oversized outer body, gzip bomb, invalid gzip, and client abort', async () => {
    const json = JSON.stringify({ bom: Buffer.from('{}').toString('base64') });
    expect(
      await refused(() =>
        readJsonBom(chunks(Buffer.from(json)), { gzip: false, maxBodyBytes: 10 }),
      ),
    ).toMatchObject({ status: 413, code: 'SBOM_TOO_LARGE' });

    const bomb = gzipSync(
      Buffer.from(JSON.stringify({ bom: Buffer.from('a'.repeat(5000)).toString('base64') })),
    );
    expect(
      await refused(() => readJsonBom(chunks(bomb), { gzip: true, maxBodyBytes: 500 })),
    ).toMatchObject({ status: 413, code: 'SBOM_TOO_LARGE' });

    expect(
      await refused(() => readJsonBom(chunks(Buffer.from('not-gzip')), { gzip: true })),
    ).toMatchObject({ status: 422, code: 'SBOM_INVALID' });

    async function* aborted(): AsyncIterable<Buffer> {
      yield Buffer.from('{');
      throw Object.assign(new Error('aborted'), { code: 'ECONNRESET' });
    }
    expect(await refused(() => readJsonBom(aborted(), { gzip: false }))).toMatchObject({
      status: 499,
      code: 'CLIENT_ABORTED',
    });
  });

  it('refuses invalid UTF-8, invalid JSON, non-object JSON, and bad field types/characters with 422 VALIDATION_FAILED', async () => {
    const badBodies: Buffer[] = [
      Buffer.from([0x7b, 0xff, 0x7d]),
      Buffer.from('{invalid'),
      Buffer.from('[]'),
      Buffer.from('null'),
      Buffer.from('"string"'),
      Buffer.from('123'),
      Buffer.from(JSON.stringify({ project: 123, bom: 'e30=' })),
      Buffer.from(JSON.stringify({ projectName: true, bom: 'e30=' })),
      Buffer.from(JSON.stringify({ projectVersion: {}, bom: 'e30=' })),
      Buffer.from(JSON.stringify({ autoCreate: 'true', bom: 'e30=' })),
      Buffer.from(JSON.stringify({ project: 'a\u0000b', bom: 'e30=' })),
      Buffer.from('{"project":"a\\ud800b","bom":"e30="}'),
      Buffer.from(JSON.stringify({ projectName: 'a' })),
      Buffer.from(JSON.stringify({ bom: 42 })),
    ];

    for (const buf of badBodies) {
      expect(
        await refused(() => readJsonBom(chunks(buf), { gzip: false })),
        buf.toString(),
      ).toMatchObject({
        status: 422,
        code: 'VALIDATION_FAILED',
      });
    }
  });

  it('refuses empty, non-base64, oversized, non-UTF-8, and gzipped decoded bom fields', async () => {
    expect(
      await refused(() =>
        readJsonBom(chunks(Buffer.from(JSON.stringify({ bom: '' }))), { gzip: false }),
      ),
    ).toMatchObject({ status: 422, code: 'SBOM_INVALID' });

    expect(
      await refused(() =>
        readJsonBom(chunks(Buffer.from(JSON.stringify({ bom: 'not!b64!' }))), { gzip: false }),
      ),
    ).toMatchObject({ status: 422, code: 'SBOM_INVALID' });

    const tooBig = Buffer.from('a'.repeat(51)).toString('base64');
    expect(
      await refused(() =>
        readJsonBom(chunks(Buffer.from(JSON.stringify({ bom: tooBig }))), {
          gzip: false,
          maxBomBytes: 50,
        }),
      ),
    ).toMatchObject({ status: 413, code: 'SBOM_TOO_LARGE' });

    const badUtf8 = Buffer.from([0x7b, 0xe9, 0x7d]).toString('base64');
    expect(
      await refused(() =>
        readJsonBom(chunks(Buffer.from(JSON.stringify({ bom: badUtf8 }))), { gzip: false }),
      ),
    ).toMatchObject({ status: 422, code: 'SBOM_INVALID' });

    const gzipBom = gzipSync(Buffer.from('{}')).toString('base64');
    expect(
      await refused(() =>
        readJsonBom(chunks(Buffer.from(JSON.stringify({ bom: gzipBom }))), { gzip: false }),
      ),
    ).toMatchObject({
      status: 422,
      code: 'SBOM_INVALID',
      detail: 'The decoded bom is gzip. Send the plain JSON SBOM encoded in base64.',
    });
  });
});
