/**
 * Bounded zero-dependency readers for Dependency-Track compatible BOM uploads:
 * RFC 7578 `multipart/form-data` and base64-wrapped JSON envelopes.
 */
import { isStorableText } from '../audit/canonical';
import { validationFailed } from '../http/problem';
import { hasNoNul, NUL_MESSAGE, SURROGATE_MESSAGE } from '../http/schemas';
import { decodeSbomUtf8 } from './ingest';
import { inflate, readBody, SBOM_BODY_MAX_BYTES, sbomInvalid, sbomTooLarge } from './upload';

export const DT_MULTIPART_BODY_MAX_BYTES = SBOM_BODY_MAX_BYTES + 256 * 1024;
export const DT_JSON_BODY_MAX_BYTES = 48 * 1024 * 1024;
export const DT_MAX_PARTS = 32;
export const DT_MAX_PART_HEADER_BYTES = 8 * 1024;
export const DT_MAX_FIELD_BYTES = 16 * 1024;

export interface DtBomPayload {
  project: string | undefined;
  projectName: string | undefined;
  projectVersion: string | undefined;
  autoCreate: boolean;
  bomText: string;
}

const HTTP_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const UNQUOTED_BOUNDARY = /^[0-9A-Za-z!#$%&'()*+,\-./:=?^_`|~]+$/;
const BOUNDARY_MAX_CHARS = 70;
const CRLF_CRLF = Buffer.from('\r\n\r\n', 'ascii');
const KNOWN_META_FIELDS = new Set(['project', 'projectName', 'projectVersion', 'autoCreate']);
const ALLOWED_TRANSFER_ENCODINGS = new Set(['binary', '8bit', '7bit']);

interface MediaParam {
  name: string;
  value: string;
  quoted: boolean;
}

function isOws(code: number): boolean {
  return code === 0x20 || code === 0x09;
}

function skipOws(input: string, start: number): number {
  let pos = start;
  while (pos < input.length && isOws(input.charCodeAt(pos))) pos += 1;
  return pos;
}

function trimEndOws(input: string): string {
  let end = input.length;
  while (end > 0 && isOws(input.charCodeAt(end - 1))) end -= 1;
  return input.slice(0, end);
}

function readQuotedParamValue(
  input: string,
  start: number,
): { value: string; nextPos: number } | null {
  let pos = start;
  let value = '';
  let closed = false;
  while (pos < input.length) {
    const ch = input.charCodeAt(pos);
    if (ch === 0x22) {
      pos += 1;
      closed = true;
      break;
    }
    if (ch === 0x5c) {
      pos += 1;
      if (pos >= input.length) return null;
    }
    value += input.charAt(pos);
    pos += 1;
  }
  if (!closed) return null;
  pos = skipOws(input, pos);
  if (pos < input.length) {
    if (input.charCodeAt(pos) !== 0x3b) return null;
    pos += 1;
  }
  return { value, nextPos: pos };
}

function readParamName(input: string, start: number): { name: string; valueStart: number } | null {
  let pos = start;
  while (pos < input.length) {
    const ch = input.charCodeAt(pos);
    if (ch === 0x3d || ch === 0x3b || isOws(ch)) break;
    pos += 1;
  }
  if (pos >= input.length || input.charCodeAt(pos) !== 0x3d) return null;
  const rawName = input.slice(start, pos);
  if (!HTTP_TOKEN.test(rawName)) return null;
  return { name: rawName.toLowerCase(), valueStart: pos + 1 };
}

function readParamValue(
  input: string,
  pos: number,
): { value: string; quoted: boolean; nextPos: number } | null {
  if (pos < input.length && input.charCodeAt(pos) === 0x22) {
    const quoted = readQuotedParamValue(input, pos + 1);
    return quoted === null ? null : { value: quoted.value, quoted: true, nextPos: quoted.nextPos };
  }
  const semi = input.indexOf(';', pos);
  const raw = semi === -1 ? input.slice(pos) : input.slice(pos, semi);
  return {
    value: trimEndOws(raw),
    quoted: false,
    nextPos: semi === -1 ? input.length : semi + 1,
  };
}

/**
 * Parses semicolon-separated header parameters (`name=token` or `name="quoted"`), unescaping
 * `\"` / `\\` inside quoted strings so semicolons inside quotes never split parameters.
 */
function parseMediaParams(input: string, start: number): MediaParam[] | null {
  const params: MediaParam[] = [];
  let pos = start;
  while (pos < input.length) {
    pos = skipOws(input, pos);
    if (pos >= input.length) break;
    if (input.charCodeAt(pos) === 0x3b) {
      pos += 1;
      continue;
    }
    const parsedName = readParamName(input, pos);
    if (parsedName === null) return null;
    const parsedVal = readParamValue(input, parsedName.valueStart);
    if (parsedVal === null) return null;
    pos = parsedVal.nextPos;
    params.push({ name: parsedName.name, value: parsedVal.value, quoted: parsedVal.quoted });
  }
  return params;
}

function isValidBoundary(value: string, quoted: boolean): boolean {
  if (value.length === 0 || value.length > BOUNDARY_MAX_CHARS) return false;
  if (!quoted) return UNQUOTED_BOUNDARY.test(value);
  if (value.endsWith(' ')) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return false;
  }
  return true;
}

/**
 * Extracts and validates an RFC 2046 / RFC 7578 `multipart/form-data` boundary from `Content-Type`.
 * Returns `null` when the media type is not `multipart/form-data` or the boundary is missing,
 * duplicated, malformed, over 70 characters, or violates RFC 2046 character/trailing-space rules.
 */
export function parseMultipartBoundary(contentType: string | undefined): string | null {
  if (contentType === undefined) return null;
  const semi = contentType.indexOf(';');
  const mediaType = (semi === -1 ? contentType : contentType.slice(0, semi)).trim().toLowerCase();
  if (mediaType !== 'multipart/form-data' || semi === -1) return null;

  const params = parseMediaParams(contentType, semi + 1);
  if (params === null) return null;

  let boundary: string | null = null;
  for (const param of params) {
    if (param.name !== 'boundary') continue;
    if (boundary !== null) return null;
    if (!isValidBoundary(param.value, param.quoted)) return null;
    boundary = param.value;
  }
  return boundary;
}

function checkStorable(path: string, value: string): void {
  if (!hasNoNul(value)) throw validationFailed([{ path, message: NUL_MESSAGE }]);
  if (!isStorableText(value)) throw validationFailed([{ path, message: SURROGATE_MESSAGE }]);
}

function invalidBody(message: string): never {
  throw validationFailed([{ path: 'body', message }]);
}

type BoundaryMatch = { kind: 'part'; nextOffset: number } | { kind: 'close' };

function inspectBoundaryAt(buf: Buffer, afterDashBoundary: number): BoundaryMatch | null {
  let pos = afterDashBoundary;
  if (buf[pos] === 0x2d && buf[pos + 1] === 0x2d) {
    pos += 2;
    while (pos < buf.length && (buf[pos] === 0x20 || buf[pos] === 0x09)) pos += 1;
    if (pos === buf.length || (buf[pos] === 0x0d && buf[pos + 1] === 0x0a)) {
      return { kind: 'close' };
    }
    return null;
  }
  while (pos < buf.length && (buf[pos] === 0x20 || buf[pos] === 0x09)) pos += 1;
  if (buf[pos] === 0x0d && buf[pos + 1] === 0x0a) {
    return { kind: 'part', nextOffset: pos + 2 };
  }
  return null;
}

function findFirstBoundary(
  buf: Buffer,
  dashBoundary: Buffer,
  crlfDashBoundary: Buffer,
): BoundaryMatch {
  if (
    buf.length >= dashBoundary.length &&
    buf.subarray(0, dashBoundary.length).equals(dashBoundary)
  ) {
    const atStart = inspectBoundaryAt(buf, dashBoundary.length);
    if (atStart !== null) return atStart;
  }
  let searchPos = 0;
  while (true) {
    const idx = buf.indexOf(crlfDashBoundary, searchPos);
    if (idx === -1) invalidBody('Malformed multipart/form-data body: missing boundary');
    const match = inspectBoundaryAt(buf, idx + crlfDashBoundary.length);
    if (match !== null) return match;
    searchPos = idx + 1;
  }
}

function findNextBoundary(
  buf: Buffer,
  crlfDashBoundary: Buffer,
  from: number,
): { boundaryIdx: number; match: BoundaryMatch } {
  let searchPos = from;
  while (true) {
    const idx = buf.indexOf(crlfDashBoundary, searchPos);
    if (idx === -1) invalidBody('Malformed multipart/form-data body: missing closing boundary');
    const match = inspectBoundaryAt(buf, idx + crlfDashBoundary.length);
    if (match !== null) return { boundaryIdx: idx, match };
    searchPos = idx + 1;
  }
}

function parseContentDispositionName(value: string): string {
  const semi = value.indexOf(';');
  const kind = (semi === -1 ? value : value.slice(0, semi)).trim().toLowerCase();
  if (kind !== 'form-data' || semi === -1) {
    invalidBody('Multipart part Content-Disposition must be form-data');
  }
  const params = parseMediaParams(value, semi + 1);
  if (params === null) invalidBody('Malformed multipart Content-Disposition header');

  let fieldName: string | undefined;
  for (const param of params) {
    if (param.name !== 'name') continue;
    if (fieldName !== undefined) invalidBody('Duplicate name parameter in Content-Disposition');
    if (!param.quoted && !HTTP_TOKEN.test(param.value)) {
      invalidBody('Invalid name parameter in Content-Disposition');
    }
    if (param.value === '' || !isStorableText(param.value)) {
      invalidBody('Invalid name parameter in Content-Disposition');
    }
    fieldName = param.value;
  }
  if (fieldName === undefined) invalidBody('Missing name parameter in Content-Disposition');
  return fieldName;
}

function unfoldHeaderLines(headerText: string): string[] {
  const lines: string[] = [];
  for (const rawLine of headerText.split('\r\n')) {
    if (rawLine.includes('\r') || rawLine.includes('\n')) {
      invalidBody('Malformed multipart header line');
    }
    if (rawLine.startsWith(' ') || rawLine.startsWith('\t')) {
      const prev = lines.at(-1);
      if (prev === undefined) invalidBody('Malformed multipart header folding');
      lines[lines.length - 1] = `${prev} ${rawLine.trim()}`;
    } else {
      lines.push(rawLine);
    }
  }
  return lines;
}

function parseHeaderLine(line: string): { lower: string; value: string } {
  const colon = line.indexOf(':');
  if (colon <= 0) invalidBody('Malformed multipart header line');
  const headerName = line.slice(0, colon);
  if (!HTTP_TOKEN.test(headerName)) invalidBody('Malformed multipart header name');
  return { lower: headerName.toLowerCase(), value: line.slice(colon + 1).trim() };
}

function decodeHeaderText(headerBytes: Buffer): string {
  let headerText: string;
  try {
    headerText = new TextDecoder('utf-8', { fatal: true }).decode(headerBytes);
  } catch {
    invalidBody('Multipart part headers must be UTF-8');
  }
  if (!hasNoNul(headerText)) throw validationFailed([{ path: 'body', message: NUL_MESSAGE }]);
  return headerText;
}

function parsePartHeaderName(headerBytes: Buffer): string {
  const headerText = decodeHeaderText(headerBytes);
  let fieldName: string | undefined;
  let sawTransferEncoding = false;
  for (const line of unfoldHeaderLines(headerText)) {
    const { lower, value } = parseHeaderLine(line);
    if (lower === 'content-disposition') {
      if (fieldName !== undefined) invalidBody('Duplicate Content-Disposition header');
      fieldName = parseContentDispositionName(value);
    } else if (lower === 'content-transfer-encoding') {
      if (sawTransferEncoding) invalidBody('Duplicate Content-Transfer-Encoding header');
      sawTransferEncoding = true;
      if (!ALLOWED_TRANSFER_ENCODINGS.has(value.toLowerCase())) {
        invalidBody(`Unsupported Content-Transfer-Encoding: ${value}`);
      }
    }
  }
  if (fieldName === undefined) invalidBody('Missing Content-Disposition header in multipart part');
  return fieldName;
}

function decodeTextField(partBody: Buffer, fieldName: string, maxFieldBytes: number): string {
  if (partBody.length > maxFieldBytes) {
    throw validationFailed([
      { path: `body.${fieldName}`, message: `Form field exceeds ${maxFieldBytes} bytes` },
    ]);
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(partBody);
  } catch {
    throw validationFailed([{ path: `body.${fieldName}`, message: 'Form field must be UTF-8' }]);
  }
  return text;
}

function parseAutoCreateText(trimmed: string): boolean {
  if (trimmed === '') return false;
  const lower = trimmed.toLowerCase();
  if (lower === 'true') return true;
  if (lower === 'false') return false;
  throw validationFailed([
    { path: 'body.autoCreate', message: 'autoCreate must be "true" or "false"' },
  ]);
}

interface MultipartAccum {
  meta: Map<string, string>;
  bomText: string | undefined;
}

function recordMultipartPart(
  partBytes: Buffer,
  limits: { maxPartHeaderBytes: number; maxBomBytes: number; maxFieldBytes: number },
  acc: MultipartAccum,
): void {
  const sep = partBytes.subarray(0, limits.maxPartHeaderBytes + 4).indexOf(CRLF_CRLF);
  if (sep === -1) {
    invalidBody('Multipart part headers are missing or exceed the header size limit');
  }
  const fieldName = parsePartHeaderName(partBytes.subarray(0, sep));
  const partBody = partBytes.subarray(sep + 4);

  if (fieldName === 'bom') {
    if (acc.bomText !== undefined) {
      throw validationFailed([{ path: 'body.bom', message: 'Duplicate form field "bom"' }]);
    }
    if (partBody.length > limits.maxBomBytes) {
      throw sbomTooLarge(`The SBOM is larger than ${limits.maxBomBytes} bytes.`);
    }
    acc.bomText = decodeSbomUtf8(partBody, {
      gzipHint: 'The bom file is gzip. Send the plain JSON SBOM in the bom field.',
    });
    return;
  }

  const text = decodeTextField(partBody, fieldName, limits.maxFieldBytes);
  if (!KNOWN_META_FIELDS.has(fieldName)) return;
  if (acc.meta.has(fieldName)) {
    throw validationFailed([
      { path: `body.${fieldName}`, message: `Duplicate form field "${fieldName}"` },
    ]);
  }
  checkStorable(`body.${fieldName}`, text);
  acc.meta.set(fieldName, text.trim());
}

/**
 * Reads and validates an RFC 7578 `multipart/form-data` Dependency-Track BOM upload stream with
 * strict bounds on total body size, part count, part headers, metadata field sizes, and `bom` size.
 */
export async function readMultipartBom(
  body: AsyncIterable<Buffer>,
  opts: {
    boundary: string;
    gzip: boolean;
    maxBodyBytes?: number;
    maxBomBytes?: number;
    maxParts?: number;
    maxFieldBytes?: number;
    maxPartHeaderBytes?: number;
  },
): Promise<DtBomPayload> {
  const maxBodyBytes = opts.maxBodyBytes ?? DT_MULTIPART_BODY_MAX_BYTES;
  const maxParts = opts.maxParts ?? DT_MAX_PARTS;
  const limits = {
    maxBomBytes: opts.maxBomBytes ?? SBOM_BODY_MAX_BYTES,
    maxFieldBytes: opts.maxFieldBytes ?? DT_MAX_FIELD_BYTES,
    maxPartHeaderBytes: opts.maxPartHeaderBytes ?? DT_MAX_PART_HEADER_BYTES,
  };

  const sent = await readBody(body, maxBodyBytes);
  const buf = opts.gzip ? await inflate(sent, maxBodyBytes) : sent;
  if (buf.length > maxBodyBytes) {
    throw sbomTooLarge(`The body is larger than ${maxBodyBytes} bytes.`);
  }

  const dashBoundary = Buffer.from(`--${opts.boundary}`, 'ascii');
  const crlfDashBoundary = Buffer.from(`\r\n--${opts.boundary}`, 'ascii');
  const first = findFirstBoundary(buf, dashBoundary, crlfDashBoundary);

  const acc: MultipartAccum = { meta: new Map(), bomText: undefined };
  let partCount = 0;
  let cursor = first.kind === 'part' ? first.nextOffset : -1;

  while (cursor !== -1) {
    partCount += 1;
    if (partCount > maxParts) invalidBody(`Too many multipart fields (maximum ${maxParts})`);
    const { boundaryIdx, match } = findNextBoundary(buf, crlfDashBoundary, cursor);
    recordMultipartPart(buf.subarray(cursor, boundaryIdx), limits, acc);
    cursor = match.kind === 'part' ? match.nextOffset : -1;
  }

  if (acc.bomText === undefined) {
    throw validationFailed([{ path: 'body.bom', message: 'Missing required form field "bom"' }]);
  }

  const normalized = (name: string): string | undefined => {
    const val = acc.meta.get(name);
    return val === undefined || val === '' ? undefined : val;
  };
  return {
    project: normalized('project'),
    projectName: normalized('projectName'),
    projectVersion: normalized('projectVersion'),
    autoCreate: parseAutoCreateText(acc.meta.get('autoCreate') ?? ''),
    bomText: acc.bomText,
  };
}

function base64Value(code: number): number {
  if (code >= 0x41 && code <= 0x5a) return code - 0x41;
  if (code >= 0x61 && code <= 0x7a) return code - 0x61 + 26;
  if (code >= 0x30 && code <= 0x39) return code - 0x30 + 52;
  if (code === 0x2b) return 62;
  if (code === 0x2f) return 63;
  return -1;
}

function isBase64Whitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0d || code === 0x0a;
}

function scanBase64Stats(encoded: string): {
  nonWsLen: number;
  padCount: number;
  lastDigitVal: number;
} {
  let nonWsLen = 0;
  let padCount = 0;
  let lastDigitVal = 0;
  for (let i = 0; i < encoded.length; i += 1) {
    const code = encoded.charCodeAt(i);
    if (isBase64Whitespace(code)) continue;
    if (code === 0x3d) {
      padCount += 1;
      if (padCount > 2) throw sbomInvalid('The bom field is not valid base64.');
      nonWsLen += 1;
      continue;
    }
    const val = base64Value(code);
    if (padCount > 0 || val < 0) {
      throw sbomInvalid('The bom field is not valid base64.');
    }
    lastDigitVal = val;
    nonWsLen += 1;
  }
  return { nonWsLen, padCount, lastDigitVal };
}

function hasCanonicalBase64Padding(padCount: number, lastDigitVal: number): boolean {
  if (padCount === 2) return (lastDigitVal & 0x0f) === 0;
  if (padCount === 1) return (lastDigitVal & 0x03) === 0;
  return true;
}

/**
 * Decodes a base64 `bom` string in a single linear pass (no backtracking regex), validating
 * length, alphabet, trailing `=` padding, and canonical unused padding bits, and checking the
 * decoded size cap before allocation.
 */
export function decodeBomBase64(encoded: string, maxBytes?: number): Buffer {
  const { nonWsLen, padCount, lastDigitVal } = scanBase64Stats(encoded);
  if (nonWsLen === 0 || nonWsLen % 4 !== 0 || !hasCanonicalBase64Padding(padCount, lastDigitVal)) {
    throw sbomInvalid('The bom field is not valid base64.');
  }

  const limit = maxBytes ?? SBOM_BODY_MAX_BYTES;
  const decodedLen = (nonWsLen / 4) * 3 - padCount;
  if (decodedLen > limit) {
    throw sbomTooLarge(`The SBOM is larger than ${limit} bytes.`);
  }
  if (nonWsLen === encoded.length) {
    return Buffer.from(encoded, 'base64');
  }
  const out = Buffer.alloc(decodedLen);
  out.write(encoded, 0, decodedLen, 'base64');
  return out;
}

function readOptionalJsonString(raw: Record<string, unknown>, field: string): string | undefined {
  const val = Object.hasOwn(raw, field) ? raw[field] : undefined;
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'string') {
    throw validationFailed([{ path: `body.${field}`, message: 'Expected a string' }]);
  }
  checkStorable(`body.${field}`, val);
  const trimmed = val.trim();
  return trimmed === '' ? undefined : trimmed;
}

/**
 * Reads and validates a JSON Dependency-Track BOM upload body whose `bom` property carries the
 * base64-encoded SBOM text.
 */
export async function readJsonBom(
  body: AsyncIterable<Buffer>,
  opts: { gzip: boolean; maxBodyBytes?: number; maxBomBytes?: number },
): Promise<DtBomPayload> {
  const maxBodyBytes = opts.maxBodyBytes ?? DT_JSON_BODY_MAX_BYTES;
  const sent = await readBody(body, maxBodyBytes);
  const bytes = opts.gzip ? await inflate(sent, maxBodyBytes) : sent;
  if (bytes.length > maxBodyBytes) {
    throw sbomTooLarge(`The body is larger than ${maxBodyBytes} bytes.`);
  }

  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    invalidBody('The request body is not UTF-8 text');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    invalidBody('The request body is not valid JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    invalidBody('Expected a JSON object');
  }

  const raw = parsed as Record<string, unknown>;
  const autoCreateRaw = Object.hasOwn(raw, 'autoCreate') ? raw.autoCreate : undefined;
  let autoCreate = false;
  if (autoCreateRaw !== undefined && autoCreateRaw !== null) {
    if (typeof autoCreateRaw !== 'boolean') {
      throw validationFailed([{ path: 'body.autoCreate', message: 'Expected a boolean' }]);
    }
    autoCreate = autoCreateRaw;
  }

  const bomRaw = Object.hasOwn(raw, 'bom') ? raw.bom : undefined;
  if (typeof bomRaw !== 'string') {
    throw validationFailed([{ path: 'body.bom', message: 'Required string field' }]);
  }

  const bomBytes = decodeBomBase64(bomRaw, opts.maxBomBytes);
  const bomText = decodeSbomUtf8(bomBytes, {
    gzipHint: 'The decoded bom is gzip. Send the plain JSON SBOM encoded in base64.',
  });

  return {
    project: readOptionalJsonString(raw, 'project'),
    projectName: readOptionalJsonString(raw, 'projectName'),
    projectVersion: readOptionalJsonString(raw, 'projectVersion'),
    autoCreate,
    bomText,
  };
}
