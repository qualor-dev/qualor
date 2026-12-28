import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { fetchHttpsFile, openHttpsFile } from '../src/vulndb/oci';
import { ociTesting } from '../src/vulndb/oci';
import { zipOf } from './zip-writer';

/** A record as OSV writes it, as far as the tests change it. */
export interface OsvRecord {
  id: string;
  modified: string;
  published?: string;
  withdrawn?: string;
  affected?: unknown[];
}

/** A malware record about every version of one package. */
export const malware = (
  id: string,
  name: string,
  modified: string,
  more: Partial<OsvRecord> & { ecosystem?: string; versions?: string[] } = {},
): OsvRecord => {
  const { ecosystem = 'npm', versions, ...rest } = more;
  const about = versions
    ? { versions }
    : { ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] };
  const affected = [{ package: { name, ecosystem }, ...about }];
  return { id, modified, published: '2026-01-02T03:04:05Z', affected, ...rest };
};

export const etagOf = (body: Buffer): string =>
  `"${createHash('sha256').update(body).digest('hex').slice(0, 16)}"`;

/** OSV's file host over plain http: change lists, single records and files with all records. */
export async function startOsvHost() {
  const files = new Map<string, Buffer>();
  /** What was asked for since the last `asked()`: the path, and `*` after a conditional request. */
  let requests: string[] = [];
  /** Runs before an answer; true: it has answered itself. */
  const hooks: { before?: (path: string) => Promise<void> } = {};
  const server = createServer((req, res) => {
    void (async () => {
      const path = decodeURIComponent((req.url ?? '').slice(1));
      requests.push(req.headers['if-none-match'] === undefined ? path : `${path}*`);
      await hooks.before?.(path);
      const body = files.get(path);
      if (body === undefined) {
        res.writeHead(404).end();
        return;
      }
      const etag = etagOf(body);
      if (req.headers['if-none-match'] === etag) {
        res.writeHead(304, { etag }).end();
        return;
      }
      const last = /^bytes=0-(\d+)$/.exec(req.headers.range ?? '')?.[1];
      if (last === undefined) {
        res.writeHead(200, { etag }).end(body);
        return;
      }
      const part = body.subarray(0, Number(last) + 1);
      const range = `bytes 0-${part.length - 1}/${body.length}`;
      res.writeHead(206, { etag, 'content-range': range }).end(part);
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const host = `127.0.0.1:${(server.address() as AddressInfo).port}`;

  const listOf = (records: readonly OsvRecord[], others: readonly string[] = []): Buffer => {
    const lines = [...records.map((r) => `${r.modified},${r.id}`), ...others];
    // The fixed length of the seconds makes text order the order of time, as in OSV's file.
    return Buffer.from(lines.sort((a, b) => (a < b ? 1 : -1)).join('\n') + '\n');
  };
  return {
    host,
    base: `http://${host}`,
    files,
    hooks,
    /** The change list of an ecosystem; `others`: lines about records that are no malware. */
    putList(ecosystem: string, records: readonly OsvRecord[], others: readonly string[] = []) {
      files.set(`${ecosystem}/modified_id.csv`, listOf(records, others));
    },
    /** The file with all records; `more`: other entries. */
    putZip(
      ecosystem: string,
      records: readonly OsvRecord[],
      more: { name: string; text: string }[] = [],
    ) {
      const entries = records.map((r) => ({ name: `${r.id}.json`, text: JSON.stringify(r) }));
      files.set(`${ecosystem}/all.zip`, zipOf([...entries, ...more]));
    },
    putRecord(ecosystem: string, record: OsvRecord) {
      files.set(`${ecosystem}/${record.id}.json`, Buffer.from(JSON.stringify(record)));
    },
    /** All three kinds of file, as the real host has them. */
    put(ecosystem: string, records: readonly OsvRecord[], others: readonly string[] = []) {
      this.putList(ecosystem, records, others);
      this.putZip(ecosystem, records);
      for (const record of records) this.putRecord(ecosystem, record);
    },
    asked(): string[] {
      const seen = requests;
      requests = [];
      return seen;
    },
    /** The file client, which only in tests speaks plain http. */
    client: {
      fetchHttpsFile: ((url, options) =>
        ociTesting.fetchHttpsFile(url, {
          ...options,
          scheme: 'http',
        })) satisfies typeof fetchHttpsFile,
      openHttpsFile: ((url, options) =>
        ociTesting.openHttpsFile(url, {
          ...options,
          scheme: 'http',
        })) satisfies typeof openHttpsFile,
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

export type OsvHost = Awaited<ReturnType<typeof startOsvHost>>;
