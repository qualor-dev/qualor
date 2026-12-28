import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { ociTesting, type fetchHttpsFile } from '../src/vulndb/oci';

/** An answer of the fake host: publish dates (null: a version without one), or something else. */
type Answer = readonly (string | null)[] | { status: number; body?: string } | 'silent';

/** `api.deps.dev` over plain http: `<system> <name>` → its answer; 404 for any other name. */
export async function startDepsDevHost() {
  const packages = new Map<string, Answer>();
  let requests: string[] = [];
  const server = createServer((req, res) => {
    const [, system = '', name = ''] =
      /^\/v3\/systems\/([^/]+)\/packages\/([^/]+)$/.exec(req.url ?? '') ?? [];
    const key = `${system} ${decodeURIComponent(name)}`;
    requests.push(system === '' ? (req.url ?? '') : key);
    const answer = packages.get(key);
    if (answer === 'silent') return;
    if (answer === undefined) {
      res.writeHead(404).end('package not found');
      return;
    }
    if ('status' in answer) {
      res.writeHead(answer.status).end(answer.body ?? '');
      return;
    }
    const versions = answer.map((publishedAt, i) => ({
      versionKey: { system: system.toUpperCase(), name, version: `1.0.${i}` },
      ...(publishedAt === null ? {} : { publishedAt }),
      isDefault: i === 0,
    }));
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ versions }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const host = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    packages,
    /** What was asked for since the last call, sorted. */
    asked(): string[] {
      const seen = requests.sort();
      requests = [];
      return seen;
    },
    client: {
      base: `http://${host}`,
      internalHosts: new Set([host, '127.0.0.1']),
      fetchHttpsFile: ((url, options) =>
        ociTesting.fetchHttpsFile(url, {
          ...options,
          scheme: 'http',
        })) satisfies typeof fetchHttpsFile,
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

export type DepsDevHost = Awaited<ReturnType<typeof startDepsDevHost>>;
