import { cpSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseConfig } from '@qualor/shared';
import { parse } from 'yaml';
import { afterEach, expect, it } from 'vitest';
import { describeWithLocalEngines, localEnginesDir, localRulesDir } from '../../test/analyzers';
import { FIXTURES_DIR } from '../../test/fixtures';
import { commitAll, gitSync, initRepo } from '../../test/git';
import { startChildLsp, stopChild, type ChildLsp } from '../../test/lsp-client';
import { useTempDirs } from '../../test/tmp';
import { analyzeFile } from './analyze-file';
import { localDiagnostics } from './diagnostics';
import type { LspFolder } from './folders';
import { DEFAULT_SETTINGS } from './settings';

const tmp = useTempDirs();

/** `work`, or a rejection after 20 s: a hung child fails the test at once. */
function within<T>(work: Promise<T>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('the child did not end within 20 s')), 20_000);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}
const started: ChildLsp[] = [];

afterEach(async () => {
  await Promise.all(started.splice(0).map((c) => stopChild(c)));
});

/** What a test compares: the code, the severity and the range of each diagnostic, in one order. */
function shape(items: ReadonlyArray<{ code?: unknown; severity?: unknown; range: unknown }>) {
  return items
    .map((d) => JSON.stringify([d.code, d.severity, d.range]))
    .sort()
    .map((s) => JSON.parse(s) as unknown);
}

describeWithLocalEngines()(
  'qualor lsp as a process, with the real OpenGrep, Gitleaks, Ruff and pack',
  { timeout: 600_000 },
  () => {
    it.each(['python-basic', 'mixed-secrets', 'qualor-security'])(
      'publishes for %s the diagnostics analyzeFile gives',
      async (fixture) => {
        const enginesDir = localEnginesDir();
        const rulesDir = localRulesDir();
        expect(enginesDir, 'engines are not installed in one directory').not.toBeNull();
        expect(rulesDir, 'the rules pack is not installed').not.toBeNull();
        const engines = { enginesDir: enginesDir as string, rulesDir: rulesDir as string };

        const repo = tmp('qualor-lsp-proc-');
        cpSync(path.join(FIXTURES_DIR, fixture), repo, { recursive: true });
        initRepo(repo);
        commitAll(repo, 'fixture');
        const folder: LspFolder = {
          uri: pathToFileURL(repo).href,
          path: repo,
          root: repo,
          settings: DEFAULT_SETTINGS,
          settingsReady: true,
          config: { kind: 'error', message: 'not used' },
        };
        const config = parseConfig(parse(readFileSync(path.join(repo, 'qualor.yml'), 'utf8')));

        // What analyzeFile gives, file by file: the expected diagnostics.
        const expectedClean = new Set<string>();
        const expected = new Map<string, ReturnType<typeof localDiagnostics>>();
        for (const relPath of gitSync(repo, 'ls-files').split('\n')) {
          const text = readFileSync(path.join(repo, ...relPath.split('/')), 'utf8');
          const result = await analyzeFile({
            root: repo,
            relPath,
            text,
            config,
            engines: { ...engines, enabled: new Set(['qualor', 'gitleaks', 'ruff'] as const) },
            workDir: tmp('qualor-lsp-work-'),
            signal: new AbortController().signal,
          });
          const uri = pathToFileURL(path.join(repo, ...relPath.split('/'))).href;
          const items = localDiagnostics({
            folder,
            document: { uri, version: 1, folder, relPath },
            text,
            local: result,
          });
          if (items.length > 0) expected.set(relPath, items);
          else if (result.inScope) expectedClean.add(relPath);
        }
        expect(expected.size, `${fixture} gives no diagnostics at all`).toBeGreaterThan(0);

        // The engines come from --engines-dir and --rules-dir only, as in the extension.
        const lsp = await startChildLsp({ flags: engines });
        started.push(lsp);
        await lsp.initialize({ folders: [folder.uri] });
        for (const [relPath, items] of expected) {
          const abs = path.join(repo, ...relPath.split('/'));
          const uri = pathToFileURL(abs).href;
          await lsp.open(uri, 'plaintext', readFileSync(abs, 'utf8'));
          // The security rules run on save (settings.securityRulesWhileTyping is off).
          await lsp.save(uri);
          const got = await lsp.pullUntil(uri, (d) => d.length >= items.length, 120_000);
          expect(shape(got), relPath).toEqual(shape(items));
        }
        // A file the engines find nothing in gets no diagnostics through the child either.
        const clean = [...expectedClean][0];
        expect(clean, `${fixture} has no in-scope file without findings`).toBeDefined();
        if (clean !== undefined) {
          const abs = path.join(repo, ...clean.split('/'));
          const uri = pathToFileURL(abs).href;
          await lsp.open(uri, 'plaintext', readFileSync(abs, 'utf8'));
          await lsp.save(uri);
          expect(await lsp.pull(uri), clean).toMatchObject({ kind: 'full', items: [] });
        }
        expect(await within(lsp.shutdownAndExit())).toBe(0);
      },
    );
  },
);
