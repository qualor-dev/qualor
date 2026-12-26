import { existsSync } from 'node:fs';
import path from 'node:path';
import type { Language, QualorConfig } from '@qualor/shared';
import { isInside, resolveBinary } from '../analyzers/binary';
import { DEFAULT_GO_DIR } from '../analyzers/golang';
import { createPmdAnalyzer } from '../analyzers/pmd';
import { DEFAULT_QUALOR_RULES_DIR, QUALOR_LANGUAGES } from '../analyzers/qualor';
import { DEFAULT_SONARJS_DIR } from '../analyzers/sonarjs';
import type { Analyzer, AnalyzerContext, AnalyzerId, Preparation } from '../analyzers/types';
import { discoverEngines, isTruthyEnv } from '../check/engines';
import type { ResolvedEngines } from '../check/types';
import type { ScopeFile } from '../discovery/discover';
import { VERSION } from '../index';
import type { Logger } from '../log';
import { editorPmdLaunch, pmdEngineProblem } from '../lsp/pmd-launcher';
import { findJava } from '../lsp/toolchains';

/*
 * `qualor scan` outside the scanner image (config.md §6). An analyzer whose tool is neither on
 * `PATH` nor in `/opt/qualor` gets it from the engine bundle `qualor check` uses: an installed one,
 * or one signed download. The image has every tool, so nothing is looked for there.
 */

type Env = Readonly<Record<string, string | undefined>>;

export interface EngineBundleInput {
  root: string;
  config: QualorConfig;
  files: readonly ScopeFile[];
  env: Env;
  offline: boolean;
  /** Read only when a download may happen. */
  ca: () => string[] | undefined;
  log: Logger;
  discover?: typeof discoverEngines;
}

/** The directories an adapter reads from the environment, and where the image has them. */
const DIRECTORIES = {
  QUALOR_SONARJS_DIR: path.join(DEFAULT_SONARJS_DIR, 'run.mjs'),
  QUALOR_GO_DIR: path.join(DEFAULT_GO_DIR, 'run.mjs'),
  QUALOR_RULES_DIR: DEFAULT_QUALOR_RULES_DIR,
} as const;
type Directory = keyof typeof DIRECTORIES;

/** What this machine has, as the adapters look for it: `PATH`, the image, never the checkout. */
interface Machine {
  config: QualorConfig;
  has(tool: string): boolean;
  /** The user did not set the variable, and the image's directory is not there. */
  lacks(directory: Directory): boolean;
  java(): boolean;
  /** Files of one of the languages are in scope. */
  files(...languages: readonly Language[]): boolean;
  mainFiles(languages: readonly Language[]): boolean;
}

function lacksDirectory(env: Env, name: Directory): boolean {
  return (env[name] ?? '') === '' && !existsSync(DIRECTORIES[name]);
}

function machineOf(o: EngineBundleInput): Machine {
  const languages = new Set(o.files.map((f) => f.language));
  const main = new Set(o.files.filter((f) => f.kind === 'main').map((f) => f.language));
  return {
    config: o.config,
    has: (tool) => resolveBinary(tool, { root: o.root, env: o.env }) !== null,
    lacks: (directory) => lacksDirectory(o.env, directory),
    java: () => 'path' in findJava(o.env, [{ root: o.root, uri: o.root }]),
    files: (...wanted) => wanted.some((l) => languages.has(l)),
    mainFiles: (wanted) => wanted.some((l) => main.has(l)),
  };
}

interface Need {
  /** The analyzer has files in this scan, and the Node it runs on is there. */
  applies(m: Machine): boolean;
  /** The toolchain no bundle holds. Without it a download would not help. */
  toolchain?(m: Machine): boolean;
  missing(m: Machine): boolean;
  /** The bundle holds what the analyzer needs. */
  offered(e: ResolvedEngines): boolean;
}

const goNeed = {
  applies: (m: Machine) => m.files('go') && m.has('node'),
  toolchain: (m: Machine) => m.has('go'),
};

/** The analyzers the bundle has tools for. The others need the image or tools of the user's. */
const NEEDS: ReadonlyMap<AnalyzerId, Need> = new Map<AnalyzerId, Need>([
  [
    'gitleaks',
    {
      applies: () => true,
      missing: (m) => !m.has('gitleaks'),
      offered: (e) => e.gitleaks !== null,
    },
  ],
  [
    'ruff',
    {
      applies: (m) => m.files('python'),
      missing: (m) => !m.has('ruff'),
      offered: (e) => e.ruff !== null,
    },
  ],
  [
    'qualor',
    {
      applies: (m) => m.mainFiles(QUALOR_LANGUAGES),
      missing: (m) => m.lacks('QUALOR_RULES_DIR') || !m.has('opengrep') || !m.has('ast-grep'),
      offered: (e) => e.rulesDir !== null || e.opengrep !== null || e.astGrep !== null,
    },
  ],
  [
    'sonarjs',
    {
      applies: (m) => m.files('javascript', 'typescript') && m.has('node'),
      missing: (m) => m.lacks('QUALOR_SONARJS_DIR'),
      offered: (e) => e.sonarjsWorker !== null,
    },
  ],
  [
    'pmd',
    {
      applies: (m) => m.files('java'),
      toolchain: (m) => m.java(),
      missing: (m) => !m.has('pmd'),
      offered: (e) => e.pmdDir !== null && pmdEngineProblem(path.dirname(e.pmdDir)) === null,
    },
  ],
  [
    'staticcheck',
    {
      ...goNeed,
      missing: (m) => m.lacks('QUALOR_GO_DIR') || !m.has('staticcheck'),
      offered: (e) => e.goRunner !== null || e.staticcheck !== null,
    },
  ],
  [
    'govet',
    {
      ...goNeed,
      missing: (m) => m.lacks('QUALOR_GO_DIR'),
      offered: (e) => e.goRunner !== null,
    },
  ],
  [
    'semgrep',
    {
      // `qualor-default` rules exist only in the image; the bundle has OpenGrep, not Semgrep.
      applies: ({ config: { analyzers } }) =>
        analyzers.semgrep.binary !== 'semgrep' &&
        analyzers.semgrep.configs.some((c) => c !== 'qualor-default'),
      missing: (m) =>
        !m.has('opengrep') && !(m.config.analyzers.semgrep.binary === 'auto' && m.has('semgrep')),
      offered: (e) => e.opengrep !== null,
    },
  ],
]);

/** Tools whose adapter skips a version it does not support: the bundle's runs in its place. */
const VERSIONED: ReadonlyMap<AnalyzerId, string> = new Map([
  ['ruff', 'ruff'],
  ['staticcheck', 'staticcheck'],
]);

/** The need of an analyzer that is on and has something to analyse here. */
function needOf(a: Analyzer, m: Machine): Need | null {
  if (m.config.analyzers[a.id].enabled === false) return null;
  const need = NEEDS.get(a.id);
  return need?.applies(m) === true ? need : null;
}

/** The analyzers that apply to this scan, have no tool here, and have one in the bundle. */
export function analyzersWithoutTools(
  analyzers: readonly Analyzer[],
  o: EngineBundleInput,
): AnalyzerId[] {
  const m = machineOf(o);
  return analyzers
    .filter((a) => {
      const need = needOf(a, m);
      return need !== null && need.missing(m) && need.toolchain?.(m) !== false;
    })
    .map((a) => a.id);
}

/** The bundle without anything that lies in the checkout, whoever put it there. */
function outside(root: string, e: ResolvedEngines): ResolvedEngines {
  const safe = (p: string | null) => (p === null || isInside(root, p) ? null : p);
  return {
    ...e,
    opengrep: safe(e.opengrep),
    astGrep: safe(e.astGrep),
    gitleaks: safe(e.gitleaks),
    ruff: safe(e.ruff),
    staticcheck: safe(e.staticcheck),
    sonarjsWorker: safe(e.sonarjsWorker),
    goRunner: safe(e.goRunner),
    pmdDir: safe(e.pmdDir),
    rulesDir: safe(e.rulesDir),
  };
}

/** `ctx` with the bundle behind what the machine has; `first` puts one tool of it in front. */
function bundleContext(ctx: AnalyzerContext, e: ResolvedEngines, first?: string): AnalyzerContext {
  const tools: ReadonlyMap<string, string | null> = new Map([
    ['opengrep', e.opengrep],
    ['ast-grep', e.astGrep],
    ['gitleaks', e.gitleaks],
    ['ruff', e.ruff],
    ['staticcheck', e.staticcheck],
  ]);
  const env: Record<string, string | undefined> = { ...ctx.env };
  const point = (name: Directory, dir: string | null) => {
    if (dir !== null && lacksDirectory(ctx.env, name)) env[name] = dir;
  };
  point('QUALOR_SONARJS_DIR', e.sonarjsWorker === null ? null : path.dirname(e.sonarjsWorker));
  point('QUALOR_GO_DIR', e.goRunner === null ? null : path.dirname(e.goRunner));
  point('QUALOR_RULES_DIR', e.rulesDir);
  return {
    ...ctx,
    env,
    resolveBinary: (name) => {
      const bundled = tools.get(name) ?? null;
      return name === first && bundled !== null ? bundled : (ctx.resolveBinary(name) ?? bundled);
    },
  };
}

/** PMD from the bundle's jars. A Java that is missing or too old is a missing runtime. */
function preparePmd(ctx: AnalyzerContext, pmdDir: string): Promise<Preparation> {
  const launch = editorPmdLaunch({
    pmdDir,
    java: findJava(ctx.env, [{ root: ctx.root, uri: ctx.root }]),
    // The `pmd` launcher script splits the variable on blanks too.
    javaOpts: (ctx.env['PMD_JAVA_OPTS'] ?? '').split(/\s+/).filter((s) => s !== ''),
  });
  return createPmdAnalyzer({
    launch: async (c) => {
      const l = await launch(c);
      return 'skip' in l ? { unavailable: l.skip } : l;
    },
  }).prepare(ctx);
}

function withBundle(a: Analyzer, e: ResolvedEngines): Analyzer {
  const { pmdDir } = e;
  if (a.id === 'pmd' && pmdDir !== null) {
    return { ...a, prepare: (ctx) => preparePmd(ctx, pmdDir) };
  }
  const versioned = VERSIONED.get(a.id);
  if (versioned === undefined) return { ...a, prepare: (ctx) => a.prepare(bundleContext(ctx, e)) };
  return {
    ...a,
    prepare: async (ctx) => {
      const mine = ctx.resolveBinary(versioned);
      const prep = await a.prepare(bundleContext(ctx, e));
      if (mine === null || !('skip' in prep)) return prep;
      const bundled = await a.prepare(bundleContext(ctx, e, versioned));
      if (!('run' in bundled)) return prep;
      ctx.log.info(`${a.id}: ${prep.skip}; the engine bundle's runs instead`);
      return bundled;
    },
  };
}

/** The CA of the download. A file that cannot be read is the download's problem, not the scan's. */
function downloadCa(o: EngineBundleInput, offline: boolean): string[] | undefined {
  if (offline) return undefined;
  try {
    return o.ca();
  } catch (err) {
    o.log.warn(err instanceof Error ? err.message : String(err));
    return undefined;
  }
}

/** `analyzers`, with those the bundle can help wrapped; the same array when it is not needed or not found. */
export async function withEngineBundle(
  analyzers: readonly Analyzer[],
  o: EngineBundleInput,
): Promise<readonly Analyzer[]> {
  const missing = new Set(analyzersWithoutTools(analyzers, o));
  if (missing.size === 0) return analyzers;
  const offline = o.offline || isTruthyEnv(o.env['QUALOR_OFFLINE']);
  const ca = downloadCa(o, offline);
  const found = await (o.discover ?? discoverEngines)({
    root: o.root,
    version: VERSION,
    offline,
    // `missing` is what neither PATH nor /opt/qualor has. A directory of that name that holds a
    // server, or only some of the tools, must not end the search.
    scannerRoot: null,
    ...(ca !== undefined && { ca }),
    env: o.env,
    log: o.log,
  });
  if (found.layout !== 'vsix') {
    // A download that failed has said so itself.
    if (found.layout === 'path' && offline) {
      o.log.info(
        "Qualor's engine bundle is not installed and the download is off: run `qualor engines install`",
      );
    }
    return analyzers;
  }
  const engines = outside(o.root, found);
  const m = machineOf(o);
  const helped = new Set<AnalyzerId>();
  const out = analyzers.map((a) => {
    const need = needOf(a, m);
    if (need === null || !need.offered(engines)) return a;
    const missingHere = need.missing(m);
    if (missing.has(a.id)) helped.add(a.id);
    return missingHere || VERSIONED.has(a.id) ? withBundle(a, engines) : a;
  });
  if (helped.size === 0) return analyzers;
  o.log.info(`using Qualor's engine bundle in ${engines.source} for ${[...helped].join(', ')}`);
  return out;
}
