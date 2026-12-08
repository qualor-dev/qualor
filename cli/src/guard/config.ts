import path from 'node:path';
import {
  BUILTIN_EXCLUDES,
  interpolateEnv,
  parseConfig,
  type NormalizeWarning,
  type QualorConfig,
} from '@qualor/shared';
import { isMap, isScalar, isSeq, LineCounter, parse as parseYaml, parseDocument } from 'yaml';
import { isSecretVarName } from '../config/settings';
import { globMatcher } from '../discovery/discover';

export interface SideConfig {
  config: QualorConfig;
  /** The qualor.yml as written; null when the file is absent. */
  text: string | null;
}

/** `base` is null when its qualor.yml does not parse. */
export interface GuardConfigs {
  base: SideConfig | null;
  head: SideConfig;
}

const YAML_OPTIONS = { uniqueKeys: true, maxAliasCount: 100 } as const;

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Null text gives the default configuration; a file that does not parse or validate gives null. */
export function configFromText(text: string | null, env: NodeJS.ProcessEnv): QualorConfig | null {
  return parseText(text, env).config;
}

function parseText(
  text: string | null,
  env: NodeJS.ProcessEnv,
): { config: QualorConfig | null; error: string | null } {
  try {
    if (text === null) return { config: parseConfig({ version: 1 }), error: null };
    const doc: unknown = parseYaml(text, YAML_OPTIONS);
    const raw = doc ?? {};
    if (typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('the top level must be a mapping');
    }
    const interpolated = interpolateEnv(raw, env, () => undefined, { deny: isSecretVarName });
    return { config: parseConfig(interpolated), error: null };
  } catch (err) {
    return { config: null, error: messageOf(err) };
  }
}

/** Pure: the caller reads both texts (a scan: the base from git objects, the head from disk). */
export function guardConfigs(input: {
  baseText: string | null;
  headText: string | null;
  baseReadable: boolean;
  env: NodeJS.ProcessEnv;
}): { configs: GuardConfigs; warnings: NormalizeWarning[] } {
  const warnings: NormalizeWarning[] = [];
  let base: SideConfig | null = null;
  if (input.baseReadable) {
    const parsed = parseText(input.baseText, input.env);
    if (parsed.config !== null) base = { config: parsed.config, text: input.baseText };
    else {
      warnings.push({
        code: 'GUARD_BASE_CONFIG_UNREADABLE',
        message: `the merge base's qualor.yml could not be read: ${parsed.error ?? 'unknown error'}`,
        count: 1,
      });
    }
  } else {
    warnings.push({
      code: 'GUARD_BASE_CONFIG_UNREADABLE',
      message:
        "the configuration file is outside the scan root, so the merge base's copy is unknown",
      count: 1,
    });
  }
  const parsedHead = parseText(input.headText, input.env);
  let head: SideConfig;
  if (parsedHead.config !== null) head = { config: parsedHead.config, text: input.headText };
  else {
    warnings.push({
      code: 'GUARD_HEAD_CONFIG_UNREADABLE',
      message: `the head's qualor.yml could not be read: ${parsedHead.error ?? 'unknown error'}`,
      count: 1,
    });
    head = { config: parseConfig({ version: 1 }), text: input.headText };
  }
  return { configs: { base, head }, warnings };
}

/** The configuration file's path relative to the scan root; null when it lies outside it. */
export function repoConfigPath(root: string, configPath: string | null): string | null {
  if (configPath === null) return 'qualor.yml';
  const rel = path.relative(path.resolve(root), path.resolve(root, configPath));
  if (rel === '' || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    return null;
  }
  return rel.split(path.sep).join('/');
}

/** The scope check of `inScopeUnder`, with its matchers built once. */
export function scopeMatcher(config: QualorConfig): (repoPath: string) => boolean {
  const included = globMatcher(config.sources.include, false);
  const excluded = globMatcher([...BUILTIN_EXCLUDES, ...config.sources.exclude], true);
  return (repoPath) => included(repoPath) && !excluded(repoPath);
}

/** Inside sources.include (dot false) and not excluded (BUILTIN_EXCLUDES + sources.exclude). */
export function inScopeUnder(config: QualorConfig, repoPath: string): boolean {
  return scopeMatcher(config)(repoPath);
}

/** In scope and test-classified under one configuration, with its matchers built once. */
function testMatcher(config: QualorConfig): (repoPath: string) => boolean {
  const inScope = scopeMatcher(config);
  const included = globMatcher(config.tests.include, true);
  const excluded = globMatcher(config.tests.exclude, true);
  return (repoPath) => inScope(repoPath) && included(repoPath) && !excluded(repoPath);
}

/** Test-classified and in scope under the base or the head configuration. */
export function testFileUnder(configs: GuardConfigs): (repoPath: string) => boolean {
  const sides = [configs.base?.config, configs.head.config]
    .filter((c): c is QualorConfig => c !== undefined)
    .map(testMatcher);
  return (repoPath) => sides.some((isTest) => isTest(repoPath));
}

/** The child of a YAML map or sequence node at `segment`, with the offset of its key or itself. */
function yamlChild(
  node: unknown,
  segment: string | number,
): { next: unknown; offset: number | undefined } | null {
  if (isMap(node)) {
    const pair = node.items.find((p) => isScalar(p.key) && String(p.key.value) === String(segment));
    if (pair === undefined) return null;
    return { next: pair.value, offset: isScalar(pair.key) ? pair.key.range?.[0] : undefined };
  }
  if (isSeq(node) && typeof segment === 'number') {
    const next: unknown = node.items[segment];
    if (next === undefined) return null;
    return { next, offset: (next as { range?: [number, number, number] | null }).range?.[0] };
  }
  return null;
}

/** 1-based line of the key at `keyPath`; the nearest existing ancestor's line, else 1. */
export function lineOfKey(text: string, keyPath: readonly (string | number)[]): number {
  const lineCounter = new LineCounter();
  const doc = parseDocument(text, { ...YAML_OPTIONS, lineCounter });
  let node: unknown = doc.contents;
  let line = 1;
  for (const segment of keyPath) {
    const child = yamlChild(node, segment);
    if (child === null) break;
    if (child.offset !== undefined) line = lineCounter.linePos(child.offset).line;
    node = child.next;
  }
  return line;
}
