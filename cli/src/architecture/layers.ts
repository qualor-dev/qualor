import type { ArchitectureConfig } from '@qualor/shared';
import { globMatcher } from '../discovery/discover';

/** The layers of qualor.yml, as questions about files. */
export interface LayerTable {
  /** The first listed layer that matches the file; undefined = in no layer. */
  layerOf(path: string): string | undefined;
  /** The layers a layer may depend on besides itself; undefined = it has no rule and is free. */
  allowed(layer: string): readonly string[] | undefined;
  /** The layers none of these files is in, in the order of qualor.yml. */
  withoutFiles(paths: Iterable<string>): string[];
}

export function layerTable(config: ArchitectureConfig): LayerTable {
  const layers = Object.entries(config.layers).map(([name, globs]) => ({
    name,
    matches: globMatcher(globs, true),
  }));
  const rules = new Map(Object.entries(config.rules));
  const known = new Map<string, string | undefined>();
  return {
    layerOf(path) {
      if (known.has(path)) return known.get(path);
      const layer = layers.find((l) => l.matches(path))?.name;
      known.set(path, layer);
      return layer;
    },
    allowed: (layer) => rules.get(layer),
    withoutFiles(paths) {
      let left = layers;
      for (const path of paths) {
        if (left.length === 0) break;
        left = left.filter((l) => !l.matches(path));
      }
      return left.map((l) => l.name);
    },
  };
}
