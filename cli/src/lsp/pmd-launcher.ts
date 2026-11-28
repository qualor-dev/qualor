import { existsSync, statSync } from 'node:fs';
import path from 'node:path';
import { DEAD_PROXY_PROPERTIES } from '../analyzers/jvm';
import type { PmdAnalyzerOptions } from '../analyzers/pmd';
import { JAVA_MIN_FEATURE, parseJavaFeature, type Found } from './toolchains';

export const PMD_MAIN_CLASS = 'net.sourceforge.pmd.cli.PmdCli';

/** The jars of `pmd-dist-7.27.0-bin.zip`'s `lib/` that the Java rules need (no other language). */
export const PMD_EDITOR_JARS: readonly string[] = [
  'pmd-cli-7.27.0.jar',
  'pmd-core-7.27.0.jar',
  'pmd-java-7.27.0.jar',
  'slf4j-api-1.7.36.jar',
  'slf4j-simple-1.7.36.jar',
  'jul-to-slf4j-1.7.36.jar',
  'antlr4-runtime-4.13.2.jar',
  'Saxon-HE-12.10.jar',
  'xmlresolver-5.3.3.jar',
  'xmlresolver-5.3.3-data.jar',
  'commons-lang3-3.20.0.jar',
  'asm-9.10.1.jar',
  'gson-2.14.0.jar',
  'checker-qual-3.55.1.jar',
  'pcollections-4.0.2.jar',
  'nice-xml-messages-3.1.jar',
  'picocli-4.7.7.jar',
  'progressbar-0.9.5.jar',
  'jline-3.21.0.jar',
];

const NO_LIB = 'pmd/lib is not in the engines directory';

/** Why the engines directory cannot run PMD, or null when it holds everything. */
export function pmdEngineProblem(enginesDir: string): string | null {
  const lib = path.join(enginesDir, 'pmd', 'lib');
  try {
    if (!statSync(lib).isDirectory()) return NO_LIB;
  } catch {
    return NO_LIB;
  }
  for (const jar of PMD_EDITOR_JARS) {
    if (!existsSync(path.join(lib, jar))) return `pmd/lib lacks ${jar}`;
  }
  if (!existsSync(path.join(enginesDir, 'pmd', 'conf', 'simplelogger.properties'))) {
    return 'pmd/conf/simplelogger.properties is not in the engines directory';
  }
  return null;
}

/** Java feature release per java path and mtime; a replaced binary is probed again. */
const probed = new Map<string, number | null>();

/** Test-only: forget the probed Java versions. */
export function resetJavaProbeCacheForTests(): void {
  probed.clear();
}

/**
 * PMD started as `java -cp <conf>;<lib>/* PmdCli` with the dead proxy: nothing reads the `pmd`
 * shell or batch launcher, nothing starts through a shell, and PMD cannot reach a network.
 */
export function editorPmdLaunch(o: {
  pmdDir: string;
  java: Found;
}): NonNullable<PmdAnalyzerOptions['launch']> {
  return async (ctx) => {
    if ('reason' in o.java) return { skip: o.java.reason };
    const java = o.java.path;
    let mtime = 0;
    try {
      mtime = statSync(java).mtimeMs;
    } catch {
      /* the probe below finds no version */
    }
    const key = `${java}\u0000${mtime}`;
    let feature = probed.get(key);
    if (feature === undefined) {
      const r = await ctx.exec(java, ['-version'], {
        timeoutMs: 30_000,
        cwd: ctx.workDir,
        env: {},
      });
      feature = parseJavaFeature(r.stderr) ?? parseJavaFeature(r.stdout);
      probed.set(key, feature);
    }
    if (feature === null) return { unavailable: `${java} printed no Java version` };
    if (feature < JAVA_MIN_FEATURE) {
      return { skip: `PMD needs Java 17 or newer; ${java} is Java ${feature}` };
    }
    const win = /^[A-Za-z]:\\/.test(o.pmdDir);
    const p = win ? path.win32 : path;
    const classpath = [p.join(o.pmdDir, 'conf'), p.join(o.pmdDir, 'lib', '*')].join(p.delimiter);
    return {
      command: java,
      args: [...DEAD_PROXY_PROPERTIES, '-cp', classpath, PMD_MAIN_CLASS],
      env: {},
    };
  };
}
