import { existsSync, statSync } from 'node:fs';
import path from 'node:path';
import { DEAD_PROXY_PROPERTIES } from '../analyzers/jvm';
import type { PmdAnalyzerOptions } from '../analyzers/pmd';
import { JAVA_MIN_FEATURE, parseJavaFeature, type Found } from './toolchains';

export const PMD_MAIN_CLASS = 'net.sourceforge.pmd.cli.PmdCli';

/** The jars of `pmd-dist-7.30.0-bin.zip`'s `lib/` that the Java rules need (no other language). */
export const PMD_EDITOR_JARS: readonly string[] = [
  'pmd-cli-7.30.0.jar',
  'pmd-core-7.30.0.jar',
  'pmd-java-7.30.0.jar',
  'slf4j-api-1.7.36.jar',
  'slf4j-simple-1.7.36.jar',
  'jul-to-slf4j-1.7.36.jar',
  'antlr4-runtime-4.13.2.jar',
  'Saxon-HE-12.10.jar',
  'xmlresolver-5.3.3.jar',
  'xmlresolver-5.3.3-data.jar',
  'commons-lang3-3.22.0.jar',
  'commons-io-2.22.0.jar',
  'asm-9.11.1.jar',
  'gson-2.15.0.jar',
  'checker-qual-3.55.1.jar',
  'pcollections-4.0.2.jar',
  'nice-xml-messages-3.1.jar',
  'picocli-4.7.7.jar',
  'progressbar-0.10.2.jar',
  'jline-terminal-3.29.0.jar',
  'jline-native-3.29.0.jar',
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

/**
 * PMD started as `java -cp <conf>;<lib>/* PmdCli` with the dead proxy: nothing reads the `pmd`
 * shell or batch launcher, nothing starts through a shell, and PMD cannot reach a network. Java's
 * version is probed through the runner's probe cache (`reuse`): a java that answered is probed once
 * per binary, and a probe that was cancelled, timed out or failed is never kept. The classpath
 * follows `platform`'s path rules (the host's by default). `javaOpts` come before the dead proxy:
 * of two `-D` for one property Java takes the last, so they cannot switch it off (ruling V5).
 */
export function editorPmdLaunch(o: {
  pmdDir: string;
  java: Found;
  platform?: NodeJS.Platform;
  javaOpts?: readonly string[];
}): NonNullable<PmdAnalyzerOptions['launch']> {
  return async (ctx) => {
    if ('reason' in o.java) return { skip: o.java.reason };
    const java = o.java.path;
    const r = await ctx.exec(java, ['-version'], {
      timeoutMs: 30_000,
      cwd: ctx.workDir,
      env: {},
      reuse: true,
    });
    const feature = parseJavaFeature(r.stderr) ?? parseJavaFeature(r.stdout);
    if (feature === null) return { unavailable: `${java} printed no Java version` };
    if (feature < JAVA_MIN_FEATURE) {
      return { skip: `PMD needs Java 17 or newer; ${java} is Java ${feature}` };
    }
    const p = (o.platform ?? process.platform) === 'win32' ? path.win32 : path.posix;
    const classpath = [p.join(o.pmdDir, 'conf'), p.join(o.pmdDir, 'lib', '*')].join(p.delimiter);
    return {
      command: java,
      args: [...(o.javaOpts ?? []), ...DEAD_PROXY_PROPERTIES, '-cp', classpath, PMD_MAIN_CLASS],
      env: {},
    };
  };
}
