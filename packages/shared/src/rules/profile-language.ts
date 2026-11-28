/** data-model.md §4.4: one profile per language, plus `*` for engines not tied to a language. */
export const PROFILE_LANGUAGES = [
  'typescript',
  'javascript',
  'java',
  'csharp',
  'python',
  'html',
  'css',
  'kotlin',
  'swift',
  'php',
  'ruby',
  'go',
  'c',
  'cpp',
  '*',
] as const;
export type ProfileLanguage = (typeof PROFILE_LANGUAGES)[number];

/**
 * Ruling P2: engines whose rules belong to a language; their findings are governed by the
 * profile of the finding's file language (Roslyn: plan 2D; sonarjs: phase 8A, JS/TS only;
 * ruff: plan 8C, Python only; stylelint/htmlhint: plan 8D, css/html only; detekt: plan 8E,
 * Kotlin only; swiftlint: plan 8F, Swift only; phpstan: plan 9A, PHP only; rubocop: plan 9B, Ruby
 * only; staticcheck, govet, gosec: plan 9C, Go only; cppcheck, clang-tidy: plan 9D, C and C++;
 * qualor: plan 6B-1, Qualor's security rules, by the file's language). Every other engine (Semgrep,
 * Gitleaks, Trivy, any external SARIF) — and any file-less finding or file of language `other` —
 * is governed by `*`.
 */
export const LANGUAGE_BOUND_ENGINES: ReadonlySet<string> = new Set([
  'eslint',
  'sonarjs',
  'pmd',
  'spotbugs',
  'roslyn',
  'ruff',
  'stylelint',
  'htmlhint',
  'detekt',
  'swiftlint',
  'phpstan',
  'rubocop',
  'staticcheck',
  'govet',
  'gosec',
  'cppcheck',
  'clang-tidy',
  'qualor',
]);

export function governingLanguage(engineId: string, fileLanguage: string | null): ProfileLanguage {
  if (!LANGUAGE_BOUND_ENGINES.has(engineId) || fileLanguage === null) return '*';
  return (PROFILE_LANGUAGES as readonly string[]).includes(fileLanguage)
    ? (fileLanguage as ProfileLanguage)
    : '*';
}
