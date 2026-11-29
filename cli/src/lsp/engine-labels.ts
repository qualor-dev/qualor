import type { LocalEngine } from './analyze-file';

/** What the editor calls each local engine in what it tells the person. */
export const ENGINE_LABELS: Record<LocalEngine, string> = {
  qualor: 'Qualor security rules',
  quality: 'Qualor code quality rules',
  sonarjs: 'sonarjs (JavaScript, TypeScript)',
  gitleaks: 'Gitleaks (secrets)',
  ruff: 'Ruff (Python)',
  pmd: 'PMD (Java, on save)',
  staticcheck: 'staticcheck (Go, on save)',
  govet: 'go vet (Go, on save)',
};
