import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from '../deploy/stack';
import { EDITOR_SMOKE_VSCODE } from './editor-smoke';
import { SMOKE_CASES, SMOKE_SETTINGS } from './lsp-smoke';

interface Expected {
  findings: { ruleKey: string; path: string; startLine: number }[];
}

describe('lsp smoke', () => {
  it('smokes one finding of each local engine that its fixture expects', () => {
    expect(SMOKE_CASES).toEqual([
      {
        fixture: 'fixtures/mixed-secrets',
        file: 'src/config.ts',
        languageId: 'typescript',
        code: 'gitleaks:generic-api-key',
        line: 1,
        needs: null,
      },
      {
        fixture: 'fixtures/python-basic',
        file: 'app/store.py',
        languageId: 'python',
        code: 'ruff:F401',
        line: 2,
        needs: null,
      },
      {
        fixture: 'fixtures/qualor-security',
        file: 'js/orders.js',
        languageId: 'javascript',
        code: 'qualor:js/sql-injection',
        line: 8,
        needs: null,
      },
      {
        fixture: 'fixtures/qualor-quality',
        file: 'js/convert.js',
        languageId: 'javascript',
        code: 'qualor:js/map-parseint',
        line: 1,
        needs: null,
      },
      {
        fixture: 'fixtures/js-sonar',
        file: 'src/a.ts',
        languageId: 'typescript',
        code: 'sonarjs:S1871',
        line: 7,
        needs: null,
      },
      {
        fixture: 'fixtures/java-basic',
        file: 'src/main/java/com/acme/Calculator.java',
        languageId: 'java',
        code: 'pmd:EmptyCatchBlock',
        line: 8,
        needs: 'java',
      },
      {
        fixture: 'fixtures/go-basic',
        file: 'store/store.go',
        languageId: 'go',
        code: 'staticcheck:SA4000',
        line: 49,
        needs: 'go',
      },
      {
        fixture: 'fixtures/go-basic',
        file: 'store/store.go',
        languageId: 'go',
        code: 'govet:copylocks',
        line: 38,
        needs: 'go',
      },
    ]);
    for (const c of SMOKE_CASES) {
      const raw = JSON.parse(
        readFileSync(path.join(REPO_ROOT, c.fixture, 'expected.json'), 'utf8'),
      ) as Expected | Expected['findings'];
      const findings = Array.isArray(raw) ? raw : raw.findings;
      expect(
        findings.some(
          (f) => f.ruleKey === c.code && f.path === c.file && f.startLine === c.line + 1,
        ),
        `${c.fixture} expects ${c.code} at ${c.file}:${c.line + 1}`,
      ).toBe(true);
    }
  });

  it('pulls settings that turn every local engine on', () => {
    expect(Object.values(SMOKE_SETTINGS.localAnalysis).every((v) => v === true)).toBe(true);
    expect(Object.keys(SMOKE_SETTINGS.localAnalysis).length).toBeGreaterThan(0);
    expect(SMOKE_SETTINGS.serverUrl).toBeNull();
    expect(SMOKE_SETTINGS.securityRulesWhileTyping).toBe(false);
  });

  it("runs the VS Code that plan 5's integration tests run", () => {
    const config = readFileSync(
      path.join(REPO_ROOT, 'integrations', 'vscode', '.vscode-test.mjs'),
      'utf8',
    );
    expect(config).toContain(`QUALOR_VSCODE_VERSION ?? '${EDITOR_SMOKE_VSCODE}'`);
  });
});
