import { describe, expect, expectTypeOf, it } from 'vitest';
import { ENGINE_LABELS as CLI_ENGINE_LABELS } from '../../../cli/src/lsp/engine-labels';
import { ENGINES as CLI_ENGINES } from '../../../cli/src/lsp/engines-protocol';
import type * as CliDiagnostic from '../../../cli/src/lsp/connected/diagnostic';
import type * as CliEngines from '../../../cli/src/lsp/engines-protocol';
import type * as Cli from '../../../cli/src/lsp/connected/protocol';
import { ENGINES } from '../src/protocol';
import type * as Ext from '../src/protocol';
import { ENGINE_LABELS } from '../src/views/local-checks-model';

/**
 * The extension and `qualor lsp` each hold their own copy of the C8 wire types. A field added on
 * one side only fails `pnpm typecheck` here. `Failure` and `FailureResult` differ in name only.
 */
describe('the wire types of the extension and of qualor lsp', () => {
  it('are the same', () => {
    expectTypeOf<Ext.QualorBinding>().toEqualTypeOf<Cli.QualorBinding>();
    expectTypeOf<Ext.QualorBinding['gate']>().toEqualTypeOf<Cli.QualorBinding['gate']>();
    expectTypeOf<Ext.QualorBinding['gate']>().toEqualTypeOf<{
      status: 'passed' | 'failed' | 'error' | 'none';
      failed: string[];
    } | null>();
    expectTypeOf<Ext.SetTokenParams>().toEqualTypeOf<Cli.SetTokenParams>();
    expectTypeOf<Ext.TokenExpiredParams>().toEqualTypeOf<Cli.TokenExpiredParams>();
    expectTypeOf<Ext.SelectProjectParams>().toEqualTypeOf<Cli.SelectProjectParams>();
    expectTypeOf<Ext.SelectProjectResult>().toEqualTypeOf<Cli.SelectProjectResult>();
    expectTypeOf<Ext.RuleDescriptionParams>().toEqualTypeOf<Cli.RuleDescriptionParams>();
    expectTypeOf<Ext.RuleDescriptionResult>().toEqualTypeOf<Cli.RuleDescriptionResult>();
    expectTypeOf<Ext.TransitionParams>().toEqualTypeOf<Cli.TransitionParams>();
    expectTypeOf<Ext.TransitionResult>().toEqualTypeOf<Cli.TransitionResult>();
    expectTypeOf<Ext.FailureResult>().toEqualTypeOf<Cli.Failure>();
    expectTypeOf<Ext.AiParams>().toEqualTypeOf<Cli.AiParams>();
    expectTypeOf<Ext.AiFix>().toEqualTypeOf<Cli.AiFix>();
    expectTypeOf<Ext.AiExplainResult>().toEqualTypeOf<Cli.AiExplainResult>();
    expectTypeOf<Ext.AiFixResult>().toEqualTypeOf<Cli.AiFixResult>();
    expectTypeOf<Ext.AiResult>().toEqualTypeOf<Cli.AiResult>();
    expectTypeOf<Ext.BranchIssuesParams>().toEqualTypeOf<Cli.BranchIssuesParams>();
    expectTypeOf<Ext.BranchIssue>().toEqualTypeOf<Cli.BranchIssue>();
    expectTypeOf<Ext.BranchIssuesResult>().toEqualTypeOf<Cli.BranchIssuesResult>();
    expectTypeOf<Ext.EngineStatus>().toEqualTypeOf<CliEngines.EngineStatus>();
    expectTypeOf<Ext.EnginesParams>().toEqualTypeOf<CliEngines.EnginesParams>();
    expectTypeOf<Ext.LocalEngine>().toEqualTypeOf<CliEngines.EngineStatus['engine']>();
    // The one method name both sides export as a constant is the same string.
    expect(ENGINES).toBe(CLI_ENGINES);
  });

  it("are the same for qualor.suggestFix's second argument (C7)", () => {
    expectTypeOf<Ext.CodeActionAt>().toEqualTypeOf<CliDiagnostic.CodeActionAt>();
    // A value of the extension's type is accepted as the CLI's, as it arrives over the wire.
    const at: Ext.CodeActionAt = { uri: 'file:///a.py', line: 2 };
    const sent: CliDiagnostic.CodeActionAt = at;
    expect(sent).toEqual({ uri: 'file:///a.py', line: 2 });
  });

  it('name the local engines the same in the Local checks view and in the CLI', () => {
    expect(ENGINE_LABELS).toEqual(CLI_ENGINE_LABELS);
  });
});
