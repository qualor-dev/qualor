import type { CodeAction, CodeActionParams } from 'vscode-languageserver';
import { qualorDiagnosticDataSchema } from './diagnostics';
import type { LspExtension } from './host';

/** Implemented by the client; the server advertises no executeCommandProvider (contracts C7). */
export const SHOW_RULE_COMMAND = 'qualor.showRule';

const QUICKFIX = 'quickfix';

function wantsQuickfix(only: readonly string[] | undefined): boolean {
  return only === undefined || only.some((k) => k === QUICKFIX || k.startsWith(QUICKFIX + '.'));
}

export function codeActionsFor(params: CodeActionParams, extension: LspExtension): CodeAction[] {
  if (!wantsQuickfix(params.context.only)) return [];
  const showRule: CodeAction[] = [];
  const more: CodeAction[] = [];
  for (const diagnostic of params.context.diagnostics) {
    if (diagnostic.source !== 'Qualor') continue;
    const parsed = qualorDiagnosticDataSchema.safeParse(diagnostic.data);
    if (!parsed.success) continue;
    const title = `Show the description of ${parsed.data.ruleKey}`;
    showRule.push({
      title,
      kind: QUICKFIX,
      command: { title, command: SHOW_RULE_COMMAND, arguments: [parsed.data] },
      diagnostics: [diagnostic],
    });
    more.push(
      ...extension.codeActions(parsed.data, {
        uri: params.textDocument.uri,
        line: diagnostic.range.start.line,
      }),
    );
  }
  return [...showRule, ...more];
}
