import * as vscode from 'vscode';
import { COMMANDS } from './constants';

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel('Qualor');
  context.subscriptions.push(
    output,
    vscode.commands.registerCommand(COMMANDS.showOutput, () => {
      output.show(true);
    }),
  );
}

export function deactivate(): void {
  // Everything the extension holds is disposed through context.subscriptions.
}
