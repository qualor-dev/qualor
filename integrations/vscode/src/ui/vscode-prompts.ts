import * as vscode from 'vscode';
import { runCancellable, type Prompts } from './prompts';

/** The sign-in dialogs on `vscode.window`. */
export function vscodePrompts(): Prompts {
  return {
    inputBox: async (o) => {
      const validate = o.validate;
      return vscode.window.showInputBox({
        prompt: o.prompt,
        placeHolder: o.placeHolder,
        password: o.password,
        value: o.value,
        // The user may switch to the browser to copy a token.
        ignoreFocusOut: true,
        validateInput: validate === undefined ? undefined : (value) => validate(value),
      });
    },
    quickPick: async (items, o) =>
      vscode.window.showQuickPick(items, { placeHolder: o.placeHolder }),
    confirm: async (message, detail, action) =>
      (await vscode.window.showWarningMessage(message, { modal: true, detail }, action)) === action,
    choose: async (message, actions) => vscode.window.showInformationMessage(message, ...actions),
    info: (message) => {
      void vscode.window.showInformationMessage(message);
    },
    error: (message) => {
      void vscode.window.showErrorMessage(message);
    },
    openExternal: async (url) => vscode.env.openExternal(vscode.Uri.parse(url)),
    progress: async (title, task) =>
      vscode.window.withProgress(
        { location: vscode.ProgressLocation.Notification, title, cancellable: true },
        (_progress, token) => runCancellable(task, token),
      ),
  };
}
