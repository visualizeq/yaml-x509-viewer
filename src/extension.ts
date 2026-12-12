import * as vscode from 'vscode';
import { registerCodeLens, showDetails, describeBlock, openDetailsPanel } from './lens';
import { findPemBlocks, type PemBlock } from './pemScanner';
import { validateBundle, summarizeIssues } from './validator';

export function activate(context: vscode.ExtensionContext): void {
  registerCodeLens(context);

  context.subscriptions.push(
    vscode.commands.registerCommand('yaml-x509-viewer.showDetails', showDetails),
    vscode.commands.registerCommand('yaml-x509-viewer.showCertificates', showCertificates)
  );
}

export function deactivate(): void {}

/** Quick-pick over every certificate/key block in the active file. */
function showCertificates(): void {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showErrorMessage('yaml-x509-viewer: no active editor');
    return;
  }
  // Bundle validation only applies to YAML documents; arbitrary files with
  // PEM blocks are previewed without it.
  const validation =
    editor.document.languageId === 'yaml'
      ? validateBundle(editor.document.getText())
      : { ok: true, issues: [] };
  const blocks = findPemBlocks(editor.document);
  if (!validation.ok && blocks.length > 0) {
    // YAML that fails the contract but still has PEM: preview, warn why.
    vscode.window.showWarningMessage(
      `yaml-x509-viewer: file does not match the bundle contract — ${summarizeIssues(validation.issues)}`
    );
  }
  if (blocks.length === 0) {
    if (validation.ok) {
      vscode.window.showInformationMessage('yaml-x509-viewer: no PEM blocks found in this file');
    } else {
      vscode.window.showErrorMessage(
        `yaml-x509-viewer: file is not a valid bundle — ${summarizeIssues(validation.issues)}`
      );
    }
    return;
  }
  const items = blocks.map((b) => {
    const info = describeBlock(b.pem);
    return {
      label: `$(${iconFor(info?.status ?? 'error')}) ${b.fileName ?? `line ${b.startLine + 1}`}`,
      description: info?.label ?? '',
      block: b,
    };
  });
  vscode.window
    .showQuickPick(items, { placeHolder: 'Select a certificate or key block' })
    .then((picked) => {
      if (picked) openDetailsPanel(blocks, editor.document, picked.block.startLine);
    });
}

function iconFor(status: string): string {
  switch (status) {
    case 'valid':
      return 'pass-filled';
    case 'expiring':
    case 'notYetValid':
      return 'warning';
    case 'expired':
      return 'error';
    case 'key':
      return 'key';
    default:
      return 'question';
  }
}