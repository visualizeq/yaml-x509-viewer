import * as vscode from 'vscode';
import { registerCodeLens, showDetails, describeBlock, openDetailsPanel } from './lens';
import { findPemBlocks, type PemBlock } from './pemScanner';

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
  const blocks = findPemBlocks(editor.document);
  if (blocks.length === 0) {
    vscode.window.showInformationMessage('yaml-x509-viewer: no PEM blocks found in this file');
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