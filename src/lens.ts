import * as vscode from 'vscode';
import { findPemBlocks, findContentKeyLine, type PemBlock } from './pemScanner';
import { decodeCertificates, decodePrivateKey } from './decoder';
import { validateChain } from './chain';
import { assessTrust } from './trust';
import { renderPanel, type PanelItem } from './detailsView';
import { extractDomains, buildDomainZip } from './export';

/** Status used to color a CodeLens hint. */
export type LensStatus = 'valid' | 'expiring' | 'expired' | 'notYetValid' | 'key' | 'error';

export interface LensInfo {
  status: LensStatus;
  label: string;
}

/** One shared pane for every document; re-rendered when the active file changes. */
let sharedPanel: vscode.WebviewPanel | undefined;

/**
 * Compute a short human label for a PEM block, used by CodeLens.
 * Returns null when the block cannot be decoded.
 */
export function describeBlock(pem: string): LensInfo | null {
  if (/PRIVATE KEY/.test(pem)) {
    try {
      const key = decodePrivateKey(pem);
      return { status: 'key', label: `🔑 private key · ${key.algorithm} ${key.bits}` };
    } catch {
      return { status: 'error', label: '⚠ unreadable private key' };
    }
  }
  try {
    const certs = decodeCertificates(pem);
    if (certs.length === 0) return { status: 'error', label: '⚠ no readable certificate' };
    const c = certs[0];
    const name = c.commonName ?? c.subject;
    let status: LensStatus = 'valid';
    if (c.certStatus === 'expired') status = 'expired';
    else if (c.certStatus === 'notYetValid') status = 'notYetValid';
    else if (c.daysUntilExpiry <= warnDays()) status = 'expiring';
    const icon =
      status === 'expired' ? '⛔' : status === 'expiring' || status === 'notYetValid' ? '⚠️' : '✅';
    const suffix = certs.length > 1 ? ` (+${certs.length - 1} more)` : '';
    const datePart =
      status === 'notYetValid' ? `valid from ${c.notBefore.slice(0, 10)}` : `expires ${c.notAfter.slice(0, 10)}`;
    return { status, label: `${icon} ${name} · ${c.keyAlgorithm} ${c.keyBits} · ${datePart}${suffix}` };
  } catch {
    return { status: 'error', label: '⚠ unreadable certificate' };
  }
}

function warnDays(): number {
  return vscode.workspace.getConfiguration('yaml-x509-viewer').get<number>('warnExpiryDays', 30);
}

/** Register the CodeLens provider and the auto-open behavior for YAML documents. */
export function registerCodeLens(context: vscode.ExtensionContext): void {
  context.subscriptions.push(
    vscode.languages.registerCodeLensProvider([{ language: 'yaml' }, { language: 'yaml' }], {
      provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
        const lenses: vscode.CodeLens[] = [];
        for (const block of findPemBlocks(document)) {
          const info = describeBlock(block.pem);
          if (!info) continue;
          const line = findContentKeyLine(document, block);
          const range = new vscode.Range(new vscode.Position(line, 0), new vscode.Position(line, 0));
          lenses.push(
            new vscode.CodeLens(range, {
              title: info.label,
              command: 'yaml-x509-viewer.showDetails',
              // Anchor on the block's first line so the section lookup matches.
              arguments: [{ uri: document.uri.toString(), line: block.startLine }],
            })
          );
        }
        return lenses;
      }
    })
  );

  // Auto-open the details pane when a YAML file becomes the active editor.
  context.subscriptions.push(
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor && editor.document.languageId === 'yaml') {
        showDetails();
      }
    })
  );
  // Also cover the editor that is already active when the extension activates.
  if (vscode.window.activeTextEditor?.document.languageId === 'yaml') {
    showDetails();
  }
}

/**
 * Open the details webview.
 * - From CodeLens (args present): reveal that block's section, reusing the pane.
 * - From palette / auto-open (no args): the block under the cursor, or — when
 *   the cursor is not inside any block ("root" scope) — every object in the file.
 * One shared pane; switching files re-renders it in place instead of opening new tabs.
 */
export function showDetails(args?: { uri: string; line: number }): void {
  const editor = vscode.window.activeTextEditor;
  const doc = args
    ? vscode.workspace.textDocuments.find((d) => d.uri.toString() === args.uri)
    : editor?.document;
  if (!doc) {
    vscode.window.showErrorMessage('yaml-x509-viewer: no open YAML document found');
    return;
  }
  const blocks = findPemBlocks(doc);
  if (blocks.length === 0) {
    vscode.window.showErrorMessage('yaml-x509-viewer: no certificate block found');
    return;
  }

  // Anchor only when the caller supplies one (CodeLens click). Auto-open and
  // palette show everything without scrolling to the cursor position.
  const anchorLine = args?.line ?? -1;
  openDetailsPanel(blocks, doc, anchorLine);
}

/** Build the panel items for a set of blocks, pairing keys with certs by modulus. */
function buildItems(blocks: PemBlock[]): PanelItem[] {
  const items: PanelItem[] = [];

  // Decode all blocks first so keys can be paired against certs by modulus.
  const decoded = blocks.map((block) => {
    if (/PRIVATE KEY/.test(block.pem)) {
      try {
        return { block, key: decodePrivateKey(block.pem) };
      } catch {
        return { block, key: undefined };
      }
    }
    const certs = decodeCertificates(block.pem);
    return { block, certs };
  });

  // Certificate moduli present in the file (for the key-side note).
  const certModuli = new Set<string>();
  // Key moduli present in the file, mapped to their label (for the cert-side note).
  const keyModuli = new Map<string, string>();
  for (const d of decoded) {
    if ('certs' in d && d.certs) {
      for (const c of d.certs) {
        if (c.modulusHex) certModuli.add(c.modulusHex);
      }
    } else if ('key' in d && d.key?.modulusHex) {
      keyModuli.set(d.key.modulusHex, d.block.fileName ?? 'private key');
    }
  }

  for (const d of decoded) {
    if ('key' in d) {
      if (!d.key) {
        items.push({ kind: 'error', message: `Could not decode private key (${d.block.fileName ?? 'block'}).` });
        continue;
      }
      // A key is paired when a certificate in the file shares its modulus.
      const paired = d.key.modulusHex !== undefined && certModuli.has(d.key.modulusHex);
      items.push({ kind: 'key', key: d.key, label: d.block.fileName ?? 'private key', entryType: d.block.entryType, paired });
      continue;
    }
    const certs = d.certs;
    if (!certs || certs.length === 0) {
      items.push({
        kind: 'error',
        message: `Could not decode any certificate in this block (${d.block.fileName ?? 'block'}).`,
      });
      continue;
    }
    // Validate against every cert in the file, so a standalone leaf/intermediate
    // resolves when its issuer lives in another block.
    const allCerts = decoded.flatMap((x) => ('certs' in x && x.certs ? x.certs : []));
    const chain = validateChain(certs, allCerts);
    certs.forEach((cert, i) => {
      const link = chain.links[i];
      const role = link?.isRoot ? 'root' : i === 0 ? 'leaf' : 'intermediate';
      // Trusted roots are public from their provider: no private-key check.
      const trust = assessTrust(cert.pem, cert.subject === cert.issuer, allCerts);
      const pairedKey =
        trust.trusted || cert.modulusHex === undefined
          ? undefined
          : keyModuli.get(cert.modulusHex) ?? null;
      items.push({
        kind: 'cert',
        cert,
        chain: { links: [link], complete: chain.complete, issues: chain.issues },
        label:
          certs.length > 1
            ? `${d.block.fileName ?? 'block'} — cert ${i + 1} of ${certs.length} (${role})`
            : d.block.fileName ?? cert.commonName ?? 'certificate',
        entryType: d.block.entryType,
        pairedKey,
        trust,
      });
    });
  }
  return items;
}

/** Index of the item corresponding to the block containing `line` (-1 if none). */
function itemIndexForLine(blocks: PemBlock[], items: PanelItem[], line: number): number {
  let idx = 0;
  for (const block of blocks) {
    if (block.startLine <= line && block.endLine >= line) return idx;
    idx += blockKindCount(block);
  }
  return -1;
}

/** Number of panel items a block contributes (1 for key/error, N certs otherwise). */
function blockKindCount(block: PemBlock): number {
  if (/PRIVATE KEY/.test(block.pem)) return 1;
  const certs = decodeCertificates(block.pem);
  return certs.length === 0 ? 1 : certs.length;
}

/** Render and show the details webview in the single shared pane. */
export function openDetailsPanel(blocks: PemBlock[], doc: vscode.TextDocument, anchorLine = -1): void {
  if (sharedPanel) {
    sharedPanel.reveal(vscode.ViewColumn.Beside, true);
    renderInto(sharedPanel, blocks, doc, anchorLine);
    return;
  }
  const panel = vscode.window.createWebviewPanel('yamlX509Details', panelTitle(blocks, doc), vscode.ViewColumn.Beside, {
    enableScripts: true,
  });
  sharedPanel = panel;
  // Copy-to-clipboard: the webview posts {type:'copy', text}; write via the
  // extension host, which is the reliable clipboard path in VS Code webviews.
  panel.webview.onDidReceiveMessage((message) => {
    if (message && message.type === 'copy' && typeof message.text === 'string') {
      vscode.env.clipboard.writeText(message.text);
    } else if (message && message.type === 'export') {
      handleExport(blocks, doc);
    }
  });
  panel.onDidDispose(() => {
    if (sharedPanel === panel) sharedPanel = undefined;
  });
  renderInto(panel, blocks, doc, anchorLine);
}

/** Set the webview HTML for a panel, focusing the anchored section if any. */
function renderInto(
  panel: vscode.WebviewPanel,
  blocks: PemBlock[],
  doc: vscode.TextDocument,
  anchorLine: number
): void {
  const items = buildItems(blocks);
  const title = panelTitle(blocks, doc);
  panel.title = title;

  const idx = anchorLine >= 0 ? itemIndexForLine(blocks, items, anchorLine) : -1;
  // Embed the focus target in the HTML so the on-load script scrolls to it;
  // postMessage is racy right after assigning webview.html (script not yet attached).
  panel.webview.html = renderPanel(items, title, warnDays(), idx);
}

function panelTitle(blocks: PemBlock[], doc: vscode.TextDocument): string {
  return blocks.length === 1
    ? `Certificate — ${blocks[0].fileName ?? 'block'}`
    : `Certificates — ${fileName(doc)}`;
}

function fileName(doc: vscode.TextDocument): string {
  const parts = doc.uri.path.split('/');
  return parts[parts.length - 1] || 'file';
}

/** Handle the export button: extract domains, build ZIP, show save dialog. */
async function handleExport(blocks: PemBlock[], doc: vscode.TextDocument): Promise<void> {
  // For now, export the first domain (single scope as user requested).
  // A more robust implementation would let the user pick which domain.
  const domains = extractDomains(doc);
  if (domains.length === 0) {
    vscode.window.showWarningMessage('yaml-x509-viewer: no certificates or keys to export');
    return;
  }

  // Use the first domain (the user asked for "single" scope).
  const export_ = domains[0];
  const zip = buildDomainZip(export_);
  if (!zip) {
    vscode.window.showWarningMessage('yaml-x509-viewer: nothing to export');
    return;
  }

  // Show save dialog.
  const defaultName = `${fileName(doc).replace(/\.[^.]+$/, '')}-export.zip`;
  const uri = await vscode.window.showSaveDialog({
    defaultUri: vscode.Uri.file(defaultName),
    filters: { 'ZIP archive': ['zip'] },
    title: 'Export certificates and keys',
  });

  if (!uri) return; // User cancelled.

  try {
    await vscode.workspace.fs.writeFile(uri, zip);
    vscode.window.showInformationMessage(`yaml-x509-viewer: exported to ${uri.fsPath}`);
  } catch (err) {
    vscode.window.showErrorMessage(`yaml-x509-viewer: export failed — ${err}`);
  }
}