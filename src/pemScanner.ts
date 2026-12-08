/** A single PEM block found inside a document. */
export interface PemBlock {
  kind: 'certificate' | 'private_key' | 'other' | 'error';
  /** PEM text with common YAML indentation stripped. */
  pem: string;
  /** 0-based [startLine, endLine) range of the block within the document. */
  startLine: number;
  endLine: number;
  /** The `file:` value of the YAML entry, if any. */
  fileName?: string;
  /** The `type:` value of the YAML entry, if any. */
  entryType?: string;
}

/** Minimal document interface, satisfied by vscode.TextDocument. */
export interface TextDocumentLike {
  getText(): string;
  lineAt(line: number): { text: string };
}

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
const PEM_KEY_RE =
  /-----BEGIN (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----/g;

/**
 * Scan a document's raw text for PEM blocks and map each match back to its
 * line range, so CodeLens can anchor hints to them. Also attempts to attach
 * the enclosing YAML entry's `file:`/`type:` fields by looking at nearby lines.
 */
export function findPemBlocks(document: TextDocumentLike): PemBlock[] {
  const text = document.getText();
  const blocks: PemBlock[] = [];

  const scan = (re: RegExp, kind: PemBlock['kind']) => {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const startLine = lineOfOffset(text, m.index);
      const endLine = lineOfOffset(text, m.index + m[0].length - 1);
      blocks.push({ kind, pem: normalizePem(m[0]), startLine, endLine, ...findEntryMeta(document, startLine) });
    }
  };

  scan(PEM_CERT_RE, 'certificate');
  scan(PEM_KEY_RE, 'private_key');
  blocks.sort((a, b) => a.startLine - b.startLine);
  return blocks;
}

/**
 * Strip the common leading indentation from a PEM block. YAML block scalars
 * (`content: |`) store every line indented; without this the PEM preview and
 * parsers see stray leading spaces on each line.
 */
export function normalizePem(pem: string): string {
  const lines = pem.split('\n');
  let indent = Infinity;
  for (const line of lines.slice(1, -1)) {
    if (line.trim() === '') continue;
    indent = Math.min(indent, line.length - line.trimStart().length);
  }
  if (!Number.isFinite(indent) || indent === 0) return pem;
  // Strip only lines that actually carry at least `indent` leading whitespace
  // (works for spaces and tabs; flush BEGIN/END boundary lines stay intact).
  return lines.map((l) => (l.length - l.trimStart().length >= indent ? l.slice(indent) : l)).join('\n');
}

/** Count newlines before `offset` to get the 0-based line number. */
function lineOfOffset(text: string, offset: number): number {
  let line = 0;
  for (let i = 0; i < offset; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

/** Look upward for the nearest `file:` and `type:` keys within a few lines. */
function findEntryMeta(document: TextDocumentLike, atLine: number): { fileName?: string; entryType?: string } {
  let fileName: string | undefined;
  let entryType: string | undefined;
  for (let line = atLine - 1; line >= 0 && line >= atLine - 12; line--) {
    const t = document.lineAt(line).text;
    if (fileName === undefined) {
      const fm = t.match(/^\s*[-\s]*file:\s*['"]?([^'"\s]+)['"]?\s*$/);
      if (fm) fileName = fm[1];
    }
    if (entryType === undefined) {
      const tm = t.match(/^\s*[-\s]*type:\s*['"]?([^'"\s]+)['"]?\s*$/);
      if (tm) entryType = tm[1];
    }
    if (fileName !== undefined && entryType !== undefined) break;
  }
  return { fileName, entryType };
}

/** Find the line of the `content:` key that precedes a PEM block (for lens placement). */
export function findContentKeyLine(document: TextDocumentLike, block: PemBlock): number {
  // The hint should sit on the `content:` line, which is above the PEM body.
  for (let line = block.startLine; line >= 0; line--) {
    if (/^\s*[-\s]*content:\s*\|/.test(document.lineAt(line).text)) return line;
  }
  return block.startLine;
}