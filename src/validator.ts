import { parseAllDocuments, isMap, isSeq, isScalar, Pair, LineCounter, type Document } from 'yaml';

/**
 * A yaml-x509 bundle, per the input contract:
 *
 * ```yaml
 * api.example.com:          # domain key
 *   - file: leaf.key        # filename
 *     type: leaf            # one of ENTRY_TYPES
 *     content: |            # PEM text (may be empty)
 *       ...
 * ```
 */
export const ENTRY_TYPES = ['ca', 'intermediate', 'private_key', 'leaf', 'fullchain'] as const;

/** One validation issue, with an optional 1-based position for reporting. */
export interface ValidationIssue {
  message: string;
  line?: number;
  col?: number;
}

/** Result of validating a whole document. */
export interface ValidationResult {
  ok: boolean;
  issues: ValidationIssue[];
}

const PEM_MARKER_RE = /-----BEGIN [A-Z0-9 ]+-----/;

/**
 * Validate a document against the bundle contract:
 * 1. it parses as YAML (syntax errors collected, not thrown);
 * 2. the top level is a mapping whose keys are domains;
 * 3. every value is a sequence of entries;
 * 4. every entry is a mapping with `file`, `type`, and `content` scalar keys;
 * 5. `type` is one of ENTRY_TYPES;
 * 6. non-empty `content` contains a PEM BEGIN marker.
 */
export function validateBundle(text: string): ValidationResult {
  const issues: ValidationIssue[] = [];
  const lc = new LineCounter();
  const docs = parseAllDocuments(text, { lineCounter: lc });
  // parseAllDocuments returns [] for empty or comment-only documents.
  if (docs.length === 0) {
    return { ok: false, issues: [{ message: 'document is empty' }] };
  }
  for (const doc of docs) collectDocument(doc, lc, issues);
  return { ok: issues.length === 0, issues };
}

function collectDocument(doc: Document, lc: LineCounter, issues: ValidationIssue[]): void {
  for (const err of doc.errors) {
    const pos = err.linePos?.[0];
    issues.push({
      message: `YAML syntax error: ${err.message}`,
      line: pos?.line,
      col: pos?.col,
    });
  }
  const root = doc.contents;
  if (root == null) return; // empty document: no contents
  if (!isMap(root)) {
    issues.push({ message: 'top level must be a mapping of domain keys', ...nodePos(root, lc) });
    return;
  }
  for (const pair of root.items) {
    checkPair(pair, lc, issues);
  }
}

/** Check one `domain: [...]` pair. */
function checkPair(pair: Pair, lc: LineCounter, issues: ValidationIssue[]): void {
  const keyNode = pair.key;
  if (!isScalar(keyNode) || typeof keyNode.value !== 'string') {
    issues.push({ message: 'domain key must be a string', ...nodePos(pair.key, lc) });
    return;
  }
  const domain = keyNode.value;
  if (!isSeq(pair.value)) {
    issues.push({ message: `'${domain}': value must be a list of entries`, ...nodePos(pair.value, lc) });
    return;
  }
  const seq = pair.value;
  if (seq.items.length === 0) {
    issues.push({ message: `'${domain}': entry list is empty`, ...nodePos(seq, lc) });
    return;
  }
  for (const item of seq.items) {
    checkEntry(domain, item, lc, issues);
  }
}

/** Check one entry mapping against the `{file, type, content}` contract. */
function checkEntry(domain: string, item: unknown, lc: LineCounter, issues: ValidationIssue[]): void {
  if (!isMap(item)) {
    issues.push({
      message: `'${domain}': entry must be a mapping with file/type/content`,
      ...nodePos(item, lc),
    });
    return;
  }
  const seen = new Set<string>();
  for (const pair of item.items) {
    const keyNode = pair.key;
    if (!isScalar(keyNode) || typeof keyNode.value !== 'string') {
      issues.push({ message: `'${domain}': entry keys must be strings`, ...nodePos(pair.key, lc) });
      continue;
    }
    const key = keyNode.value;
    if (key === 'file' || key === 'type' || key === 'content') {
      if (seen.has(key)) {
        issues.push({ message: `'${domain}': duplicate '${key}' key`, ...nodePos(pair.key, lc) });
      }
      seen.add(key);
      if (!isScalar(pair.value)) {
        issues.push({ message: `'${domain}': '${key}' must be a scalar value`, ...nodePos(pair.key, lc) });
        continue;
      }
      const value = pair.value.value;
      if (typeof value !== 'string') {
        issues.push({ message: `'${domain}': '${key}' must be a string`, ...nodePos(pair.key, lc) });
      } else if (key === 'type' && !(ENTRY_TYPES as readonly string[]).includes(value)) {
        issues.push({
          message: `'${domain}': type must be one of ${ENTRY_TYPES.join(', ')}, got '${value}'`,
          ...nodePos(pair.key, lc),
        });
      } else if (key === 'content' && value.trim() !== '' && !PEM_MARKER_RE.test(value)) {
        issues.push({
          message: `'${domain}': content is not empty and contains no PEM block`,
          ...nodePos(pair.key, lc),
        });
      }
    }
  }
  for (const required of ['file', 'type', 'content'] as const) {
    if (!seen.has(required)) {
      issues.push({ message: `'${domain}': entry is missing '${required}'`, ...nodePos(item, lc) });
    }
  }
}

/**
 * Human-readable summary of up to `max` issues (position included), joined
 * for display in an error message.
 */
export function summarizeIssues(issues: ValidationIssue[], max = 3): string {
  const shown = issues.slice(0, max).map((i) =>
    i.line ? `${i.message} (line ${i.line}${i.col !== undefined ? `, col ${i.col}` : ''})` : i.message
  );
  const rest = issues.length - shown.length;
  return rest > 0 ? `${shown.join('; ')} (+${rest} more)` : shown.join('; ');
}

/**
 * 1-based {line, col} of a node's start offset via the LineCounter that was
 * passed to parseAllDocuments (v2 nodes expose `range`, not `pos`).
 */
function nodePos(node: unknown, lc: LineCounter): { line?: number; col?: number } {
  const range = (node as { range?: [number, number, number] } | null | undefined)?.range;
  if (!range) return {};
  const pos = lc.linePos(range[0]);
  return { line: pos.line, col: pos.col };
}