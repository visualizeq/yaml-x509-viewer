import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findPemBlocks, normalizePem } from '../src/pemScanner.ts';

// Minimal vscode stub: findPemBlocks only uses positionAt + Range/Position.
const stub = {
  Range: class {
    start: unknown;
    end: unknown;
    constructor(start: unknown, end: unknown) {
      this.start = start;
      this.end = end;
    }
  },
  Position: class {
    line: number;
    character: number;
    constructor(line: number, character: number) {
      this.line = line;
      this.character = character;
    }
  },
};

function fakeDoc(text: string) {
  const lines = text.split('\n');
  return {
    getText: () => text,
    positionAt: (offset: number) => {
      let line = 0;
      let start = 0;
      for (let i = 0; i < lines.length; i++) {
        const next = start + lines[i].length + 1;
        if (offset < next) {
          line = i;
          start = start + (offset - start);
          break;
        }
        start = next;
      }
      return new stub.Position(line, offset - start);
    },
    lineAt: (line: number) => ({ text: lines[line] ?? '' }),
  };
}

const CERT = `-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----`;
const KEY = `-----BEGIN PRIVATE KEY-----
BBBB
-----END PRIVATE KEY-----`;

test('finds certificate and key blocks with line ranges and entry metadata', () => {
  const text = [
    'api.example.com:',
    '  - file: leaf.key',
    '    type: leaf',
    '    content: |',
    `      ${CERT}`,
    '  - file: private.key',
    '    type: private_key',
    '    content: |',
    `      ${KEY}`,
  ].join('\n');
  const blocks = findPemBlocks(fakeDoc(text) as never);
  assert.equal(blocks.length, 2);
  assert.equal(blocks[0].kind, 'certificate');
  assert.equal(blocks[0].fileName, 'leaf.key');
  assert.equal(blocks[0].entryType, 'leaf');
  assert.equal(blocks[1].kind, 'private_key');
  assert.equal(blocks[1].fileName, 'private.key');
  assert.equal(blocks[1].entryType, 'private_key');
  assert.ok(blocks[0].startLine < blocks[1].startLine);
  assert.equal(blocks[0].pem, CERT, 'scanned cert PEM must be de-indented back to flush');
  assert.equal(blocks[1].pem, KEY, 'scanned key PEM must be de-indented back to flush');
});

test('returns empty list when no PEM blocks present', () => {
  const blocks = findPemBlocks(fakeDoc('key: value\nother: 1\n') as never);
  assert.equal(blocks.length, 0);
});

test('normalizePem strips common YAML block-scalar indentation', () => {
  const indented = ['      -----BEGIN CERTIFICATE-----', '      AAAA', '      -----END CERTIFICATE-----'].join('\n');
  const out = normalizePem(indented);
  assert.equal(out, '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----');
  assert.ok(!out.includes('  AAAA'), 'body lines must not keep leading spaces');
});

test('normalizePem leaves unindented PEM unchanged', () => {
  const pem = ['-----BEGIN CERTIFICATE-----', 'AAAA', '-----END CERTIFICATE-----'].join('\n');
  assert.equal(normalizePem(pem), pem);
});

test('normalizePem handles tab-indented YAML bodies', () => {
  const tabbed = ['\t-----BEGIN CERTIFICATE-----', '\tAAAA', '\t-----END CERTIFICATE-----'].join('\n');
  const out = normalizePem(tabbed);
  assert.equal(out, '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----');
});

test('scanned blocks start at BEGIN (indent precedes the match)', () => {
  const indentedCert = ['      -----BEGIN CERTIFICATE-----', '      AAAA', '      -----END CERTIFICATE-----'].join('\n');
  const text = ['api.example.com:', '  - file: leaf.key', '    content: |', indentedCert].join('\n');
  const blocks = findPemBlocks(fakeDoc(text) as never);
  assert.equal(blocks.length, 1);
  assert.ok(blocks[0].pem.startsWith('-----BEGIN'), 'match begins at BEGIN, not at indent');
  assert.ok(blocks[0].pem.includes('\nAAAA'), 'body lines keep original relative spacing');
});