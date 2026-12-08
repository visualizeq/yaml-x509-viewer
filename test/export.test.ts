import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildZip } from '../src/zip.ts';
import { extractDomains, buildP12, buildFullchain, buildDomainZip } from '../src/export.ts';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const fx = (name: string) => readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'fixtures', name), 'utf8');

test('zip: builds a valid archive with store method', () => {
  const entries = [
    { name: 'test.txt', data: Buffer.from('hello', 'utf8') },
    { name: 'dir/nested.txt', data: Buffer.from('world', 'utf8') },
  ];
  const zip = buildZip(entries);
  assert.ok(zip.length > 0, 'zip should not be empty');
  // ZIP magic number: PK\x03\x04
  assert.equal(zip.slice(0, 4).toString('hex'), '504b0304', 'should start with local file header');
});

test('zip: handles empty file list', () => {
  const zip = buildZip([]);
  assert.ok(zip.length >= 22, 'empty zip should still have end record');
  // End of central directory: PK\x05\x06
  assert.equal(zip.slice(-22, -18).toString('hex'), '504b0506', 'should end with EOCD');
});

test('export: extractDomains finds PEM blocks', () => {
  // Synthetic document with one cert block.
  const doc = {
    getText: () => 'api.example.com:\n  - file: leaf.key\n    type: leaf\n    content: |\n      ' + fx('synthetic-leaf.crt').replace(/\n/g, '\n      '),
    lineAt: (line: number) => ({ text: doc.getText().split('\n')[line] ?? '' }),
  };
  const domains = extractDomains(doc);
  assert.ok(domains.length > 0, 'should find at least one domain');
  assert.ok(domains[0].allCerts.length > 0, 'should find certificates');
});

test('export: buildFullchain concatenates certs', () => {
  const certs = [
    { pem: '-----BEGIN CERTIFICATE-----\ncert1\n-----END CERTIFICATE-----\n' } as any,
    { pem: '-----BEGIN CERTIFICATE-----\ncert2\n-----END CERTIFICATE-----\n' } as any,
  ];
  const chain = buildFullchain(certs);
  assert.ok(chain, 'should build a chain');
  assert.ok(chain!.includes('cert1'), 'should include first cert');
  assert.ok(chain!.includes('cert2'), 'should include second cert');
});

test('export: buildP12 generates a PKCS#12 bundle', () => {
  // Use a real cert and key from fixtures.
  const certPem = fx('synthetic-leaf.crt');
  const keyPem = fx('synthetic-leaf.key');
  const cert = { pem: certPem } as any;
  const key = { pem: keyPem } as any;
  const p12 = buildP12(cert, key);
  assert.ok(p12, 'should build a p12');
  assert.ok(p12!.length > 100, 'p12 should have substantial content');
});

test('export: buildDomainZip assembles all files', () => {
  const export_ = {
    domain: 'test.example.com',
    leafCert: { pem: fx('synthetic-leaf.crt') } as any,
    privateKey: { pem: fx('synthetic-leaf.key'), format: 'PKCS#8' } as any,
    rootCert: { pem: fx('synthetic-root.crt') } as any,
    allCerts: [],
  };
  const zip = buildDomainZip(export_);
  assert.ok(zip, 'should build a zip');
  assert.ok(zip!.length > 0, 'zip should not be empty');
});