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
    leafCert: {
      pem: fx('synthetic-leaf.crt'),
      commonName: 'api.example.com',
      issuer: 'Test Intermediate CA',
      notBefore: '2026-12-08T00:00:00.000Z',
      notAfter: '2027-12-08T00:00:00.000Z',
      daysUntilExpiry: 365,
      certStatus: 'valid' as const,
      keyAlgorithm: 'RSA',
      keyBits: 2048,
      sanDns: ['api.example.com'],
      sanIp: [],
      fingerprints: { sha256: 'abc123', sha1: 'def456' },
    } as any,
    privateKey: { pem: fx('synthetic-leaf.key'), format: 'PKCS#8' } as any,
    rootCert: {
      pem: fx('synthetic-root.crt'),
      commonName: 'Test Root CA',
      issuer: 'Test Root CA',
      notBefore: '2026-12-08T00:00:00.000Z',
      notAfter: '2027-12-08T00:00:00.000Z',
      daysUntilExpiry: 365,
      certStatus: 'valid' as const,
      keyAlgorithm: 'RSA',
      keyBits: 2048,
      sanDns: [],
      sanIp: [],
      fingerprints: { sha256: 'xyz789', sha1: 'uvw012' },
    } as any,
    allCerts: [],
  };
  const zip = buildDomainZip(export_);
  assert.ok(zip, 'should build a zip');
  assert.ok(zip!.length > 0, 'zip should not be empty');
});

test('export: groups by YAML domain key, not fileName', () => {
  // Multi-domain YAML: two domains, each with leaf + private key + root.
  // The bug was grouping by fileName (e.g. "public.key"), which made each
  // entry its own "domain" and produced incomplete ZIPs. The fix groups by
  // the YAML top-level key (the domain).
  const leafPem = fx('synthetic-leaf.crt');
  const keyPem = fx('synthetic-leaf.key');
  const rootPem = fx('synthetic-root.crt');
  const yaml = `api.example.com:
  - file: public.key
    type: leaf
    content: |
      ${leafPem.replace(/\n/g, '\n      ')}
  - file: private.key
    type: private_key
    content: |
      ${keyPem.replace(/\n/g, '\n      ')}
  - file: root.key
    type: ca
    content: |
      ${rootPem.replace(/\n/g, '\n      ')}
other.example.com:
  - file: public.key
    type: leaf
    content: |
      ${leafPem.replace(/\n/g, '\n      ')}
  - file: private.key
    type: private_key
    content: |
      ${keyPem.replace(/\n/g, '\n      ')}
`;
  const doc = {
    getText: () => yaml,
    lineAt: (line: number) => ({ text: yaml.split('\n')[line] ?? '' }),
  };
  const domains = extractDomains(doc);
  assert.equal(domains.length, 2, 'should find two domains');
  assert.equal(domains[0].domain, 'api.example.com');
  assert.equal(domains[1].domain, 'other.example.com');
  // First domain has leaf + key + root.
  assert.ok(domains[0].leafCert, 'first domain should have leaf cert');
  assert.ok(domains[0].privateKey, 'first domain should have private key');
  assert.ok(domains[0].rootCert, 'first domain should have root cert');
  // Second domain has leaf + key (no root).
  assert.ok(domains[1].leafCert, 'second domain should have leaf cert');
  assert.ok(domains[1].privateKey, 'second domain should have private key');
  assert.ok(!domains[1].rootCert, 'second domain should not have root cert');
});

test('export: buildDomainZip includes all six files for a complete domain', () => {
  const certFields = {
    issuer: 'Test CA',
    notBefore: '2026-12-08T00:00:00.000Z',
    notAfter: '2027-12-08T00:00:00.000Z',
    daysUntilExpiry: 365,
    certStatus: 'valid' as const,
    keyAlgorithm: 'RSA',
    keyBits: 2048,
    sanDns: [],
    sanIp: [],
    fingerprints: { sha256: 'abc', sha1: 'def' },
  };
  const export_ = {
    domain: 'complete.example.com',
    leafCert: { pem: fx('synthetic-leaf.crt'), commonName: 'leaf', ...certFields } as any,
    privateKey: { pem: fx('synthetic-leaf.key'), format: 'PKCS#8' } as any,
    intermediateCert: { pem: fx('synthetic-intermediate.crt'), commonName: 'intermediate', ...certFields } as any,
    rootCert: { pem: fx('synthetic-root.crt'), commonName: 'root', ...certFields } as any,
    allCerts: [],
  };
  const zip = buildDomainZip(export_);
  assert.ok(zip, 'should build a zip');
  // Verify the ZIP contains all six expected files by checking the archive
  // structure. The ZIP writer uses store method, so we can search for the
  // filenames in the raw bytes.
  const zipStr = zip.toString('binary');
  assert.ok(zipStr.includes('public.key'), 'should contain public.key');
  assert.ok(zipStr.includes('private.key'), 'should contain private.key');
  assert.ok(zipStr.includes('root.key'), 'should contain root.key');
  assert.ok(zipStr.includes('intermediate.key'), 'should contain intermediate.key');
  assert.ok(zipStr.includes('fullchain.key'), 'should contain fullchain.key');
  assert.ok(zipStr.includes('fullchain.p12'), 'should contain fullchain.p12');
  assert.ok(zipStr.includes('README.md'), 'should contain README.md');
});